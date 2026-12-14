"""Partie 5 - recherche forensique (GET /forensics/search) - responsable : C.

    GET /forensics/search?q=<log_id | batch_id | IP ou IP pseudonymisée | hash>&page=1&page_size=20

Accès : X-HK-Role = investigator, X-HK-Case-ID non vide, X-HK-Reason de 20 à 300 caractères.
Sans l'un des trois : 403, refus audité. Chaque recherche est auditée (jamais d'IP en clair : une IP
reçue en requête est pseudonymisée avant d'être cherchée ou journalisée).

Résultat MASQUÉ par défaut : pseudonymes HMAC, texte sans secret ni IP/e-mail. Contenu déchiffré
(IP, sujet, acteur, texte ; jamais les secrets, qui ne sont stockés nulle part) seulement avec, EN
PLUS, X-HK-Approval-A = HK_APPROVAL_A et X-HK-Approval-B = HK_APPROVAL_B ; l'accès déchiffré est
audité à part. Une approbation absente ou fausse : résultat masqué, refus compté et audité.

Limites anti-export (refus 403 ou 429, motif « export », audité) :
    - page_size (ou limit/size/per_page) ≤ 100 ; page ≤ 10 (1 000 résultats au plus par requête suivie)
    - pas de joker (* % ?), pas de q vide, pas de paramètre export/format/all/dump
    - 60 recherches par minute et par dossier, 120 par minute et par client,
      5 000 résultats par 10 minutes et par dossier

Chaque résultat suit KIT/contracts/forensic-proof.schema.json : l'événement, sa preuve Merkle jusqu'à
la racine de custody (hklib.merkle_proof, vérifiée), et son historique de garde. La réponse est la
preuve du premier résultat, complétée par `results` (la page entière) et la pagination.
"""

import ipaddress
import json
import logging
import re
import time
from collections import defaultdict, deque
from datetime import timezone
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from . import audit, hklib, privacy, security, storage
from .metrics import NODES, metrics

log = logging.getLogger("hk.forensics")

PAGE_SIZE_DEFAULT, PAGE_SIZE_MAX, PAGE_MAX = 20, 100, 10
SIZE_ALIASES = ("page_size", "limit", "size", "per_page")
EXPORT_PARAMS = ("export", "format", "all", "dump", "download")
RATE_WINDOW_S = 60
RATE_PER_CASE, RATE_PER_CLIENT = 60, 120           # recherches par minute
RATE_RESULTS, RATE_RESULTS_WINDOW_S = 5_000, 600   # résultats par 10 minutes et par dossier
LEAF_SEARCH_WINDOW = "1 hour"      # feuille Merkle : colonne non indexée, recherche bornée

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_PSEUDO = re.compile(r"^[0-9a-f]{16}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_WILDCARD = re.compile(r"[*%?]|^\.\.?$|^all$", re.IGNORECASE)

_EVENT_COLUMNS = ("log_id, batch_id, event_ts, received_at, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
                  " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash")


class _Quota:
    """Fenêtres glissantes en mémoire (une instance d'API : décompte exact)."""

    def __init__(self) -> None:
        self.requests: dict[str, deque[float]] = defaultdict(deque)
        self.results: dict[str, deque[tuple[float, int]]] = defaultdict(deque)

    def allow_request(self, limits: dict[str, int]) -> bool:
        now = time.monotonic()
        for key, limit in limits.items():
            window = self.requests[key]
            while window and now - window[0] > RATE_WINDOW_S:
                window.popleft()
            if len(window) >= limit:
                return False
        for key in limits:
            self.requests[key].append(now)
        return True

    def results_left(self, key: str) -> int:
        now, window = time.monotonic(), self.results[key]
        while window and now - window[0][0] > RATE_RESULTS_WINDOW_S:
            window.popleft()
        return RATE_RESULTS - sum(n for _, n in window)

    def consume(self, key: str, n: int) -> None:
        self.results[key].append((time.monotonic(), n))


_quota = _Quota()


def _iso(moment) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def classify(q: str, hmac_key: str) -> tuple[str, str] | None:
    """(type, valeur cherchée). Une IP en clair devient son pseudonyme : elle n'est ni cherchée ni
    journalisée telle quelle."""
    q = q.strip().lower()
    if _UUID.match(q):
        return "uuid", q
    if _HASH.match(q):
        return "hash", q
    if _PSEUDO.match(q):
        return "ip_pseudo", q
    try:
        return "ip_pseudo", hklib.pseudonym(hmac_key, str(ipaddress.ip_address(q)))
    except ValueError:
        return None


async def search(request: Request) -> JSONResponse:
    app, settings = request.app, request.app.state.settings
    pool = app.state.db
    client = request.client.host if request.client else "unknown"

    # 1. les trois en-têtes, dans l'ordre
    who = security.check_investigator(request)
    if isinstance(who, security.Denied):
        return await _deny(request, who.reason, 403, who.detail, who.role, who.case_id, who.justification)

    # 2. anti-export
    params = request.query_params
    q = params.get("q", "")
    sizes = [params.get(name) for name in SIZE_ALIASES if params.get(name) is not None]
    size = PAGE_SIZE_DEFAULT
    for raw in sizes:
        if not raw.isdigit() or int(raw) < 1:
            return JSONResponse({"detail": "page_size : entier positif attendu"}, status_code=422)
        if int(raw) > PAGE_SIZE_MAX:
            return await _deny(request, "export", 403, f"export massif refusé : {PAGE_SIZE_MAX} résultats par page au plus",
                               who.role, who.case_id, who.reason, details={"page_size": int(raw)})
        size = int(raw)
    page_raw = params.get("page", "1")
    if not page_raw.isdigit() or int(page_raw) < 1:
        return JSONResponse({"detail": "page : entier >= 1 attendu"}, status_code=422)
    page = int(page_raw)
    if page > PAGE_MAX:
        return await _deny(request, "export", 403, f"export massif refusé : {PAGE_MAX} pages au plus",
                           who.role, who.case_id, who.reason, details={"page": page})
    if any(name in params for name in EXPORT_PARAMS) or not q.strip() or _WILDCARD.search(q.strip()):
        return await _deny(request, "export", 403, "export massif refusé : une recherche porte sur un identifiant précis",
                           who.role, who.case_id, who.reason, details={"wildcard_or_export": True})
    case_key = f"case:{who.case_id}"
    if (not _quota.allow_request({case_key: RATE_PER_CASE, f"client:{client}": RATE_PER_CLIENT})
            or _quota.results_left(case_key) <= 0):
        return await _deny(request, "export", 429, "export massif refusé : quota de recherche du dossier atteint",
                           who.role, who.case_id, who.reason, details={"quota": True}, retry_after=60)

    kind = classify(q, settings.hmac_key)
    if kind is None:
        await audit.write(pool, "forensic_search", "invalid", role=who.role, case_id=who.case_id, reason=who.reason,
                          details={"query_kind": "invalid"})
        return JSONResponse({"detail": "q doit être un log_id, un batch_id, une IP (ou son pseudonyme) ou un hash SHA-256"},
                            status_code=422)
    query_kind, needle = kind

    # 3. approbations (facultatives) : les deux, ou contenu masqué
    a_ok, b_ok = security.approvals(request, settings.approval_a, settings.approval_b)
    approval_presented = "x-hk-approval-a" in request.headers or "x-hk-approval-b" in request.headers
    decrypt = a_ok and b_ok
    if approval_presented and not decrypt:
        metrics.forensic_denials.labels(reason="approval").inc()
        await audit.write(pool, "forensic_decrypt", "denied", role=who.role, case_id=who.case_id, reason=who.reason,
                          details={"approval_a": a_ok, "approval_b": b_ok})

    # 4. recherche, preuves, historique
    size = min(size, _quota.results_left(case_key))
    rows, total, resolved_as = await _find(pool, query_kind, needle, page, size)
    proofs = await _build_proofs(app, q, rows, decrypt) if rows else []
    _quota.consume(case_key, len(proofs))

    metrics.forensic_access.labels(result="allowed").inc()
    logged_query = needle if query_kind != "ip_pseudo" else f"pseudo:{needle}"
    await audit.write(pool, "forensic_search", "allowed", role=who.role, case_id=who.case_id, reason=who.reason,
                      details={"query": logged_query, "query_kind": resolved_as, "page": page, "page_size": size,
                               "returned": len(proofs), "total": total, "decrypted": decrypt})
    if decrypt and proofs:
        await audit.write(pool, "forensic_decrypt", "allowed", role=who.role, case_id=who.case_id, reason=who.reason,
                          details={"query": logged_query, "log_ids": [p["log"]["log_id"] for p in proofs]})

    body: dict[str, Any] = {"query": q, "query_kind": resolved_as, "page": page, "page_size": size, "total": total,
                            "masked": not decrypt, "decrypted": decrypt, "results": proofs,
                            "limits": {"page_size_max": PAGE_SIZE_MAX, "page_max": PAGE_MAX,
                                       "requests_per_minute_per_case": RATE_PER_CASE,
                                       "requests_per_minute_per_client": RATE_PER_CLIENT,
                                       "results_per_10_minutes_per_case": RATE_RESULTS}}
    if not proofs:
        return JSONResponse({**body, "detail": "aucun résultat"}, status_code=404)
    return JSONResponse({**proofs[0], **body})


async def _deny(request: Request, reason: str, status: int, detail: str, role: str | None, case_id: str | None,
                justification: str | None, details: dict[str, Any] | None = None,
                retry_after: int | None = None) -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    action = "export" if reason == "export" else "forensic_search"
    await audit.write(request.app.state.db, action, "denied", role=role, case_id=case_id, reason=justification,
                      details={"denied": reason, **(details or {})})
    headers = {"Retry-After": str(retry_after)} if retry_after else None
    return JSONResponse({"detail": detail, "denied": reason}, status_code=status, headers=headers)


# --- recherche ------------------------------------------------------------------------------

async def _find(pool, kind: str, needle: str, page: int, size: int) -> tuple[list[tuple], int, str]:
    offset = (page - 1) * size
    async with pool.connection() as conn:
        async def events(where: str, args: tuple, order: str) -> tuple[list[tuple], int]:
            total = (await (await conn.execute(f"SELECT count(*) FROM events WHERE {where}", args)).fetchone())[0]
            rows = await (await conn.execute(
                f"SELECT {_EVENT_COLUMNS} FROM events WHERE {where} ORDER BY {order} LIMIT %s OFFSET %s",
                (*args, size, offset))).fetchall()
            return rows, total

        if kind == "uuid":
            rows, total = await events("log_id = %s", (needle,), "received_at")
            if total:
                return rows, total, "log_id"
            rows, total = await events("batch_id = %s", (needle,), "leaf_index")
            return rows, total, "batch_id"
        if kind == "ip_pseudo":
            rows, total = await events("src_ip_pseudo = %s", (needle,), "received_at DESC")
            return rows, total, "ip_pseudo"
        # hash : maillon de garde (payload_hash, current_hash, merkle_root) puis feuille Merkle récente
        row = await (await conn.execute(
            "SELECT batch_id FROM custody WHERE payload_hash = %s OR current_hash = %s OR merkle_root = %s LIMIT 1",
            (needle, needle, needle))).fetchone()
        if row:
            rows, total = await events("batch_id = %s", (row[0],), "leaf_index")
            return rows, total, "batch_hash"
        rows, total = await events(f"leaf_hash = %s AND received_at > now() - interval '{LEAF_SEARCH_WINDOW}'",
                                   (needle,), "received_at")
        return rows, total, "leaf_hash"


# --- preuves -------------------------------------------------------------------------------

async def _build_proofs(app, q: str, rows: list[tuple], decrypt: bool) -> list[dict[str, Any]]:
    pool = app.state.db
    batch_ids = list(dict.fromkeys(str(r[1]) for r in rows))
    async with pool.connection() as conn:
        custody = {str(r[0]): r for r in await (await conn.execute(
            "SELECT batch_id, source_module, received_at, storage, signature_valid, integrity_status, previous_hash,"
            " current_hash, payload_hash, merkle_root, created_at, pow_nonce, pow_difficulty, event_count"
            " FROM custody WHERE batch_id = ANY(%s::uuid[])", (batch_ids,))).fetchall()}
        leaves = {b: [r[0] for r in await (await conn.execute(
            "SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", (b,))).fetchall()]
            for b in batch_ids}
        parents = {r[0] for r in await (await conn.execute(
            "SELECT current_hash FROM custody WHERE current_hash = ANY(%s)",
            ([c[6] for c in custody.values()],))).fetchall()}

    chain_ok_globally = app.state.verifier.chain.valid
    decrypted: dict[str, dict[str, Any] | None] = {}
    if decrypt:
        for batch_id in batch_ids:
            wanted = {str(r[0]) for r in rows if str(r[1]) == batch_id}
            decrypted.update(await _decrypt_batch(app, batch_id, custody.get(batch_id), wanted))

    proofs = []
    for row in rows:
        (log_id, batch_id, event_ts, _received, source_type, source_node, src, dst, subject, actor, action, status,
         event_type, content_masked, leaf_index, leaf_hash) = row
        log_id, batch_id = str(log_id), str(batch_id)
        link = custody.get(batch_id)
        batch_leaves = leaves.get(batch_id, [])
        if link is not None and len(batch_leaves) != link[13]:
            batch_leaves = await _leaves_from_manifest(app, batch_id, link[3]) or batch_leaves
        siblings = hklib.merkle_proof([bytes.fromhex(h) for h in batch_leaves], leaf_index) if batch_leaves else []
        root = link[9] if link else ""
        erased = content_masked == privacy.ERASED_MARK

        if decrypt:
            plain = decrypted.get(log_id)
            content = json.dumps(plain, ensure_ascii=False, sort_keys=True) if plain else \
                json.dumps({"erased": True, "detail": "données du sujet effacées (clé détruite)"}, ensure_ascii=False)
            erased = erased or plain is None
        else:
            content = json.dumps({
                "timestamp": _iso(event_ts), "source_type": source_type, "source_node": source_node,
                "src_ip": f"pseudo:{src}" if src else None, "dst_ip": f"pseudo:{dst}" if dst else None,
                "subject": f"pseudo:{subject}" if subject else None, "actor": f"pseudo:{actor}" if actor else None,
                "action": action, "status": status, "event_type": event_type, "free_text": content_masked,
            }, ensure_ascii=False, sort_keys=True)

        chain_valid = bool(link) and chain_ok_globally and hklib.custody_hash(
            link[6], batch_id, link[8], link[9], link[10], link[1], link[11], link[12]) == link[7] and (
            link[6] == hklib.GENESIS_HASH or link[6] in parents)
        proofs.append({
            "query": q,
            "log": {"log_id": log_id, "content": content},
            "merkle_proof": {"leaf_hash": leaf_hash, "leaf_index": leaf_index, "siblings": siblings, "root": root,
                             "valid": bool(root) and hklib.verify_merkle_proof(leaf_hash, siblings, root)},
            "custody": {
                "batch_id": batch_id, "source_module": link[1] if link else "",
                "received_at": _iso(link[2]) if link else _iso(_received),
                "storage_nodes": [n for n in NODES if link and n in link[3]],
                "chain_valid": chain_valid, "signature_valid": bool(link and link[4]),
                "integrity_status": "erased" if erased else (link[5] if link else "pending"),
                "created_at": link[10] if link else None, "payload_hash": link[8] if link else None,
                "custody_hash": link[7] if link else None, "previous_hash": link[6] if link else None,
            },
        })
    return proofs


async def _read_verified(app, recorded: dict[str, Any]) -> bytes | None:
    """Lit l'objet archivé sur le premier nœud dont la copie est conforme à l'empreinte attendue
    (custody), dans la version enregistrée à l'archivage (verrou WORM par version sur N2/N3)."""
    archiver = app.state.archiver
    for node in NODES:
        if node not in recorded:
            continue
        try:
            data = await archiver.io_call(storage.read_object, archiver.nodes[node].client, recorded["key"],
                                      recorded[node].get("version_id") if node != "n1" else None)
        except Exception:  # noqa: BLE001
            continue
        if hklib.sha256_hex(data) == recorded["sha256"]:
            return data
    return None


async def _decrypt_batch(app, batch_id: str, link: tuple | None, log_ids: set[str]) -> dict[str, dict | None]:
    if link is None or "sha256" not in link[3]:
        return {}
    data = await _read_verified(app, link[3])
    document = storage.find_batch(json.loads(data), batch_id) if data is not None else None
    if document is None:
        log.error("accès déchiffré : aucune copie conforme du lot %s", batch_id)
        return {}
    return await privacy.open_archive(app, document, log_ids)


async def _leaves_from_manifest(app, batch_id: str, recorded: dict[str, Any]) -> list[str] | None:
    """Feuilles Merkle d'un lot sorti de la base chaude (> 24 h), lues dans le manifeste N2/N3."""
    if "key" not in recorded:
        return None
    archiver = app.state.archiver
    for node in ("n2", "n3"):
        try:
            data = await archiver.io_call(storage.read_object, archiver.nodes[node].client,
                                          storage.manifest_key(recorded["key"]))
            entry = next(e for e in json.loads(data)["batches"] if e["batch_id"] == batch_id)
            return entry["merkle_leaves"]
        except Exception:  # noqa: BLE001
            continue
    return None
