"""Partie 3 (nettoyage, chiffrement par sujet) et partie 5 (crypto-effacement) - responsable : C.

Ce qui est gardé, et où (minimisation) :

    champ reçu     base chaude `events` (24 h)          archive N1/N2/N3 (1 an, WORM)
    -----------    ---------------------------------    -------------------------------------------
    src_ip         HMAC (src_ip_pseudo)                 chiffré (clé du sujet)
    dst_ip         HMAC (dst_ip_pseudo)                 chiffré
    subject_id     HMAC (subject_pseudo)                chiffré ; l'archive ne cite qu'un key_id opaque
    actor          HMAC (actor_pseudo)                  chiffré
    free_text      secrets masqués + IP/e-mails retirés secrets masqués, puis chiffré
    action         secrets masqués + IP/e-mails retirés idem (en clair : description normalisée)
    log_id, timestamp, source_type, source_node, status, event_type : conservés (utiles à l'enquête)

Pseudonymes : HMAC-SHA256 avec HK_HMAC_KEY (hklib.pseudonym), jamais un simple SHA-256 devinable.
Secrets : voir redaction.py ; ils ne sont stockés NULLE PART, même chiffrés.

Fonctions exécutées dans les processus de calcul (pures, sans base) : clean_event, seal_events.
Fonctions de la boucle principale : build_archive, open_archive, erase, status.
"""

import asyncio
import base64
import json
import logging
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import audit, hklib, security
from .contracts import AcceptedBatch
from .keystore import KeyStore, SubjectKey
from .metrics import metrics
from .redaction import KINDS, NO_REDACTION, minimize, redact_secrets

log = logging.getLogger("hk.privacy")

ARCHIVE_FORMAT = "hk2026-archive/3"
ARCHIVE_COLUMNS = ("log_id", "timestamp", "source_type", "source_node", "action", "status", "event_type", "k")
SEALED_COLUMNS = ("index", "src_ip", "dst_ip", "subject_id", "actor", "free_text")
ERASED_MARK = "[ERASED]"
SUBJECT_ID_MAX = 256
RESCRUB_DELAY_S = 3.0

_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
_LIST_ENCODER = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)


# --- partie 3 : nettoyage (processus de calcul) --------------------------------------------

@lru_cache(maxsize=200_000)
def _pseudonym(hmac_key: str, value: str) -> str:
    return hklib.pseudonym(hmac_key, value)


def subject_pseudonym(hmac_key: str, subject_id: str) -> str:
    """Le même pseudonyme que dans `events.subject_pseudo` et `subject_keys`."""
    return _pseudonym(hmac_key, subject_id)


def clean_event(event: dict[str, Any], hmac_key: str) -> dict[str, Any]:
    """CONTRAT (appelé par A pour chaque événement d'un lot, dans un processus de calcul).

    Renvoie les colonnes de `events` (src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo,
    action, content_masked) et, pour la suite du traitement : `free_text` (secrets masqués, destiné
    à être chiffré) et `redactions` (secrets masqués par famille, ordre de redaction.KINDS).
    """
    text, counts = redact_secrets(event["free_text"])
    action, action_counts = redact_secrets(event["action"])
    if action_counts != NO_REDACTION:
        counts = tuple(a + b for a, b in zip(counts, action_counts))
    return {
        "src_ip_pseudo": _pseudonym(hmac_key, event["src_ip"]),
        "dst_ip_pseudo": _pseudonym(hmac_key, event["dst_ip"]),
        "subject_pseudo": _pseudonym(hmac_key, event["subject_id"]),
        "actor_pseudo": _pseudonym(hmac_key, event["actor"]),
        "action": minimize(action),
        "content_masked": minimize(text),
        "free_text": text,
        "redactions": counts,
    }


# Chaque clé de lot ne chiffre qu'UN message (le bloc d'un sujet dans un lot) : un nonce fixe est
# alors sûr, et l'AAD lie le bloc à son lot et à sa place (un bloc déplacé ne se déchiffre pas).
_BLOCK_NONCE = bytes(12)


def _block_aad(batch_id: str, k: int) -> bytes:
    return f"hk2026/block|{batch_id}|{k}".encode("ascii")


def seal_events(batch_id: str, logs: list[dict[str, Any]], cleaned: list[dict[str, Any]]
                ) -> tuple[bytes, tuple[str, ...], tuple[bytes, ...], tuple[str, ...]]:
    """CONTRAT (processus de calcul) : événements de l'objet archivé, données personnelles chiffrées.

    Lignes en clair (sans donnée personnelle) : une liste par événement, colonnes ARCHIVE_COLUMNS ;
    la dernière colonne `k` désigne le bloc chiffré du sujet. Un bloc par sujet du lot, chiffré par
    une clé aléatoire que la boucle principale enveloppera avec la DEK du sujet (build_archive).
    Mesuré : 6 ms par lot de 500 au lieu de 15 ms avec un chiffrement par événement, et un objet
    40 % plus petit.

    Renvoie (lignes JSON, pseudonymes des sujets, clés de lot, blocs chiffrés en Base64).
    """
    index_of: dict[str, int] = {}
    blocks: list[list[list[Any]]] = []
    rows = []
    for i, (event, clean) in enumerate(zip(logs, cleaned)):
        k = index_of.get(clean["subject_pseudo"])
        if k is None:
            k = index_of[clean["subject_pseudo"]] = len(blocks)
            blocks.append([])
        blocks[k].append([i, event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"], clean["free_text"]])
        rows.append([event["log_id"], event["timestamp"], event["source_type"], event["source_node"], clean["action"],
                     event["status"], event["event_type"], k])
    keys = tuple(AESGCM.generate_key(bit_length=256) for _ in blocks)
    sealed = tuple(base64.b64encode(AESGCM(key).encrypt(_BLOCK_NONCE, _LIST_ENCODER.encode(block).encode("utf-8"),
                                                        _block_aad(batch_id, k))).decode("ascii")
                   for k, (key, block) in enumerate(zip(keys, blocks)))
    return _LIST_ENCODER.encode(rows).encode("utf-8"), tuple(index_of), keys, sealed


def total_redactions(cleaned: list[dict[str, Any]]) -> tuple[int, ...]:
    totals = [0] * len(KINDS)
    for clean in cleaned:
        if clean["redactions"] != NO_REDACTION:
            for j, n in enumerate(clean["redactions"]):
                totals[j] += n
    return tuple(totals)


def count_redactions(totals: tuple[int, ...]) -> None:
    """Boucle principale, lot accepté : hk_secret_redactions_total{kind}."""
    for kind, n in zip(KINDS, totals):
        if n:
            metrics.secret_redactions.labels(kind=kind).inc(n)


# --- partie 3 : objet archivé (boucle principale) ------------------------------------------

async def build_archive(app: FastAPI, batch: AcceptedBatch) -> bytes:
    """CONTRAT (appelé par B avant d'écrire N1/N2/N3) : octets EXACTS de l'archive d'un lot.

    Les clés de lot sont enveloppées par la DEK de chaque sujet (créée si besoin). Pour un sujet
    déjà effacé, la clé de lot n'est conservée nulle part : ses données sont illisibles dès l'écriture,
    et ses lignes de la base chaude sont nettoyées.
    """
    keystore: KeyStore = app.state.keystore
    subject_keys = await keystore.resolve(batch.subjects)
    entries = [{"key_id": key.key_id, "wrapped": KeyStore.wrap_batch_key(key, batch_key, batch.batch_id),
                "sealed": sealed}
               for key, batch_key, sealed in zip(subject_keys, batch.batch_keys, batch.sealed_blocks)]
    erased = [key.subject_pseudo for key in subject_keys if key.destroyed]
    if erased:
        await scrub_hot(app, erased, batch.batch_id)
    header = {
        "format": ARCHIVE_FORMAT, "batch_id": batch.batch_id, "created_at": batch.created_at,
        "source_module": batch.source_module, "key_fingerprint": batch.key_fingerprint,
        "payload_hash": batch.payload_hash, "merkle_root": batch.merkle_root, "event_count": batch.event_count,
        "custody_seq": batch.custody_seq, "custody_hash": batch.custody_hash,
        "columns": list(ARCHIVE_COLUMNS),
        "encryption": {"algorithm": "AES-256-GCM", "sealed_columns": list(SEALED_COLUMNS),
                       "hierarchy": "HK_MASTER_KEY > KEK > DEK du sujet (subject_keys) > cle de lot > bloc du sujet",
                       "aad": "hk2026/block|<batch_id>|<k>"},
        "subjects": entries,
    }
    return b'{"header":' + _ENCODER.encode(header).encode("utf-8") + b',"events":' + batch.archive_events + b"}"


async def open_archive(app: FastAPI, document: dict[str, Any], log_ids: set[str]) -> dict[str, dict[str, Any] | None]:
    """Déchiffre les événements demandés de l'archive d'un lot ({"header", "events"}, voir
    storage.find_batch). None = illisible (sujet effacé). Réservé aux accès doublement approuvés."""
    header = document["header"]
    batch_id = header["batch_id"]
    columns = header["columns"]
    rows = {i: dict(zip(columns, row)) for i, row in enumerate(document["events"]) if row[0] in log_ids}
    slots = {row["k"] for row in rows.values()}
    subject_keys = await app.state.keystore.by_key_ids({header["subjects"][k]["key_id"] for k in slots})
    personal: dict[int, dict[str, Any]] = {}
    for k in slots:
        entry = header["subjects"][k]
        key: SubjectKey | None = subject_keys.get(entry["key_id"])
        batch_key = KeyStore.unwrap_batch_key(key, entry["wrapped"], batch_id) if key else None
        if batch_key is None:
            continue                                    # sujet effacé : clé détruite
        try:
            block = AESGCM(batch_key).decrypt(_BLOCK_NONCE, base64.b64decode(entry["sealed"]), _block_aad(batch_id, k))
        except (InvalidTag, ValueError):
            log.warning("bloc chiffré illisible (lot %s, place %s)", batch_id, k)
            continue
        for item in json.loads(block):
            personal[item[0]] = dict(zip(SEALED_COLUMNS[1:], item[1:]))
    return {row["log_id"]: ({**{c: v for c, v in row.items() if c != "k"}, **personal[i]} if i in personal else None)
            for i, row in rows.items()}


# --- partie 5 : crypto-effacement --------------------------------------------------------

async def scrub_hot(app: FastAPI, subject_pseudos: list[str], batch_id: str | None = None) -> int:
    """Retire de la base chaude les pseudonymes et le texte des événements de ces sujets."""
    query = ("UPDATE events SET src_ip_pseudo = NULL, dst_ip_pseudo = NULL, actor_pseudo = NULL,"
             " subject_pseudo = NULL, content_masked = %s WHERE subject_pseudo = ANY(%s)")
    args: list[Any] = [ERASED_MARK, subject_pseudos]
    if batch_id:
        query += " AND batch_id = %s"
        args.append(batch_id)
    async with app.state.db.connection() as conn:
        cur = await conn.execute(query, args)
        return cur.rowcount


def _valid_subject_id(subject_id: str) -> bool:
    return 0 < len(subject_id) <= SUBJECT_ID_MAX and subject_id.isprintable()


def _proof(erased_at: datetime, pseudo: str, key_id: str, scrubbed: int) -> dict[str, Any]:
    proof = {"erased_at": erased_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
             "subject_pseudo": pseudo, "destroyed_key_id": key_id, "hot_rows_scrubbed": scrubbed,
             "approvals": "A+B", "worm_objects_modified": 0, "custody_chain_modified": False}
    return {**proof, "proof_hash": hklib.sha256_hex(hklib.canonical_json(proof))}


async def _existing_proof(conn, pseudo: str) -> dict[str, Any] | None:
    row = await (await conn.execute(
        "SELECT erased_at, key_id, hot_rows_scrubbed, proof_hash FROM privacy_erasures WHERE subject_pseudo = %s",
        (pseudo,))).fetchone()
    if row is None:
        return None
    proof = _proof(row[0], pseudo, str(row[1]), row[2])
    return proof if proof["proof_hash"] == row[3] else {**proof, "proof_hash_mismatch": True}


async def erase(request: Request, subject_id: str) -> JSONResponse:
    """POST /privacy/erase/{subject_id} : Bearer HK_JURY_TOKEN + X-HK-Approval-A + X-HK-Approval-B."""
    app, settings = request.app, request.app.state.settings
    pool = app.state.db

    async def refuse(status: int, why: str, detail: str) -> JSONResponse:
        metrics.privacy_erasure.labels(result="denied").inc()
        await audit.write(pool, "erase", "denied", role="jury", details={"denied": why})
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        return JSONResponse({"detail": detail}, status_code=status, headers=headers)

    if not security.bearer_ok(request, settings.jury_token):
        return await refuse(401, "token", "jeton Bearer du jury exigé")
    a_ok, b_ok = security.approvals(request, settings.approval_a, settings.approval_b)
    if not (a_ok and b_ok):
        return await refuse(403, "approval", "les deux approbations (X-HK-Approval-A et X-HK-Approval-B) sont exigées")
    if not _valid_subject_id(subject_id):
        return JSONResponse({"detail": "identifiant de sujet invalide"}, status_code=422)

    pseudo = subject_pseudonym(settings.hmac_key, subject_id)
    keystore: KeyStore = app.state.keystore
    try:
        async with keystore.lock:            # aucune DEK de ce sujet ne peut être remise en cache pendant ce temps
            async with pool.connection() as conn:
                async with conn.transaction():
                    row = await (await conn.execute(
                        "SELECT key_id, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
                        (pseudo,))).fetchone()
                    if row is not None and row[1] is not None:
                        proof = await _existing_proof(conn, pseudo)
                        entry = await audit.append(conn, "erase", "success", role="jury",
                                                   details={"subject_pseudo": pseudo, "already_erased": True})
                        already = True
                    else:
                        already = False
                        erased_at = datetime.now(timezone.utc)
                        if row is None:
                            # Sujet encore inconnu : pierre tombale, ses futures données seront illisibles.
                            key_id = str(uuid.uuid4())
                            await conn.execute(
                                "INSERT INTO subject_keys (subject_pseudo, key_id, wrapped_key, destroyed_at)"
                                " VALUES (%s, %s, NULL, %s)", (pseudo, key_id, erased_at))
                        else:
                            key_id = str(row[0])
                            await conn.execute(
                                "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = %s WHERE subject_pseudo = %s",
                                (erased_at, pseudo))
                        scrubbed = (await conn.execute(
                            "UPDATE events SET src_ip_pseudo = NULL, dst_ip_pseudo = NULL, actor_pseudo = NULL,"
                            " subject_pseudo = NULL, content_masked = %s WHERE subject_pseudo = %s",
                            (ERASED_MARK, pseudo))).rowcount
                        proof = _proof(erased_at, pseudo, key_id, scrubbed)
                        await conn.execute(
                            "INSERT INTO privacy_erasures (erased_at, subject_pseudo, key_id, hot_rows_scrubbed,"
                            " approvals, proof_hash) VALUES (%s, %s, %s, %s, 'A+B', %s)",
                            (erased_at, pseudo, key_id, scrubbed, proof["proof_hash"]))
                        entry = await audit.append(conn, "erase", "success", role="jury", details={
                            "subject_pseudo": pseudo, "destroyed_key_id": key_id, "hot_rows_scrubbed": scrubbed,
                            "proof_hash": proof["proof_hash"]})
            keystore.forget(pseudo)
    except Exception:  # noqa: BLE001
        log.exception("effacement impossible")
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit.write(pool, "erase", "failed", role="jury", details={"subject_pseudo": pseudo})
        return JSONResponse({"detail": "effacement impossible pour le moment, rien n'a été modifié"},
                            status_code=503, headers={"Retry-After": "2"})

    entry.count()
    if not already:
        metrics.privacy_erasure.labels(result="success").inc()
        # Un lot validé pendant l'effacement a pu écrire ses lignes après le nettoyage : second passage.
        asyncio.get_running_loop().call_later(
            RESCRUB_DELAY_S, lambda: asyncio.ensure_future(_rescrub(app, pseudo)))
    return JSONResponse({"status": "erased", "already_erased": already, "subject_pseudo": pseudo,
                         "audit_seq": entry.seq, "proof": proof}, status_code=200)


async def _rescrub(app: FastAPI, pseudo: str) -> None:
    try:
        await scrub_hot(app, [pseudo])
    except Exception:  # noqa: BLE001
        log.warning("second nettoyage de la base chaude reporté", exc_info=True)


async def status(request: Request, subject_id: str) -> JSONResponse:
    """GET /privacy/status/{subject_id} : effacé ou non, avec la preuve. Ne dit PAS si des données
    existent pour un sujet non effacé (même réponse pour un sujet inconnu)."""
    app, settings = request.app, request.app.state.settings
    if not _valid_subject_id(subject_id):
        return JSONResponse({"detail": "identifiant de sujet invalide"}, status_code=422)
    pseudo = subject_pseudonym(settings.hmac_key, subject_id)
    async with app.state.db.connection() as conn:
        proof = await _existing_proof(conn, pseudo)
    await audit.write(app.state.db, "privacy_status", "allowed", details={"subject_pseudo": pseudo})
    if proof is None:
        return JSONResponse({"subject_pseudo": pseudo, "erased": False})
    return JSONResponse({"subject_pseudo": pseudo, "erased": True, "erased_at": proof["erased_at"], "proof": proof})


# --- cycle de vie --------------------------------------------------------------------------

async def start(app: FastAPI) -> list[asyncio.Task]:
    """Crée le magasin de clés (HK_MASTER_KEY dérivée en KEK). Aucune tâche de fond."""
    app.state.keystore = KeyStore(app.state.db, app.state.settings.master_key)
    metrics.privacy_erasure.labels(result="denied")
    return []


async def stop(app: FastAPI) -> None:
    """Rien à vider."""

