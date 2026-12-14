"""Partie 4 - détecter et réparer (GET /integrity/status, POST /integrity/verify) - responsable : B.

Référence : l'empreinte ATTENDUE de chaque objet est celle écrite dans custody.storage AVANT sa
copie (storage.py). Elle n'est JAMAIS relue dans N1 : un pirate qui modifie un objet N1 et le hash
« posé à côté » (métadonnée x-amz-meta-sha256) ne trompe pas le contrôle.

Un passage, toutes les min(HK_INTEGRITY_INTERVAL_SECONDS, 10) s :

    1. listage de N1 (versions courantes) : chaque objet connu est comparé à son ETag attendu.
       Toute réécriture par l'API S3 (nouvelle version) ou suppression est vue en un passage,
       quel que soit le nombre d'objets ;
    2. relecture complète (SHA-256 du contenu) : objets suspects, objets jamais relus, puis une
       rotation sur tous les autres (altération « sous » MinIO, directement sur disque), dans un
       budget d'octets par passage pour ne pas saturer N1 (0,25 vCPU) pendant la charge ;
    3. corruption : incident (integrity_incidents + audit_log), puis réparation immédiate :
       copie N2 (ou N3), dans la VERSION enregistrée à l'archivage, contrôlée contre l'empreinte
       attendue, écrite comme nouvelle version dans N1, relue et vérifiée ; incident clos et audité ;
    4. chaîne de garde recalculée (incrémental, intégral toutes les 5 min) : hk_chain_valid{custody}.

Un nœud injoignable n'est pas une corruption : rien n'est déclaré tant qu'on ne peut pas lire.
"""

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from minio.error import S3Error
from psycopg_pool import AsyncConnectionPool

from . import audit, hklib, security, storage
from .metrics import metrics

log = logging.getLogger("hk.integrity")

MAX_INTERVAL_S = 10
DEEP_READ_BYTES_PER_PASS = 24 * 1024 * 1024   # relectures complètes : budget d'un passage
DEEP_ROTATION_MIN_OBJECTS = 4                # la rotation avance toujours un peu, même en charge
READ_PARALLEL = 4
CHAIN_FULL_EVERY_S = 300
CHAIN_CHUNK = 5_000
MISSING = {"NoSuchKey", "NoSuchObject", "NoSuchVersion"}


@dataclass(slots=True)
class Expected:
    sha256: str
    etag: str
    size: int
    batch_ids: tuple[str, ...]


class Corrupt(Exception):
    def __init__(self, found_sha256: str | None) -> None:
        super().__init__(found_sha256)
        self.found_sha256 = found_sha256


class Verifier:
    def __init__(self, app: FastAPI) -> None:
        self.app = app
        self.pool: AsyncConnectionPool = app.state.db
        self.interval = max(1, min(app.state.settings.integrity_interval_s, MAX_INTERVAL_S))
        self.expected: "OrderedDict[str, Expected]" = OrderedDict()      # clé d'objet N1 -> attendu
        self.unverified: "OrderedDict[str, None]" = OrderedDict()
        self._rotation: list[str] = []
        self._lock = asyncio.Lock()
        self.last_pass: dict[str, Any] = {}
        self.last_pass_epoch: float | None = None
        self.restored = {"n2": 0, "n3": 0}
        self.chain = CustodyChain(self.pool)

    # -- registre des empreintes attendues ---------------------------------------------

    def expect(self, key: str, sha256: str, etag: str, size: int, batch_ids: list[str]) -> None:
        self.expected[key] = Expected(sha256, etag, size, tuple(batch_ids))
        self.unverified[key] = None

    async def load(self) -> None:
        async with self.pool.connection() as conn:
            rows = await (await conn.execute(
                "SELECT storage->'n1'->>'key', storage->>'sha256', storage->'n1'->>'etag',"
                " (storage->>'size')::bigint, array_agg(batch_id::text ORDER BY seq),"
                " bool_and(last_verified_at IS NOT NULL)"
                " FROM custody WHERE storage ? 'n1' GROUP BY 1, 2, 3, 4 ORDER BY min(seq)")).fetchall()
        for key, sha256, etag, size, batch_ids, verified in rows:
            self.expected[key] = Expected(sha256, etag, size or 0, tuple(batch_ids))
            if not verified:
                self.unverified[key] = None
        log.info("vérificateur : %d objet(s) N1 suivis", len(self.expected))

    # -- boucle -------------------------------------------------------------------

    async def run(self) -> None:
        try:
            await self.load()
        except Exception:  # noqa: BLE001
            log.exception("vérificateur : chargement initial impossible (les nouveaux objets restent suivis)")
        while True:
            started = time.monotonic()
            try:
                await self.verify_now()
            except Exception:  # noqa: BLE001
                log.exception("vérificateur : passage interrompu")
            await asyncio.sleep(max(0.5, self.interval - (time.monotonic() - started)))

    async def verify_now(self) -> dict[str, Any]:
        async with self._lock:              # un seul passage à la fois (tâche de fond ou /integrity/verify)
            return await self._pass()

    async def _pass(self) -> dict[str, Any]:
        started = time.perf_counter()
        archiver = self.app.state.archiver
        n1 = archiver.nodes["n1"]
        listing_ok = True
        try:
            listing = await archiver.io_call(list_latest, n1.client)
        except Exception:  # noqa: BLE001 - N1 injoignable : disponibilité, pas intégrité
            listing, listing_ok = {}, False

        suspects = [key for key, exp in self.expected.items() if listing_ok and listing.get(key) != exp.etag]
        to_read = self._plan(suspects)
        results = await self._read_all(to_read) if listing_ok else {}
        verified = [k for k, r in results.items() if r is True]
        corrupt = {k: r for k, r in results.items() if isinstance(r, Corrupt)}
        for key in verified:
            self.unverified.pop(key, None)
        if verified:
            await self._mark_verified([b for k in verified for b in self.expected[k].batch_ids])
        for key, problem in corrupt.items():
            await self._handle_corruption(key, problem.found_sha256)

        chain_ok = await self.chain.verify()
        duration = time.perf_counter() - started
        metrics.integrity_objects_verified.inc(len(results))
        metrics.integrity_verification_seconds.observe(duration)
        self.last_pass_epoch = time.time()
        metrics.integrity_last_verification.set(self.last_pass_epoch)
        self.last_pass = {
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "duration_seconds": round(duration, 3), "n1_reachable": listing_ok,
            "objects_tracked": len(self.expected), "objects_listed": len(listing),
            "etag_mismatches": len(suspects), "objects_reread": len(results),
            "corruptions": len(corrupt), "custody_chain_valid": chain_ok,
        }
        return self.last_pass

    def _plan(self, suspects: list[str]) -> list[str]:
        """Suspects d'abord (toujours relus), puis objets jamais relus (les plus récents d'abord),
        puis la rotation, dans le budget d'octets du passage."""
        plan, budget = list(suspects), DEEP_READ_BYTES_PER_PASS
        for key in reversed(self.unverified):
            exp = self.expected.get(key)
            if exp is None or key in plan:
                continue
            if exp.size > budget:
                break
            plan.append(key)
            budget -= exp.size
        rotated = 0
        while self.expected and (budget > 0 or rotated < DEEP_ROTATION_MIN_OBJECTS) and rotated < len(self.expected):
            if not self._rotation:
                self._rotation = list(self.expected)
            key = self._rotation.pop()
            if key in self.expected and key not in plan:
                plan.append(key)
                budget -= self.expected[key].size
            rotated += 1
        return plan

    async def _read_all(self, keys: list[str]) -> dict[str, bool | Corrupt]:
        archiver = self.app.state.archiver
        client = archiver.nodes["n1"].client
        semaphore = asyncio.Semaphore(READ_PARALLEL)
        results: dict[str, bool | Corrupt] = {}

        async def one(key: str) -> None:
            exp = self.expected.get(key)
            if exp is None:
                return
            async with semaphore:
                try:
                    data = await archiver.io_call(storage.read_object, client, key)
                except S3Error as exc:
                    if exc.code in MISSING:
                        results[key] = Corrupt(None)               # objet supprimé de N1
                    return                                         # autre erreur : prochain passage
                except Exception:  # noqa: BLE001
                    return
            found = hashlib.sha256(data).hexdigest()
            results[key] = True if found == exp.sha256 else Corrupt(found)

        await asyncio.gather(*(one(k) for k in keys))
        return results

    async def _mark_verified(self, batch_ids: list[str]) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                "UPDATE custody SET last_verified_at = now(),"
                " integrity_status = CASE WHEN integrity_status = 'pending' THEN 'valid' ELSE integrity_status END"
                " WHERE batch_id = ANY(%s::uuid[])", (batch_ids,))

    # -- incident et réparation ----------------------------------------------------------

    async def _handle_corruption(self, key: str, found_sha256: str | None) -> None:
        exp = self.expected[key]
        first = exp.batch_ids[0]
        details = {"batch_id": first, "batches": len(exp.batch_ids), "node": "n1", "object_key": key,
                   "expected_sha256": exp.sha256, "found_sha256": found_sha256}
        async with self.pool.connection() as conn:
            async with conn.transaction():
                row = await (await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256)"
                    " VALUES (%s, 'n1', %s, %s, %s) ON CONFLICT (node, object_key) WHERE status = 'open' DO NOTHING"
                    " RETURNING id", (first, key, exp.sha256, found_sha256))).fetchone()
                new = row is not None
                if new:
                    incident_id = row[0]
                    await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = ANY(%s::uuid[])",
                                       (list(exp.batch_ids),))
                    entry = await audit.append(conn, "integrity_incident", "detected", role="system",
                                               details={**details, "incident_id": incident_id})
                else:
                    incident_id = (await (await conn.execute(
                        "SELECT id FROM integrity_incidents WHERE node = 'n1' AND object_key = %s AND status = 'open'",
                        (key,))).fetchone())[0]
        if new:
            entry.count()
            metrics.integrity_incidents.inc()
            log.error("intégrité : objet N1 altéré (%s, incident %s)", key, incident_id)
        await self._repair(key, exp, incident_id)

    async def _repair(self, key: str, exp: Expected, incident_id: int) -> None:
        archiver = self.app.state.archiver
        n1 = archiver.nodes["n1"].client
        # Sur N2/N3, le verrou WORM protège une VERSION : on relit celle enregistrée à l'archivage,
        # jamais « la plus récente » (root peut empiler une nouvelle version par-dessus).
        async with self.pool.connection() as conn:
            row = await (await conn.execute("SELECT storage FROM custody WHERE batch_id = %s",
                                            (exp.batch_ids[0],))).fetchone()
        recorded = row[0] if row else {}
        tried_any = False
        for source in ("n2", "n3"):
            version_id = (recorded.get(source) or {}).get("version_id")
            try:
                data = await archiver.io_call(storage.read_object, archiver.nodes[source].client, key, version_id)
            except Exception:  # noqa: BLE001 - source indisponible : on essaie la suivante
                continue
            tried_any = True
            if hashlib.sha256(data).hexdigest() != exp.sha256:
                log.error("réparation : la copie %s de %s n'est pas conforme non plus", source, key)
                continue
            try:
                result = await archiver.io_call(storage.put_bytes, n1, key, data, exp.sha256)
                written = await archiver.io_call(storage.read_object, n1, key)
            except Exception:  # noqa: BLE001
                log.warning("réparation de %s : N1 injoignable, nouvel essai au prochain passage", key)
                return
            if hashlib.sha256(written).hexdigest() != exp.sha256:
                continue
            await self._close(key, exp, incident_id, "restored", source, result.version_id)
            metrics.restorations.labels(source=source, target="n1").inc()
            self.restored[source] += 1
            self.unverified.pop(key, None)
            log.warning("intégrité : %s réparé depuis %s (incident %s clos)", key, source, incident_id)
            return
        if tried_any:      # sources lisibles mais aucune conforme : intervention humaine nécessaire
            await self._close(key, exp, incident_id, "failed", None, None)

    async def _close(self, key: str, exp: Expected, incident_id: int, status: str,
                     source: str | None, version_id: str | None) -> None:
        patch = {"n1": {"key": key, "sha256": exp.sha256, "etag": exp.etag, "version_id": version_id,
                        "restored_from": source, "at": storage.utc_now_iso()}} if status == "restored" else {}
        async with self.pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("UPDATE integrity_incidents SET status = %s, resolved_at = now() WHERE id = %s",
                                   (status, incident_id))
                await conn.execute(
                    "UPDATE custody SET integrity_status = %s, storage = storage || %s::jsonb,"
                    " last_verified_at = CASE WHEN %s::text = 'restored' THEN now() ELSE last_verified_at END"
                    " WHERE batch_id = ANY(%s::uuid[])",
                    (status, hklib.canonical_json(patch).decode(), status, list(exp.batch_ids)))
                entry = await audit.append(conn, "restore", "success" if status == "restored" else "failed",
                                           role="system", details={
                                               "batch_id": exp.batch_ids[0], "batches": len(exp.batch_ids),
                                               "object_key": key, "incident_id": incident_id, "source": source,
                                               "target": "n1", "sha256": exp.sha256, "version_id": version_id})
        entry.count()


def list_latest(client) -> dict[str, str]:
    """Clé -> ETag des versions courantes sous batches/ dans N1 (sans les marqueurs de suppression).
    Les manifestes y figurent aussi ; seuls les objets du registre `expected` sont comparés."""
    return {obj.object_name: (obj.etag or "").strip('"')
            for obj in client.list_objects(storage.BUCKET, prefix="batches/", recursive=True)
            if not obj.is_delete_marker}


class CustodyChain:
    """Recalcule current_hash de chaque maillon avec hklib et vérifie le chaînage (aucune branche)."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool
        self.last_seq = 0
        self.last_hash = hklib.GENESIS_HASH
        self.valid = True
        self.broken_at: int | None = None
        self.links = 0
        self._last_full = 0.0

    async def verify(self) -> bool:
        if time.monotonic() - self._last_full > CHAIN_FULL_EVERY_S:
            self.last_seq, self.last_hash, self.valid, self.broken_at, self.links = 0, hklib.GENESIS_HASH, True, None, 0
            self._last_full = time.monotonic()
        while self.valid:
            async with self.pool.connection() as conn:
                rows = await (await conn.execute(
                    "SELECT seq, batch_id, payload_hash, merkle_root, created_at, source_module, pow_nonce,"
                    " pow_difficulty, previous_hash, current_hash FROM custody WHERE seq > %s ORDER BY seq LIMIT %s",
                    (self.last_seq, CHAIN_CHUNK))).fetchall()
            for seq, batch_id, payload_hash, merkle_root, created_at, source_module, nonce, bits, prev, current in rows:
                expected = hklib.custody_hash(prev, str(batch_id), payload_hash, merkle_root, created_at,
                                              source_module, nonce, bits)
                if prev != self.last_hash or current != expected:
                    self.valid, self.broken_at = False, seq
                    log.error("chaîne de garde rompue au maillon %s", seq)
                    break
                self.last_seq, self.last_hash = seq, current
                self.links += 1
            if len(rows) < CHAIN_CHUNK:
                break
            await asyncio.sleep(0)          # laisse respirer la boucle pendant un recalcul intégral
        metrics.chain_valid.labels(chain="custody").set(1 if self.valid else 0)
        return self.valid


# --- point d'entrée du module -------------------------------------------------------------

def expect(app: FastAPI, key: str, sha256: str, etag: str, batch_ids: list[str], size: int = 0) -> None:
    """CONTRAT (appelé par storage.py après chaque copie N1 réussie)."""
    verifier: Verifier | None = getattr(app.state, "verifier", None)
    if verifier is not None:
        verifier.expect(key, sha256, etag, size, batch_ids)


async def start(app: FastAPI) -> list[asyncio.Task]:
    app.state.verifier = Verifier(app)
    return [asyncio.create_task(app.state.verifier.run())]


async def stop(app: FastAPI) -> None:
    """Rien à vider : un passage interrompu est simplement refait au démarrage suivant."""


def _iso(moment) -> str | None:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if moment else None


async def _incident_summary(pool: AsyncConnectionPool) -> dict[str, Any]:
    async with pool.connection() as conn:
        counts = dict(await (await conn.execute(
            "SELECT status, count(*) FROM integrity_incidents GROUP BY status")).fetchall())
        recent = await (await conn.execute(
            "SELECT id, detected_at, batch_id, node, object_key, expected_sha256, found_sha256, status, resolved_at"
            " FROM integrity_incidents ORDER BY id DESC LIMIT 10")).fetchall()
    return {
        "total": sum(counts.values()), "open": counts.get("open", 0),
        "restored": counts.get("restored", 0), "failed": counts.get("failed", 0),
        "recent": [{"id": i, "detected_at": _iso(d), "batch_id": str(b) if b else None, "node": n, "object_key": k,
                    "expected_sha256": e, "found_sha256": f, "status": s, "resolved_at": _iso(r),
                    "repair_seconds": round((r - d).total_seconds(), 3) if r else None}
                   for i, d, b, n, k, e, f, s, r in recent],
    }


async def status(request: Request) -> JSONResponse:
    app = request.app
    verifier: Verifier = app.state.verifier
    return JSONResponse({
        "interval_seconds": verifier.interval,
        "last_verification": verifier.last_pass or None,
        "last_verification_age_seconds": (
            round(time.time() - verifier.last_pass_epoch, 1) if verifier.last_pass_epoch else None),
        "reference": "custody.storage.sha256 (jamais N1)",
        "incidents": await _incident_summary(app.state.db),
        "restorations": {f"{source}_to_n1": n for source, n in verifier.restored.items()},
        "chains": {"custody": {"valid": verifier.chain.valid, "links_checked": verifier.chain.links,
                               "broken_at_seq": verifier.chain.broken_at},
                   "audit": {"valid": app.state.audit_verifier.valid,
                             "broken_at_seq": app.state.audit_verifier.broken_at}},
    })


async def verify(request: Request) -> JSONResponse:
    """Vérification immédiate (Bearer HK_JURY_TOKEN). Même passage que la tâche de fond."""
    app = request.app
    if not security.bearer_ok(request, app.state.settings.jury_token):
        await audit.write(app.state.db, "integrity_verify", "denied", details={"denied": "token"})
        return JSONResponse({"detail": "jeton Bearer du jury exigé"}, status_code=401,
                            headers={"WWW-Authenticate": "Bearer"})
    result = await app.state.verifier.verify_now()
    await audit.write(app.state.db, "integrity_verify", "allowed", role="jury",
                      details={k: v for k, v in result.items() if isinstance(v, (int, str, bool))})
    return JSONResponse({"status": "verified", **result, "incidents": await _incident_summary(app.state.db)})
