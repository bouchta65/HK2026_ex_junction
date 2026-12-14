"""Partie 3 - archivage N1/N2/N3 et GET /storage/status - responsable : B.

Objet archivé : lots nettoyés, données personnelles chiffrées par sujet (privacy.build_archive),
jamais le lot reçu en clair.

    {"format": "hk2026-archive/2", "batches": [{"header": {...}, "events": [...]}, ...]}

Regroupement adaptatif (comme la validation groupée de la chaîne de garde) : un rédacteur prend
le premier lot en attente et tous ceux arrivés pendant la copie précédente (64 au plus).
    - charge faible : un objet par lot, nommé batches/<batch_id>.json (nom conseillé par le sujet) ;
    - forte charge : un objet pour plusieurs lots, batches/seg-<seq début>-<seq fin>.json.
Mesure qui impose ce choix : un MinIO limité à 0,25 vCPU absorbe ~20 écritures/s ; à 15 000
événements/s (30 lots/s), un objet par lot sur N1, plus objet + manifeste sur N2 et N3, en
demanderait 30 et 60 par seconde. Regroupés, il en faut 2 à 4.

Pour chaque objet :
    1. empreinte ATTENDUE (SHA-256, MD5, taille) écrite dans archive_objects AVANT toute copie :
       seule référence du vérificateur (partie 4), jamais une valeur lue dans N1 ;
    2. copies en parallèle : N1 (versionné), N2 et N3 (WORM COMPLIANCE), chacune avec le manifeste
       <clé>.manifest.json (par lot : feuilles Merkle, racine, payload_hash ; hash de l'objet).
       Le manifeste va aussi sur N1 : les trois nœuds ont alors le même nombre d'objets, ce que
       compare la case « N2 a rattrapé N1 » du tableau F ;
    3. résultat écrit UNE fois dans custody.storage de chaque lot, au format du socle :
       {"key", "sha256", ..., "n1": {"key", "version_id", "sha256", "etag", "at"}, "n2": ..., "n3": ...}

Pannes : un nœud qui échoue est marqué indisponible (disjoncteur) ; ses copies vont dans une file
de rattrapage, reconstruite depuis la base au démarrage. Dès que le nœud répond, les objets
manquants y sont recopiés depuis la mémoire ou depuis un autre nœud, après contrôle de leur
SHA-256 contre la valeur attendue. L'ingestion n'attend jamais l'archivage : un nœud en panne ne
provoque aucune erreur 5xx sur /ingest/batch.

Métriques : hk_replication_lag_seconds{node}, hk_replication_writes_total{node,result},
hk_replication_pending_objects{node} (lots dont la copie vers ce nœud n'est pas terminée).
"""

import asyncio
import hashlib
import io
import json
import logging
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import urllib3
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from minio import Minio
from minio.error import S3Error
from minio.helpers import md5sum_hash
from psycopg_pool import AsyncConnectionPool

from . import hklib, integrity, privacy
from .contracts import AcceptedBatch
from .metrics import NODES, metrics

log = logging.getLogger("hk.storage")

BUCKET = "logs"
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
WORM_NODES = ("n2", "n3")
ARCHIVE_FORMAT = "hk2026-archive/2"
MANIFEST_FORMAT = "hk2026-manifest/2"

ARCHIVE_WRITERS = 2               # objets en cours d'écriture en même temps
SEGMENT_MAX_BATCHES = 64
SEGMENT_MAX_BYTES = 32 * 1024 * 1024
# Une seule requête PUT par objet (jamais d'envoi en plusieurs parties) : l'ETag est alors le MD5 du
# contenu, ce que contrôlent l'archivage et le vérificateur. Au-dessus de 5 Mio, minio-py passerait
# sinon en « multipart » (ETag = MD5 des MD5 des parties).
SINGLE_PUT_MAX = 64 * 1024 * 1024
QUEUE_MAX = 4_000                 # ~800 Mo de lots chiffrés au pire ; au-delà, contre-pression
IO_THREADS = 16                   # appels MinIO bloquants
BLOB_CACHE_BYTES = 256 * 1024 * 1024   # objets gardés en mémoire pour le rattrapage
CATCHUP_INTERVAL_S = 1.0
CATCHUP_PARALLEL = 4
PROBE_TIMEOUT_S = 2.0
STATS_INTERVAL_S = 15.0
STATS_MAX_AGE_S = 5.0             # /storage/status recompte si la mesure est plus vieille
STATS_TIMEOUT_S = 5.0
RECORD_FLUSH_S = 0.05


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def object_key(batches: list[AcceptedBatch]) -> str:
    if len(batches) == 1:
        return f"batches/{batches[0].batch_id}.json"
    return f"batches/seg-{batches[0].custody_seq:012d}-{batches[-1].custody_seq:012d}.json"


def manifest_key(key: str) -> str:
    return key.removesuffix(".json") + ".manifest.json"


def manifest_entry(*, batch_id: str, payload_hash: str, merkle_root: str, merkle_leaves: list[str],
                   custody_seq: int, custody_hash: str, created_at: str, source_module: str,
                   event_count: int) -> dict[str, Any]:
    return {"batch_id": batch_id, "payload_hash": payload_hash, "merkle_root": merkle_root,
            "merkle_leaves": merkle_leaves, "custody_seq": custody_seq, "custody_hash": custody_hash,
            "created_at": created_at, "source_module": source_module, "event_count": event_count}


def build_manifest(key: str, object_sha256: str, object_size: int, entries: list[dict[str, Any]]) -> bytes:
    """Manifeste canonique et déterministe : reconstruit depuis la base, il donne les mêmes octets."""
    return hklib.canonical_json({"format": MANIFEST_FORMAT, "object_key": key, "object_sha256": object_sha256,
                                 "object_size": object_size, "batches": entries})


def manifest_matches(data: bytes, object_sha256: str, roots: dict[str, str]) -> bool:
    """Un manifeste relu n'est repris que s'il décrit l'objet attendu ET si, pour chaque lot, ses
    feuilles redonnent la racine Merkle de la chaîne de garde."""
    try:
        manifest = json.loads(data)
        entries = {e["batch_id"]: e for e in manifest["batches"]}
        if manifest["object_sha256"] != object_sha256 or set(entries) != set(roots):
            return False
        return all(entries[b]["merkle_root"] == root and
                   hklib.merkle_root([bytes.fromhex(h) for h in entries[b]["merkle_leaves"]]) == root
                   for b, root in roots.items())
    except (ValueError, KeyError, TypeError):
        return False


def find_batch(document: dict[str, Any], batch_id: str) -> dict[str, Any] | None:
    """Archive d'un lot dans un objet (un lot ou plusieurs)."""
    return next((b for b in document.get("batches", []) if b["header"]["batch_id"] == batch_id), None)


class S3Client(Minio):
    """Client MinIO pour le réseau interne : signature des en-têtes, intégrité du contenu par
    Content-MD5 (vérifié par MinIO, puis ETag contrôlé ici) au lieu d'un SHA-256 signé du corps,
    que MinIO devrait recalculer octet par octet sur 0,25 vCPU (mesuré : +20 % d'écritures/s)."""

    def _build_headers(self, host, headers, body, creds):
        headers = headers or {}
        if body and not headers.get("Content-MD5"):
            headers["Content-MD5"] = md5sum_hash(body)
        headers, date = super()._build_headers(host, headers, None, creds)
        if body:
            headers["Content-Length"] = str(len(body))
        if creds:
            headers["x-amz-content-sha256"] = "UNSIGNED-PAYLOAD"
        return headers, date


def make_client(host: str, user: str, password: str) -> Minio:
    """Délais courts : un nœud arrêté est détecté en secondes, pas en minutes."""
    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=2.0, read=30.0), maxsize=IO_THREADS, block=False,
        retries=urllib3.Retry(total=1, connect=0, backoff_factor=0.1, status_forcelist=(500, 502, 503, 504)))
    return S3Client(host, access_key=user, secret_key=password, secure=False, http_client=http)


def put_bytes(client: Minio, key: str, data: bytes, sha256: str | None = None):
    """La métadonnée sha256 est indicative : le vérificateur ne la lit JAMAIS (un pirate peut la
    changer en même temps que l'objet)."""
    if len(data) > SINGLE_PUT_MAX:
        raise ValueError(f"objet de {len(data)} octets : au-delà d'un envoi en une requête")
    return client.put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json",
                             metadata={"x-amz-meta-sha256": sha256} if sha256 else None, part_size=SINGLE_PUT_MAX)


def read_object(client: Minio, key: str, version_id: str | None = None) -> bytes:
    response = client.get_object(BUCKET, key, version_id=version_id)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


# --- état ---------------------------------------------------------------------------

@dataclass(slots=True)
class Segment:
    """Un objet archivé (un ou plusieurs lots) et ce qu'il faut pour le recopier."""
    key: str
    batch_ids: list[str]
    sha256: str
    md5: str
    size: int
    accepted_at: float                      # acceptation du lot le plus ancien (monotonic)
    data: bytes | None = None               # libéré quand toutes les copies sont faites
    manifest: bytes | None = None


@dataclass(slots=True)
class Node:
    name: str
    client: Minio
    up: bool = True
    pending: "OrderedDict[str, Segment]" = field(default_factory=OrderedDict)   # clé -> objet à copier
    in_flight: set[str] = field(default_factory=set)
    last_lag_s: float = 0.0
    last_sync_at: str | None = None

    def pending_batches(self) -> int:
        return sum(len(s.batch_ids) for s in self.pending.values())

    def lag(self, now: float) -> float:
        if self.pending:
            return max(0.0, now - min(s.accepted_at for s in self.pending.values()))
        return self.last_lag_s


class Recorder:
    """Fusionne les mises à jour de custody.storage et les écrit par paquets (une connexion).
    Une mise à jour ne touche aucune colonne indexée : PostgreSQL la fait « HOT », sans index."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool
        self._patches: dict[str, dict[str, Any]] = {}
        self._complete: set[str] = set()
        self._wake = asyncio.Event()

    def merge(self, batch_id: str, patch: dict[str, Any]) -> None:
        self._patches.setdefault(batch_id, {}).update(patch)
        self._wake.set()

    def complete(self, key: str) -> None:
        """L'objet est sur les trois nœuds : il sort de la file de rattrapage persistante."""
        self._complete.add(key)
        self._wake.set()

    async def run(self) -> None:
        while True:
            await self._wake.wait()
            await asyncio.sleep(RECORD_FLUSH_S)
            self._wake.clear()
            patches, self._patches = self._patches, {}
            complete, self._complete = self._complete, set()
            try:
                async with self.pool.connection() as conn:
                    async with conn.transaction():
                        if patches:
                            async with conn.cursor() as cur:
                                await cur.executemany(
                                    "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s",
                                    [(json.dumps(p), b) for b, p in patches.items()])
                        if complete:
                            await conn.execute("UPDATE archive_objects SET complete = true WHERE key = ANY(%s)",
                                               (list(complete),))
            except Exception as exc:  # noqa: BLE001 - base indisponible : on garde et on réessaie
                log.warning("custody.storage : écriture reportée (%s)", type(exc).__name__)
                for batch_id, patch in patches.items():
                    self._patches[batch_id] = {**patch, **self._patches.get(batch_id, {})}
                self._complete |= complete
                self._wake.set()
                await asyncio.sleep(1)


class Archiver:
    def __init__(self, app: FastAPI) -> None:
        settings = app.state.settings
        self.app = app
        self.pool: AsyncConnectionPool = app.state.db
        self.nodes = {n: Node(n, make_client(HOSTS[n], settings.minio_user, settings.minio_password)) for n in NODES}
        self.queue: asyncio.Queue[tuple[AcceptedBatch, float]] = asyncio.Queue(maxsize=QUEUE_MAX)
        self.io = ThreadPoolExecutor(max_workers=IO_THREADS, thread_name_prefix="minio")
        self.recorder = Recorder(self.pool)
        self.blob_bytes = 0
        self.archiving = 0                 # lots sortis de la file, copies pas encore terminées
        self.stats: dict[str, dict[str, Any]] = {}
        self._stats_lock = asyncio.Lock()
        self.unrecoverable = 0

    async def io_call(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self.io, fn, *args)

    # -- cycle de vie --------------------------------------------------------------

    async def start(self) -> list[asyncio.Task]:
        try:
            await self._restore_pending()
        except Exception:  # noqa: BLE001
            log.exception("file de rattrapage : reconstruction impossible au démarrage")
        tasks = [asyncio.create_task(self.recorder.run()), asyncio.create_task(self._catch_up_loop()),
                 asyncio.create_task(self._stats_loop())]
        tasks += [asyncio.create_task(self._writer()) for _ in range(ARCHIVE_WRITERS)]
        return tasks

    async def stop(self) -> None:
        self.io.shutdown(wait=False, cancel_futures=True)

    async def _restore_pending(self) -> None:
        """Copies manquantes enregistrées en base (panne, ou arrêt pendant un rattrapage)."""
        now = time.monotonic()
        async with self.pool.connection() as conn:
            rows = await (await conn.execute(
                "SELECT a.key, a.sha256, a.md5, a.size, a.batch_ids::text[],"
                " coalesce(c.storage ? 'n1', false), coalesce(c.storage ? 'n2', false), coalesce(c.storage ? 'n3', false)"
                " FROM archive_objects a LEFT JOIN custody c ON c.batch_id = a.batch_ids[1]"
                " WHERE NOT a.complete ORDER BY a.created_at")).fetchall()
            # Lots validés mais jamais mis en archive (arrêt entre le COMMIT et l'archivage) : voir README.
            self.unrecoverable = (await (await conn.execute(
                "SELECT count(*) FROM custody WHERE storage = '{}'::jsonb AND batch_id NOT IN"
                " (SELECT unnest(batch_ids) FROM archive_objects WHERE NOT complete)")).fetchone())[0]
        for key, sha256, md5, size, batch_ids, *done in rows:
            segment = Segment(key, list(batch_ids), sha256, md5, size, now)
            for node, ok in zip(self.nodes.values(), done):
                if not ok:
                    node.pending[key] = segment
        if rows:
            log.warning("rattrapage au démarrage : %s", {n: len(x.pending) for n, x in self.nodes.items()})
        self._publish()

    # -- archivage ----------------------------------------------------------------------

    async def submit(self, batch: AcceptedBatch) -> None:
        await self.queue.put((batch, time.monotonic()))
        self._publish()

    async def _writer(self) -> None:
        while True:
            items = [await self.queue.get()]
            size = len(items[0][0].archive_events)
            while len(items) < SEGMENT_MAX_BATCHES and size < SEGMENT_MAX_BYTES and not self.queue.empty():
                items.append(self.queue.get_nowait())
                size += len(items[-1][0].archive_events)
            self.archiving += len(items)
            try:
                await self._archive(items)
            except Exception:  # noqa: BLE001 - un objet ne doit jamais arrêter l'archiveur
                log.exception("archivage de %d lot(s) : échec", len(items))
            finally:
                self.archiving -= len(items)
                for _ in items:
                    self.queue.task_done()
                self._publish()

    async def _archive(self, items: list[tuple[AcceptedBatch, float]]) -> None:
        batches = [batch for batch, _ in items]
        parts = [await privacy.build_archive(self.app, batch) for batch in batches]
        data = b'{"format":"' + ARCHIVE_FORMAT.encode() + b'","batches":[' + b",".join(parts) + b"]}"
        key = object_key(batches)
        sha256, md5 = hashlib.sha256(data).hexdigest(), hashlib.md5(data, usedforsecurity=False).hexdigest()
        manifest = build_manifest(key, sha256, len(data), [manifest_entry(
            batch_id=b.batch_id, payload_hash=b.payload_hash, merkle_root=b.merkle_root,
            merkle_leaves=list(b.merkle_leaves), custody_seq=b.custody_seq, custody_hash=b.custody_hash,
            created_at=b.created_at, source_module=b.source_module, event_count=b.event_count) for b in batches])
        segment = Segment(key, [b.batch_id for b in batches], sha256, md5, len(data),
                          min(t for _, t in items), data, manifest)
        # Empreinte attendue durable AVANT la première copie : aucun objet ne peut exister dans un
        # nœud sans que sa valeur de référence soit en base, même après un arrêt brutal.
        async with self.pool.connection() as conn:
            await conn.execute(
                "INSERT INTO archive_objects (key, sha256, md5, size, batch_ids) VALUES (%s, %s, %s, %s, %s::uuid[])"
                " ON CONFLICT (key) DO NOTHING", (key, sha256, md5, len(data), segment.batch_ids))

        results = await asyncio.gather(*(self._copy(node, segment) for node in self.nodes.values()))
        at = utc_now_iso()
        copies = {node.name: self._entry(segment, version, at)
                  for node, (ok, version) in zip(self.nodes.values(), results) if ok}
        base = {"key": key, "sha256": sha256, "md5": md5, "size": len(data)}
        for i, batch_id in enumerate(segment.batch_ids):       # UNE écriture par lot, toutes copies comprises
            self.recorder.merge(batch_id, {**base, "segment": {"index": i, "batches": len(batches)}, **copies})
        if "n1" in copies:
            integrity.expect(self.app, key, sha256, md5, segment.batch_ids, len(data))
        if len(copies) == len(self.nodes):
            self.recorder.complete(key)
            segment.data = segment.manifest = None
        else:
            self._account(segment)

    @staticmethod
    def _entry(segment: Segment, version_id: str | None, at: str) -> dict[str, Any]:
        return {"key": segment.key, "sha256": segment.sha256, "etag": segment.md5, "version_id": version_id, "at": at}

    async def _copy(self, node: Node, segment: Segment) -> tuple[bool, str | None]:
        if not node.up:
            node.pending[segment.key] = segment
            return False, None
        try:
            version_id = await self._put(node, segment)
        except Exception as exc:  # noqa: BLE001
            self._mark_down(node, exc)
            node.pending[segment.key] = segment
            return False, None
        node.last_lag_s = time.monotonic() - segment.accepted_at
        node.last_sync_at = utc_now_iso()
        return True, version_id

    async def _put(self, node: Node, segment: Segment) -> str | None:
        """Écrit l'objet (et le manifeste sur N2/N3) ; renvoie la version. Lève en cas d'échec."""
        try:
            result = await self.io_call(put_bytes, node.client, segment.key, segment.data, segment.sha256)
            if result.etag.strip('"') != segment.md5:
                raise IOError(f"{node.name}: ETag inattendu pour {segment.key}")
            await self.io_call(put_bytes, node.client, manifest_key(segment.key), segment.manifest, None)
        except Exception:
            metrics.replication_writes.labels(node=node.name, result="failed").inc()
            raise
        metrics.replication_writes.labels(node=node.name, result="ok").inc()
        return result.version_id

    def _record(self, node: Node, segment: Segment, version_id: str | None) -> None:
        """Copie de rattrapage terminée sur `node` (les autres nœuds sont déjà enregistrés)."""
        at = utc_now_iso()
        node.last_sync_at = at
        base = {"key": segment.key, "sha256": segment.sha256, "md5": segment.md5, "size": segment.size}
        for batch_id in segment.batch_ids:
            self.recorder.merge(batch_id, {**base, node.name: self._entry(segment, version_id, at)})
        if node.name == "n1":
            integrity.expect(self.app, segment.key, segment.sha256, segment.md5, segment.batch_ids, segment.size)
        if not any(segment.key in n.pending and n is not node for n in self.nodes.values()):
            self.recorder.complete(segment.key)

    def _mark_down(self, node: Node, exc: Exception) -> None:
        if node.up:
            log.error("stockage %s indisponible (%s) : copies mises en file de rattrapage", node.name, type(exc).__name__)
        node.up = False
        metrics.storage_healthy.labels(node=node.name).set(0)

    def _account(self, segment: Segment) -> None:
        """Garde les octets en mémoire pour le rattrapage, dans la limite du budget."""
        self.blob_bytes += segment.size + len(segment.manifest or b"")
        if self.blob_bytes <= BLOB_CACHE_BYTES:
            return
        for node in self.nodes.values():                 # au-delà : relus plus tard sur un autre nœud
            for old in node.pending.values():
                if old.data is not None and self.blob_bytes > BLOB_CACHE_BYTES:
                    self.blob_bytes -= old.size + len(old.manifest or b"")
                    old.data = old.manifest = None

    def _release(self, segment: Segment) -> None:
        if segment.data is not None and not any(segment.key in n.pending for n in self.nodes.values()):
            self.blob_bytes -= segment.size + len(segment.manifest or b"")
            segment.data = segment.manifest = None

    def waiting(self) -> int:
        """Lots acceptés dont les copies ne sont pas encore lancées ou terminées."""
        return self.queue.qsize() + self.archiving

    def _publish(self) -> None:
        now, queued = time.monotonic(), self.waiting()
        oldest_queued = now - self.queue._queue[0][1] if self.queue.qsize() else 0.0   # noqa: SLF001
        for node in self.nodes.values():
            metrics.replication_pending.labels(node=node.name).set(node.pending_batches() + queued)
            metrics.replication_lag.labels(node=node.name).set(round(max(node.lag(now), oldest_queued), 3))

    # -- rattrapage ------------------------------------------------------------------

    async def _catch_up_loop(self) -> None:
        while True:
            for node in self.nodes.values():
                try:
                    if not node.up:
                        await self._probe(node)
                    if node.up and node.pending:
                        await self._catch_up(node)
                except Exception:  # noqa: BLE001
                    log.exception("rattrapage %s : passage interrompu", node.name)
            self._publish()
            await asyncio.sleep(CATCHUP_INTERVAL_S)

    async def _probe(self, node: Node) -> None:
        try:
            ok = await asyncio.wait_for(self.io_call(node.client.bucket_exists, BUCKET), PROBE_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            return
        if ok:
            log.warning("stockage %s de retour : rattrapage de %d objet(s)", node.name, len(node.pending))
            node.up = True
            metrics.storage_healthy.labels(node=node.name).set(1)

    async def _catch_up(self, node: Node) -> None:
        batch = [s for k, s in node.pending.items() if k not in node.in_flight][:CATCHUP_PARALLEL * 4]
        semaphore = asyncio.Semaphore(CATCHUP_PARALLEL)

        async def one(segment: Segment) -> None:
            async with semaphore:
                if not node.up:
                    return
                node.in_flight.add(segment.key)
                try:
                    if segment.data is None and not await self._recover(segment, exclude=node.name):
                        return
                    version_id = await self._already_there(node, segment)
                    if version_id is False:
                        version_id = await self._put(node, segment)
                    self._record(node, segment, version_id)
                    node.pending.pop(segment.key, None)
                    node.last_lag_s = time.monotonic() - segment.accepted_at
                    self._release(segment)
                except Exception as exc:  # noqa: BLE001
                    self._mark_down(node, exc)
                finally:
                    node.in_flight.discard(segment.key)

        await asyncio.gather(*(one(s) for s in batch))

    async def _already_there(self, node: Node, segment: Segment) -> str | None | bool:
        """Une copie a pu aboutir juste avant la panne : on ne la réécrit pas (sur un nœud WORM, ce
        serait une version de plus). Renvoie la version trouvée, ou False s'il faut écrire."""
        try:
            stat = await self.io_call(node.client.stat_object, BUCKET, segment.key)
        except S3Error as exc:
            if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
                return False
            raise
        if stat.etag.strip('"') != segment.md5:
            return False
        try:
            await self.io_call(node.client.stat_object, BUCKET, manifest_key(segment.key))
        except S3Error:
            await self.io_call(put_bytes, node.client, manifest_key(segment.key), segment.manifest, None)
        return stat.version_id

    async def _recover(self, segment: Segment, exclude: str) -> bool:
        """Relit l'objet sur un autre nœud (version enregistrée) et le contrôle contre l'empreinte
        attendue ; manifeste repris d'un pair s'il est conforme, sinon reconstruit depuis la base."""
        async with self.pool.connection() as conn:
            rows = await (await conn.execute(
                "SELECT batch_id::text, storage, payload_hash, merkle_root, seq, current_hash, created_at,"
                " source_module, event_count FROM custody WHERE batch_id = ANY(%s::uuid[]) ORDER BY seq",
                (segment.batch_ids,))).fetchall()
        if not rows:
            return False
        recorded = rows[0][1]
        data = None
        for source in ("n1", "n3", "n2"):
            if source == exclude or source not in recorded or not self.nodes[source].up:
                continue
            version = recorded[source].get("version_id") if source in WORM_NODES else None
            try:
                candidate = await self.io_call(read_object, self.nodes[source].client, segment.key, version)
            except Exception:  # noqa: BLE001
                continue
            if hashlib.sha256(candidate).hexdigest() == segment.sha256:
                data = candidate
                break
            log.error("rattrapage : copie %s de %s non conforme, ignorée", source, segment.key)
        if data is None:
            return False
        manifest = await self._manifest_for(segment, rows, exclude)
        if manifest is None:
            return False
        segment.data, segment.manifest = data, manifest
        self._account(segment)
        return True

    async def _manifest_for(self, segment: Segment, rows: list[tuple], exclude: str) -> bytes | None:
        roots = {r[0]: r[3] for r in rows}
        for peer in WORM_NODES:
            if peer != exclude and peer in rows[0][1] and self.nodes[peer].up:
                try:
                    data = await self.io_call(read_object, self.nodes[peer].client, manifest_key(segment.key))
                except Exception:  # noqa: BLE001
                    continue
                if manifest_matches(data, segment.sha256, roots):
                    return data
                log.error("rattrapage : manifeste %s de %s non conforme, ignoré", peer, segment.key)
        entries = []                                          # reconstruction depuis la base (< 24 h)
        async with self.pool.connection() as conn:
            for batch_id, _, payload_hash, merkle_root, seq, current_hash, created_at, source_module, count in rows:
                leaves = [r[0] for r in await (await conn.execute(
                    "SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))).fetchall()]
                if len(leaves) != count:
                    return None
                entries.append(manifest_entry(
                    batch_id=batch_id, payload_hash=payload_hash, merkle_root=merkle_root, merkle_leaves=leaves,
                    custody_seq=seq, custody_hash=current_hash, created_at=created_at, source_module=source_module,
                    event_count=count))
        return build_manifest(segment.key, segment.sha256, segment.size, entries)

    # -- état des nœuds (GET /storage/status) ------------------------------------------

    async def _stats_loop(self) -> None:
        while True:
            await self.refresh_stats()
            await asyncio.sleep(STATS_INTERVAL_S)

    async def refresh_stats(self, max_age_s: float = 0.0) -> None:
        """Recompte les nœuds dont la mesure a plus de `max_age_s` secondes (en parallèle)."""
        async def one(node: Node) -> None:
            if time.time() - self.stats.get(node.name, {}).get("measured_at", 0) <= max_age_s:
                return
            try:
                self.stats[node.name] = await asyncio.wait_for(self.io_call(
                    node_stats, node.client, node.name in WORM_NODES, self.app.state.settings.worm_retention_days),
                    STATS_TIMEOUT_S)
            except Exception:  # noqa: BLE001 - nœud indisponible : on garde la dernière mesure
                self.stats.setdefault(node.name, {})["stale"] = True

        async with self._stats_lock:
            await asyncio.gather(*(one(node) for node in self.nodes.values()))


def node_stats(client: Minio, worm: bool, retention_days: int) -> dict[str, Any]:
    """Comptage réel par listage du bucket (objets courants, versions, taille, dernier ajout)."""
    objects = versions = size = 0
    newest: datetime | None = None
    for obj in client.list_objects(BUCKET, recursive=True, include_version=True):
        versions += 1
        # minio-py renvoie is_latest sous forme de texte ("true" / "false") : "false" est vrai en Python.
        if obj.is_delete_marker or str(obj.is_latest).lower() != "true":
            continue
        objects += 1
        size += obj.size or 0
        if obj.last_modified and (newest is None or obj.last_modified > newest):
            newest = obj.last_modified
    lock_mode = retention_until = None
    if worm:
        lock_mode = client.get_object_lock_config(BUCKET).mode
        if newest is not None:
            retention_until = (newest + timedelta(days=retention_days)).isoformat().replace("+00:00", "Z")
    return {"object_count": objects, "version_count": versions, "size_bytes": size,
            "object_lock_mode": lock_mode, "retention_until": retention_until, "measured_at": time.time()}


# --- point d'entrée du module (appelé par main.py et ingest.py) ---------------------------

async def start(app: FastAPI) -> list[asyncio.Task]:
    app.state.archiver = Archiver(app)
    return await app.state.archiver.start()


async def stop(app: FastAPI) -> None:
    await app.state.archiver.stop()


async def on_batch_accepted(app: FastAPI, batch: AcceptedBatch) -> None:
    """CONTRAT (appelé par A après le COMMIT de events + custody) : met le lot en file d'archivage
    et rend la main aussitôt. N'attend que si la file est pleine (contre-pression, jamais de perte)."""
    await app.state.archiver.submit(batch)


async def status(request: Request) -> JSONResponse:
    """État réel de N1, N2, N3 (KIT/contracts/storage-status.schema.json)."""
    archiver: Archiver = request.app.state.archiver
    now = time.monotonic()

    async def live(node: Node) -> bool:
        try:
            return bool(await asyncio.wait_for(archiver.io_call(node.client.bucket_exists, BUCKET), PROBE_TIMEOUT_S))
        except Exception:  # noqa: BLE001
            return False

    healthy, _ = await asyncio.gather(asyncio.gather(*(live(node) for node in archiver.nodes.values())),
                                      archiver.refresh_stats(max_age_s=STATS_MAX_AGE_S))
    nodes = {}
    for node, ok in zip(archiver.nodes.values(), healthy):
        stats = archiver.stats.get(node.name, {})
        nodes[node.name] = {
            "healthy": ok and node.up,
            "object_count": stats.get("object_count", 0),
            "version_count": stats.get("version_count", 0),
            "size_bytes": stats.get("size_bytes", 0),
            "replication_lag_seconds": round(node.lag(now), 3),
            "last_sync_at": node.last_sync_at,
            "object_lock_mode": stats.get("object_lock_mode"),
            "retention_until": stats.get("retention_until"),
            "pending_batches": node.pending_batches() + archiver.waiting(),
            "counted_seconds_ago": round(time.time() - stats["measured_at"], 1) if "measured_at" in stats else None,
        }
        if stats.get("stale"):
            nodes[node.name]["counts_stale"] = True
    return JSONResponse({"timestamp": utc_now_iso(), "nodes": nodes, "unrecoverable_batches": archiver.unrecoverable})
