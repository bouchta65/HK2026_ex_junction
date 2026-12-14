"""Partie 2 - réception des lots signés (POST /ingest/batch) + chaîne de garde. Responsable : A.

Les 7 contrôles sont appliqués dans l'ordre imposé par SUJET.md. Au premier échec, le lot est refusé
avec son code HTTP et rien n'est écrit dans `events`, `custody` ni MinIO : seule une preuve minimale
(date, batch_id, cause, code, expéditeur pseudonymisé) part dans `rejections`.

    1 structure  422   schéma JSON exact, 1 à 500 événements                 pipeline.py
    2 pow        429   bits comptés dans pipeline.py, DÉCISION ici (fenêtre exacte)
    3 hash       422   SHA-256(logs canoniques) == payload_hash              pipeline.py
    4 key        403   empreinte de la clé == HK_GENERATOR_KEY_FINGERPRINT   pipeline.py
    5 signature  403   ECDSA P-256/SHA-256 valide avec cette clé             pipeline.py
    6 clock      422   |created_at - maintenant| <= 120 s                    ici
    7 replay     409   batch_id ou contenu signé déjà accepté                ici (contraintes UNIQUE)

Choix de conception :
- calcul CPU dans un pool de processus : la boucle asyncio reste libre pour /health et /metrics ;
- un seul processus API : la fenêtre PoW et les compteurs Prometheus restent exacts ;
- rejeu atomique par contraintes UNIQUE : deux envois simultanés du même lot ne passent pas tous les deux ;
- le batch_id n'est pas signé : un même contenu signé (payload_hash) n'est accepté qu'une fois ;
- chaîne de garde sérialisée par un verrou consultatif transactionnel : aucune branche possible ;
- events + custody dans UNE transaction, validée par groupe (ChainWriter) : un échec ne laisse
  aucune trace, et une seule synchronisation disque couvre plusieurs lots ;
- refus écrits en arrière-plan par paquets : une inondation ne monopolise pas le pool de la base ;
- base indisponible : 503 + Retry-After, jamais 500.
"""

import asyncio
import logging
import multiprocessing
import time
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg import errors as pg_errors
from psycopg_pool import AsyncConnectionPool
from starlette.requests import ClientDisconnect

from . import hklib, pipeline, privacy, storage
from .contracts import AcceptedBatch
from .metrics import metrics
from .pipeline import Analysis, Rejected

log = logging.getLogger("hk.ingest")

MAX_BODY_BYTES = 4 * 1024 * 1024        # 500 événements x 4 Kio de free_text tiennent largement
CLOCK_TOLERANCE_S = 120
POW_WINDOW_S = 1.0
POW_SURGE_THRESHOLD = 20_000            # événements/s au-delà desquels 8 bits sont exigés
POW_BITS_NORMAL, POW_BITS_SURGE = 6, 8
CPU_WORKERS = 2                         # conteneur API à 1,5 vCPU : 2 processus de calcul + la boucle
CHAIN_LOCK_ID = 0x484B_2026_0001        # verrou consultatif de la tête de chaîne
REJECTION_QUEUE_MAX = 50_000
REJECTION_FLUSH_MAX = 1_000

_INSERT_CUSTODY = (
    "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash,"
    " merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, pow_difficulty)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s) RETURNING seq")


# --- point d'entrée du module (appelé par main.py) ---------------------------------

async def start(app: FastAPI) -> list[asyncio.Task]:
    # Séries 5xx créées à 0 : la case « Erreurs du serveur » (tableau A) affiche alors un vrai 0
    # au lieu de « pas de mesure » tant qu'aucune erreur ne s'est produite.
    for code in ("500", "503"):
        metrics.http_requests.labels(route="/ingest/batch", method="POST", code=code)
    metrics.batches.labels(result="error")
    app.state.ingestor = Ingestor(app)
    return await app.state.ingestor.start()


async def stop(app: FastAPI) -> None:
    await app.state.ingestor.stop()


async def handle(request: Request) -> JSONResponse:
    return await request.app.state.ingestor.handle(request)


# --- contrôle 2 : fenêtre glissante de la preuve de travail -----------------------

class PowWindow:
    """Événements reçus pendant les 1 000 dernières ms, lot courant compris.

    Un seul processus API et une seule boucle asyncio : aucun verrou nécessaire.
    """

    def __init__(self) -> None:
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _evict(self, now: float) -> None:
        cutoff = now - POW_WINDOW_S
        while self._entries and self._entries[0][0] <= cutoff:
            self._total -= self._entries.popleft()[1]

    def _bits(self) -> int:
        return POW_BITS_SURGE if self._total > POW_SURGE_THRESHOLD else POW_BITS_NORMAL

    def _publish(self) -> int:
        bits = self._bits()
        metrics.pow_window_events.set(self._total)
        metrics.pow_difficulty.set(bits)
        return bits

    def register(self, events: int) -> int:
        """Compte le lot courant et renvoie la difficulté exigée (bits)."""
        now = time.monotonic()
        self._evict(now)
        self._entries.append((now, events))
        self._total += events
        return self._publish()

    def current_bits(self) -> int:
        """Difficulté exigée à cet instant, sans compter de lot."""
        self._evict(time.monotonic())
        return self._bits()

    def tick(self) -> None:
        """Appelé périodiquement : la difficulté redescend après un pic, même sans trafic."""
        self._evict(time.monotonic())
        self._publish()


# --- preuves de refus, écrites par paquets -----------------------------------------

class RejectionWriter:
    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._queue: asyncio.Queue[tuple] = asyncio.Queue(REJECTION_QUEUE_MAX)

    async def record(self, batch_id: str | None, sender_pseudo: str, cause: str, code: int) -> None:
        # File bornée : si la base décroche, la pression remonte aux clients au lieu de saturer la mémoire.
        await self._queue.put((datetime.now(timezone.utc), batch_id, sender_pseudo, cause, code))

    async def run(self) -> None:
        while True:
            rows = [await self._queue.get()]
            while len(rows) < REJECTION_FLUSH_MAX and not self._queue.empty():
                rows.append(self._queue.get_nowait())
            await self._write(rows)

    async def _write(self, rows: list[tuple]) -> None:
        delay = 0.2
        while True:
            try:
                async with self._pool.connection(timeout=5) as conn:
                    async with conn.cursor() as cur:
                        await cur.executemany(
                            "INSERT INTO rejections (at, batch_id, sender_pseudo, cause, http_code)"
                            " VALUES (%s, %s, %s, %s, %s)", rows)
                return
            except Exception as exc:  # noqa: BLE001 - la base peut redémarrer : on garde les preuves
                log.warning("écriture des refus impossible (%s), nouvel essai", type(exc).__name__)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5.0)

    async def drain(self) -> None:
        rows = []
        while not self._queue.empty():
            rows.append(self._queue.get_nowait())
        if rows:
            await self._write(rows)


class _ServiceUnavailable(Exception):
    """Dépendance indisponible (base, pool de calcul) : 503, jamais 500."""


# --- contrôle 7 + écriture : validation groupée de la chaîne de garde --------------------

class ChainWriter:
    """Écrit les lots acceptés : lignes `events` + maillon `custody`, avec validation groupée.

    Pourquoi : la tête de chaîne doit être prise un lot à la fois, donc le verrou est tenu jusqu'au
    COMMIT, et un COMMIT de 500 lignes attend la synchronisation du WAL sur disque. Un lot par
    transaction plafonne alors l'ingestion à ~20 lots/s (mesuré : files d'attente sur le verrou
    consultatif pendant WALWrite/WALSync). Ici, UN écrivain prend tous les lots en attente et les
    écrit dans UNE transaction : un verrou, un COPY, une synchronisation disque pour le groupe.

    Garanties conservées :
    - chaque maillon est inséré sous un SAVEPOINT : un rejeu (contrainte UNIQUE sur batch_id ou
      payload_hash, y compris deux copies dans le même groupe) est annulé SEUL et répond 409 ;
      ses lignes `events` ne sont jamais écrites ;
    - les lignes `events` et les maillons du groupe sont validés ensemble ou pas du tout ;
    - le verrou consultatif reste pris : aucune branche même si un autre processus écrit un jour ;
    - une réponse 202 n'est rendue qu'APRÈS le COMMIT (écriture durable).
    """

    GROUP_MAX = 32

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._queue: asyncio.Queue[tuple[Analysis, asyncio.Future]] = asyncio.Queue()

    async def submit(self, a: Analysis) -> tuple[int, str]:
        """Renvoie (seq, current_hash) une fois le lot validé en base ; lève Rejected (409) sur rejeu."""
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        await self._queue.put((a, future))
        return await future

    async def run(self) -> None:
        while True:
            group = [await self._queue.get()]
            while len(group) < self.GROUP_MAX and not self._queue.empty():
                group.append(self._queue.get_nowait())
            await self._write_group(group)

    async def _write_group(self, group: list[tuple[Analysis, asyncio.Future]]) -> None:
        outcomes: list[tuple[asyncio.Future, Any]] = []
        try:
            async with self._pool.connection(timeout=5) as conn, conn.transaction():
                await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CHAIN_LOCK_ID,))
                cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                head = row[0] if row else hklib.GENESIS_HASH
                rows: list[bytes] = []
                for a, future in group:
                    current = hklib.custody_hash(head, a.batch_id, a.payload_hash, a.merkle_root, a.created_at,
                                                 a.source_module, a.pow_nonce, a.pow_difficulty)
                    try:
                        async with conn.transaction():          # SAVEPOINT
                            cur = await conn.execute(_INSERT_CUSTODY, (
                                a.batch_id, a.source_module, a.fingerprint, a.created_at, a.events,
                                a.payload_hash, a.merkle_root, head, current, a.pow_nonce, a.pow_difficulty))
                            (seq,) = await cur.fetchone()
                    except pg_errors.UniqueViolation as exc:
                        outcomes.append((future, self._unique_violation(exc)))
                        continue
                    head = current
                    rows.append(a.rows_copy)
                    outcomes.append((future, (seq, current)))
                if rows:
                    # COPY en une écriture : lignes déjà formatées et échappées par les processus de calcul.
                    async with conn.cursor() as cur, cur.copy(pipeline.COPY_SQL) as copy:
                        await copy.write(b"".join(rows))
        except Exception as exc:  # noqa: BLE001 - base indisponible : tout le groupe est annulé, 503
            log.error("écriture Hot impossible (%d lots) : %s", len(group), type(exc).__name__)
            outcomes = [(future, _ServiceUnavailable()) for _, future in group]
        for future, outcome in outcomes:                        # réponses APRÈS le COMMIT
            if future.done():
                continue
            if isinstance(outcome, Exception):
                future.set_exception(outcome)
            else:
                future.set_result(outcome)

    @staticmethod
    def _unique_violation(exc: pg_errors.UniqueViolation) -> Exception:
        constraint = getattr(exc.diag, "constraint_name", "") or ""
        if "batch_id" in constraint or "payload_hash" in constraint:
            return Rejected("replay", 409, "lot déjà accepté")
        log.error("violation d'unicité inattendue sur %s", constraint)
        return _ServiceUnavailable()


# --- orchestration ---------------------------------------------------------------

class Ingestor:
    def __init__(self, app: FastAPI) -> None:
        self.app = app
        self.settings = app.state.settings
        self.pool: AsyncConnectionPool = app.state.db
        self.window = PowWindow()
        self.rejections = RejectionWriter(self.pool)
        self.chain = ChainWriter(self.pool)
        self._trusted_fp = self.settings.generator_key_fingerprint.strip().lower()
        self._check_configuration()
        self._executor = self._new_executor()

    def _new_executor(self) -> ProcessPoolExecutor:
        # "spawn" : processus neufs, sans hériter de la boucle asyncio ni des sockets du parent.
        return ProcessPoolExecutor(max_workers=CPU_WORKERS, mp_context=multiprocessing.get_context("spawn"),
                                   initializer=pipeline.init_worker,
                                   initargs=(self.settings.hmac_key, self._trusted_fp))

    def _check_configuration(self) -> None:
        if not self._trusted_fp:
            log.error("HK_GENERATOR_KEY_FINGERPRINT absent : aucun lot ne pourra être accepté")
        if not self.settings.hmac_key:
            log.error("HK_HMAC_KEY absent : pseudonymisation impossible")
        if self.settings.generator_public_key_b64:
            try:
                if hklib.key_fingerprint(self.settings.generator_public_key_b64) != self._trusted_fp:
                    log.error("HK_GENERATOR_PUBLIC_KEY_B64 ne correspond pas à HK_GENERATOR_KEY_FINGERPRINT")
            except ValueError:
                log.error("HK_GENERATOR_PUBLIC_KEY_B64 n'est pas du Base64 valide")

    async def start(self) -> list[asyncio.Task]:
        # Lance les processus de calcul maintenant, pas au premier lot reçu.
        loop = asyncio.get_running_loop()
        await asyncio.gather(*(loop.run_in_executor(self._executor, pipeline.analyze, b"{}", POW_BITS_SURGE)
                               for _ in range(CPU_WORKERS)))

        async def tick() -> None:
            while True:
                self.window.tick()
                await asyncio.sleep(0.2)

        return [asyncio.create_task(tick()), asyncio.create_task(self.rejections.run()),
                asyncio.create_task(self.chain.run())]

    async def stop(self) -> None:
        await self.rejections.drain()           # aucune preuve de refus perdue à l'arrêt
        self._executor.shutdown(wait=False, cancel_futures=True)

    # -- requête HTTP -------------------------------------------------------------

    async def handle(self, request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        analysis: Analysis | None = None
        try:
            body = await self._read_body(request)
            received = time.perf_counter()      # réception complète du lot
            analysis = await self._analyze(body, self.window.current_bits())
            accepted = await self._decide(body, analysis)
        except Rejected as rej:
            await self._record_rejection(rej, analysis, client_ip)
            return JSONResponse({"status": "rejected", "cause": rej.cause, "detail": rej.detail, **rej.extra},
                                status_code=rej.code)
        except _ServiceUnavailable:
            metrics.batches.labels(result="error").inc()
            return JSONResponse({"status": "error", "detail": "service momentanément indisponible, réessayez"},
                                status_code=503, headers={"Retry-After": "1"})

        metrics.ingestion_seconds.observe(time.perf_counter() - received)   # écriture durable dans Hot faite
        metrics.batches.labels(result="accepted").inc()
        metrics.logs_accepted.inc(accepted.event_count)
        await self._hand_over(accepted)
        return JSONResponse({"status": "accepted", "batch_id": accepted.batch_id, "events": accepted.event_count,
                             "merkle_root": accepted.merkle_root, "custody_hash": accepted.custody_hash},
                            status_code=202)

    async def _read_body(self, request: Request) -> bytes:
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            raise Rejected("structure", 422, f"corps absent ou supérieur à {MAX_BODY_BYTES} octets")
        chunks, size = [], 0
        try:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_BODY_BYTES:
                    raise Rejected("structure", 422, f"corps supérieur à {MAX_BODY_BYTES} octets")
                chunks.append(chunk)
        except ClientDisconnect:
            raise Rejected("structure", 422, "corps incomplet") from None
        return b"".join(chunks)

    async def _analyze(self, body: bytes, min_bits: int) -> Analysis:
        try:
            return await asyncio.get_running_loop().run_in_executor(self._executor, pipeline.analyze, body, min_bits)
        except BrokenProcessPool:
            log.error("pool de calcul cassé : redémarrage")
            self._executor = self._new_executor()
            raise _ServiceUnavailable() from None

    async def _decide(self, body: bytes, a: Analysis) -> AcceptedBatch:
        # 1. structure
        if a.rejected and a.rejected[0] == "structure":
            raise Rejected(*a.rejected)
        metrics.logs_received.inc(a.events)

        # 2. preuve de travail, contre la fenêtre EXACTE (lot courant compris)
        required = self.window.register(a.events)
        if a.pow_bits < required:
            metrics.pow_validations.labels(result="rejected").inc()
            raise Rejected("pow", 429, "preuve de travail insuffisante", required_difficulty=required)
        metrics.pow_validations.labels(result="accepted").inc()
        if not a.checks_done:
            # Rare : la difficulté est redescendue entre l'envoi au pool et la décision.
            a = await self._analyze(body, 0)

        # 3, 4, 5 : premier échec relevé par le processus de calcul
        if a.rejected:
            raise Rejected(*a.rejected)

        # 6. fraîcheur, dans les deux sens
        if abs(time.time() - a.created_at_epoch) > CLOCK_TOLERANCE_S:
            raise Rejected("clock", 422, f"created_at hors de la fenêtre de ±{CLOCK_TOLERANCE_S} s")

        # 7. rejeu, puis écriture atomique (validation groupée, voir ChainWriter)
        seq, custody_hash = await self.chain.submit(a)
        privacy.count_redactions(a.redactions)          # secrets masqués d'un lot effectivement stocké
        return AcceptedBatch(
            batch_id=a.batch_id, created_at=a.created_at, source_module=a.source_module,
            payload_hash=a.payload_hash, merkle_root=a.merkle_root, merkle_leaves=a.merkle_leaves,
            custody_seq=seq, custody_hash=custody_hash, event_count=a.events, key_fingerprint=a.fingerprint,
            archive_events=a.archive_events, subjects=a.subjects, sealed_blocks=a.sealed_blocks,
            batch_keys=a.batch_keys)

    async def _hand_over(self, batch: AcceptedBatch) -> None:
        """Remet le lot accepté à l'archivage (B). Le lot est déjà accepté : aucune erreur ne remonte."""
        try:
            await storage.on_batch_accepted(self.app, batch)
        except Exception:  # noqa: BLE001
            log.exception("archivage du lot %s : échec signalé par storage.on_batch_accepted", batch.batch_id)

    async def _record_rejection(self, rej: Rejected, a: Analysis | None, client_ip: str) -> None:
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause=rej.cause).inc()
        if rej.cause == "structure" and a is not None:
            metrics.logs_received.inc(a.events)
        source_module = a.peek_source_module if a else ""
        batch_id = a.peek_batch_id if a else None
        sender = hklib.pseudonym(self.settings.hmac_key, f"{source_module}|{client_ip}")
        log.info("lot refusé cause=%s code=%s expéditeur=%s", rej.cause, rej.code, sender)
        await self.rejections.record(batch_id, sender, rej.cause, rej.code)
