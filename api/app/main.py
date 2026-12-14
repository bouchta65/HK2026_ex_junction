"""API HK 2026 - Chronique de confiance : assemblage.

Ce fichier ne contient AUCUNE logique métier : il lit la configuration, ouvre les connexions,
démarre les tâches de fond de chaque module et délègue chaque route à son module.
Pour éviter les conflits Git, il ne change plus après la mise en place du squelette.

    Module               Responsable   Partie(s)
    app/ingest.py        A             2 (réception, PoW, rejeu) + chaîne de garde et Merkle
    app/pipeline.py      A             2 (calculs purs, exécutés dans un pool de processus)
    app/storage.py       B             3 (archivage N1/N2/N3, /storage/status)
    app/integrity.py     B             4 (vérificateur, réparation, /integrity/*)
    app/privacy.py       C             3 (nettoyage, pseudonymes, chiffrement) + 5 (effacement)
    app/redaction.py     C             3 (masquage des secrets, minimisation du texte libre)
    app/keystore.py      C             3 + 5 (clés par sujet, KEK dérivée de HK_MASTER_KEY)
    app/forensics.py     C             5 (/forensics/search)
    app/audit.py         C             5 (journal d'audit chaîné, /audit/access)
    app/security.py      commun        jeton jury, approbations, en-têtes d'enquête
    app/metrics.py       commun        toutes les métriques (noms imposés)
    app/hklib.py         organisation  calculs de référence (ne pas modifier)
"""

import asyncio
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg_pool import AsyncConnectionPool

from . import audit, forensics, ingest, integrity, privacy, storage
from .metrics import NODES, init_label_sets, metrics

BUCKET = "logs"
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


# Modules qui ont des tâches de fond : chacun expose `start(app) -> list[Task]` et `stop(app)`.
# Ordre de démarrage : journal et clés d'abord, archivage et vérification ensuite, et la réception
# (porte d'entrée) en dernier ; arrêt dans l'ordre inverse.
BACKGROUND_MODULES = (audit, privacy, storage, integrity, ingest)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password, secure=False)
        for node in NODES
    }
    init_label_sets()
    tasks = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app))]
    for module in BACKGROUND_MODULES:
        tasks += await module.start(app)
    yield
    for task in tasks:
        task.cancel()
    for module in reversed(BACKGROUND_MODULES):
        await module.stop(app)
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


# --- routes du socle ------------------------------------------------------------

@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- routes déléguées (une ligne chacune : la logique est dans le module) ------------

@app.post("/ingest/batch")                                 # A - partie 2
async def ingest_batch(request: Request):
    return await ingest.handle(request)


@app.get("/storage/status")                                # B - partie 3
async def storage_status(request: Request):
    return await storage.status(request)


@app.get("/integrity/status")                              # B - partie 4
async def integrity_status(request: Request):
    return await integrity.status(request)


@app.post("/integrity/verify")                             # B - partie 4
async def integrity_verify(request: Request):
    return await integrity.verify(request)


@app.get("/forensics/search")                              # C - partie 5
async def forensics_search(request: Request):
    return await forensics.search(request)


@app.post("/privacy/erase/{subject_id}")                   # C - partie 5
async def privacy_erase(request: Request, subject_id: str):
    return await privacy.erase(request, subject_id)


@app.get("/privacy/status/{subject_id}")                   # C - partie 5
async def privacy_status(request: Request, subject_id: str):
    return await privacy.status(request, subject_id)


@app.get("/audit/access")                                  # C - partie 5
async def audit_access(request: Request):
    return await audit.access(request)
