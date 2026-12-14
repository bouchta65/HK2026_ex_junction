"""Partie 3 (archivage) - responsable : B.

À faire : objet archivé dans N1, N2, N3 en moins de 5 s + manifeste dans N2/N3, file de
rattrapage quand un nœud tombe, métriques hk_replication_*, GET /storage/status.
"""

import asyncio

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .contracts import AcceptedBatch


async def start(app: FastAPI) -> list[asyncio.Task]:
    """Démarre les tâches de fond (réplication, rattrapage). Appelé au démarrage de l'API."""
    return []


async def stop(app: FastAPI) -> None:
    """Arrêt propre (vider les files en cours)."""


async def on_batch_accepted(app: FastAPI, batch: AcceptedBatch) -> None:
    """CONTRAT (appelé par A après le COMMIT de events + custody).

    Doit rendre la main vite (quelques ms) : l'archivage peut se faire en tâche de fond,
    tant que N1, N2, N3 sont écrits en moins de 5 s. Ne doit jamais lever d'exception
    vers l'appelant : le lot est déjà accepté.
    Squelette : ne fait rien (aucun objet MinIO).
    """


async def status(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 3 de SUJET.md)"}, status_code=501)
