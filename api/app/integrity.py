"""Partie 4 (détecter et réparer) - responsable : B.

À faire : vérificateur toutes les HK_INTEGRITY_INTERVAL_SECONDS s (hash attendu lu dans custody ou
le manifeste N2, jamais dans N1), réparation depuis N2, incidents + audit, métriques hk_integrity_*,
hk_restorations_total, hk_chain_valid{chain="custody"}.
"""

import asyncio

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


async def start(app: FastAPI) -> list[asyncio.Task]:
    """Démarre le vérificateur d'intégrité. Appelé au démarrage de l'API."""
    return []


async def stop(app: FastAPI) -> None:
    """Arrêt propre."""


async def status(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 4 de SUJET.md)"}, status_code=501)


async def verify(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 4 de SUJET.md)"}, status_code=501)
