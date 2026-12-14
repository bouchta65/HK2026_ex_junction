"""Partie 2 (réception des lots) + chaîne de garde et Merkle - responsable : A."""

import asyncio

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


async def start(app: FastAPI) -> list[asyncio.Task]:
    return []


async def stop(app: FastAPI) -> None:
    pass


async def handle(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 2 de SUJET.md)"}, status_code=501)
