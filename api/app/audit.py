"""Partie 5 (journal d'audit chaîné) - responsable : C.

À faire : append() chaîné (current_hash = SHA256(previous_hash + contenu)), GET /audit/access
filtré et paginé (rôle investigator), métriques hk_audit_entries_total, hk_chain_valid{chain="audit"}.
"""

from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse


async def append(conn: Any, action: str, result: str, *, role: str | None = None, case_id: str | None = None,
                 reason: str | None = None, details: dict | None = None) -> None:
    """CONTRAT (appelé par B pour les incidents d'intégrité, par C pour les accès et effacements).

    Ajoute une ligne chaînée à audit_log dans la transaction de `conn`.
    `details` ne contient jamais de donnée personnelle en clair.
    Squelette : ne fait rien.
    """


async def access(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 5 de SUJET.md)"}, status_code=501)
