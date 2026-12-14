"""Partie 5 (recherche forensique) - responsable : C.

À faire : GET /forensics/search avec X-HK-Role / X-HK-Case-ID / X-HK-Reason, résultat masqué,
déchiffrement avec les deux approbations, limite d'export, preuve Merkle + historique de garde
(KIT/contracts/forensic-proof.schema.json), métriques hk_forensic_*.
"""

from fastapi import Request
from fastapi.responses import JSONResponse


async def search(request: Request) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 5 de SUJET.md)"}, status_code=501)
