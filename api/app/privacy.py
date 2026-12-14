"""Partie 3 (nettoyage) et partie 5 (crypto-effacement) - responsable : C.

À faire : minimisation, pseudonymes HMAC, masquage des secrets (hk_secret_redactions_total),
chiffrement par sujet (subject_keys + HK_MASTER_KEY), POST /privacy/erase, GET /privacy/status.
"""

from functools import lru_cache

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import hklib
from .contracts import AcceptedBatch


@lru_cache(maxsize=200_000)
def _pseudonym(hmac_key: str, value: str) -> str:
    return hklib.pseudonym(hmac_key, value)


def clean_event(event: dict, hmac_key: str) -> dict:
    """CONTRAT (appelé par A pour chaque événement d'un lot accepté, dans un processus de calcul).

    Reçoit un événement VALIDÉ (event.schema.json) et renvoie EXACTEMENT ces colonnes de `events` :
        src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action, content_masked
    Fonction pure et rapide (appelée 15 000 fois par seconde) : pas de base, pas de réseau.
    Jamais d'identifiant ni de secret en clair dans le résultat.

    Squelette : pseudonymes HMAC ; free_text n'est PAS conservé (content_masked = None) tant que
    le masquage des secrets n'est pas codé.
    """
    return {
        "src_ip_pseudo": _pseudonym(hmac_key, event["src_ip"]),
        "dst_ip_pseudo": _pseudonym(hmac_key, event["dst_ip"]),
        "subject_pseudo": _pseudonym(hmac_key, event["subject_id"]),
        "actor_pseudo": _pseudonym(hmac_key, event["actor"]),
        "action": event["action"],
        "content_masked": None,
    }


async def build_archive(app: FastAPI, batch: AcceptedBatch) -> bytes:
    """CONTRAT (appelé par B avant d'écrire N1/N2/N3).

    Renvoie les octets EXACTS de l'objet archivé : lot nettoyé, données personnelles chiffrées
    avec la clé du sujet (créée dans subject_keys si besoin), secrets masqués.
    """
    raise NotImplementedError("partie 3 : objet archivé (responsable C)")


async def erase(request: Request, subject_id: str) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 5 de SUJET.md)"}, status_code=501)


async def status(request: Request, subject_id: str) -> JSONResponse:
    return JSONResponse({"detail": "non codé (partie 5 de SUJET.md)"}, status_code=501)
