"""Contrôles d'accès communs (parties 4 et 5) : jeton jury, approbations, en-têtes d'enquête.

Toutes les comparaisons de secrets sont à temps constant (hmac.compare_digest). Un secret de
configuration vide n'autorise JAMAIS rien (une variable oubliée ne doit pas ouvrir l'accès).
Aucune valeur reçue n'est renvoyée dans les messages d'erreur ni journalisée.
"""

import hmac
from dataclasses import dataclass

from fastapi import Request

INVESTIGATOR_ROLE = "investigator"
REASON_MIN, REASON_MAX = 20, 300
CASE_ID_MAX = 128


def secret_equals(received: str | None, expected: str) -> bool:
    if not expected or received is None:
        return False
    return hmac.compare_digest(received.encode("utf-8"), expected.encode("utf-8"))


def bearer_ok(request: Request, expected_token: str) -> bool:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    return scheme.lower() == "bearer" and secret_equals(token.strip(), expected_token)


def approvals(request: Request, approval_a: str, approval_b: str) -> tuple[bool, bool]:
    """(A valide, B valide). Les deux sont évaluées, sans court-circuit (temps constant)."""
    a = secret_equals(request.headers.get("x-hk-approval-a"), approval_a)
    b = secret_equals(request.headers.get("x-hk-approval-b"), approval_b)
    return a, b


def _printable(value: str) -> bool:
    return all(ch.isprintable() for ch in value)


@dataclass(frozen=True, slots=True)
class Investigator:
    role: str
    case_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class Denied:
    reason: str            # role | case | reason  (libellés de hk_forensic_denials_total)
    detail: str
    role: str | None       # valeurs tronquées, pour l'audit uniquement
    case_id: str | None
    justification: str | None


def check_investigator(request: Request) -> Investigator | Denied:
    """Les trois en-têtes obligatoires, contrôlés dans l'ordre rôle, dossier, justification."""
    role = (request.headers.get("x-hk-role") or "").strip()
    case_id = (request.headers.get("x-hk-case-id") or "").strip()
    reason = (request.headers.get("x-hk-reason") or "").strip()
    seen = (role[:32] or None, case_id[:CASE_ID_MAX] or None, reason[:REASON_MAX] or None)

    if role != INVESTIGATOR_ROLE:
        return Denied("role", f"en-tête X-HK-Role = {INVESTIGATOR_ROLE} exigé", *seen)
    if not case_id or len(case_id) > CASE_ID_MAX or not _printable(case_id):
        return Denied("case", f"en-tête X-HK-Case-ID exigé (1 à {CASE_ID_MAX} caractères imprimables)", *seen)
    if not (REASON_MIN <= len(reason) <= REASON_MAX) or not _printable(reason):
        return Denied("reason", f"en-tête X-HK-Reason exigé ({REASON_MIN} à {REASON_MAX} caractères)", *seen)
    return Investigator(role, case_id, reason)
