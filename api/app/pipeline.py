"""Partie 2 - calculs PURS d'un lot, exécutés dans un pool de processus. Responsable : A.

Pourquoi des processus : analyser un lot de 500 événements (JSON, schéma, canonicalisation, Merkle,
signature, pseudonymes) coûte ~25 ms de CPU Python. Dans la boucle asyncio, ce coût plafonne l'API à
un cœur et retarde /health pendant un pic. Ici, la boucle principale ne garde que ce qui dépend d'un
état partagé : fenêtre PoW, horloge, rejeu, écriture en base.

Répartition des 7 contrôles (l'ordre imposé est respecté) :
    1 structure                  ici
    2 pow                        ici on COMPTE les bits ; la boucle principale DÉCIDE avec la fenêtre exacte
    3 hash, 4 key, 5 signature   ici, dans cet ordre, arrêt au premier échec
    6 clock, 7 replay            boucle principale (ingest.py)

Règle de sécurité : toutes les empreintes portent sur les objets JSON REÇUS, jamais sur un modèle
re-sérialisé. Le modèle Pydantic sert uniquement à VALIDER.
"""

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from typing import Annotated, Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from . import hklib, privacy

MAX_EVENTS = 500
PG_BIGINT_MAX = 2**63 - 1               # custody.pow_nonce est un bigint


# --- contrôle 1 : miroir strict de batch.schema.json et event.schema.json ---------------

_UUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
_DATETIME = (r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[Tt]([01]\d|2[0-3]):[0-5]\d:[0-5]\d"
             r"(\.\d{1,9})?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$")
_BASE64 = r"^[A-Za-z0-9+/]+={0,2}$"


def _text(min_length: int | None = None, max_length: int | None = None, pattern: str | None = None) -> Any:
    return Annotated[str, StringConstraints(min_length=min_length, max_length=max_length, pattern=pattern)]


class _Strict(BaseModel):
    # extra="forbid" = additionalProperties: false.
    # strict=True = aucune conversion implicite : ni "200" -> 200, ni true -> 1, ni 200.0 -> 200.
    model_config = ConfigDict(extra="forbid", strict=True)


class Event(_Strict):
    log_id: _text(pattern=_UUID)
    timestamp: _text(pattern=_DATETIME)
    source_type: Literal["http", "ssh", "db"]
    source_node: _text(1, 64)
    src_ip: _text(2, 45)
    dst_ip: _text(2, 45)
    subject_id: _text(1, 128)
    actor: _text(1, 128)
    action: _text(1, 512)
    status: Annotated[int, Field(ge=0, le=599)]
    free_text: _text(max_length=4096)
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]


class Envelope(_Strict):
    batch_id: _text(pattern=_UUID)
    created_at: _text(pattern=_DATETIME)
    source_module: _text(1, 64)
    public_key: _text(80, 1024, _BASE64)
    payload_hash: _text(pattern=r"^[0-9a-f]{64}$")
    signature: _text(80, 256, _BASE64)
    pow_challenge: _text(8, 128)
    pow_nonce: Annotated[int, Field(ge=0, le=PG_BIGINT_MAX)]
    pow_difficulty: Literal[6, 8]
    logs: Annotated[list[Event], Field(min_length=1, max_length=MAX_EVENTS)]


class Rejected(Exception):
    """Refus d'un lot au contrôle `cause`, avec le code HTTP `code`."""

    def __init__(self, cause: str, code: int, detail: str, **extra: Any) -> None:
        super().__init__(detail)
        self.cause, self.code, self.detail, self.extra = cause, code, detail, extra


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Une clé en double = deux lectures possibles du même lot selon le parseur : on refuse.
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("clé JSON dupliquée")
    return obj


def _reject_constant(name: str) -> Any:
    raise ValueError(f"constante JSON interdite : {name}")


def parse_rfc3339(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.upper())
    if parsed.tzinfo is None:
        raise ValueError("fuseau horaire manquant")
    return parsed


@dataclass(slots=True)
class Batch:
    raw: dict[str, Any]           # objet JSON reçu, tel quel : base de toutes les empreintes
    env: Envelope                 # vue validée (sert uniquement au contrôle de structure)
    created_at: datetime
    event_times: list[datetime]


def parse_batch(body: bytes) -> Batch:
    """Contrôle 1. Toute anomalie lève Rejected('structure', 422)."""
    try:
        raw = json.loads(body, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:  # JSON ou UTF-8 invalide, clé dupliquée, NaN, imbrication
        raise Rejected("structure", 422, f"JSON invalide ({type(exc).__name__})") from None
    if not isinstance(raw, dict):
        raise Rejected("structure", 422, "l'enveloppe doit être un objet JSON")
    try:
        env = Envelope.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors(include_url=False, include_input=False)[0]  # jamais la valeur reçue dans la réponse
        where = ".".join(str(part) for part in first["loc"])
        raise Rejected("structure", 422, f"schéma non respecté : {where} ({first['type']})") from None
    try:
        created_at = parse_rfc3339(env.created_at)
        event_times = [parse_rfc3339(event.timestamp) for event in env.logs]
    except ValueError:
        raise Rejected("structure", 422, "date-time invalide") from None
    return Batch(raw=raw, env=env, created_at=created_at, event_times=event_times)


# --- canonicalisation en une passe ------------------------------------------------------

# Mêmes options que hklib.canonical_json, mais un encodeur RÉUTILISÉ : json.dumps(...) avec des
# options en reconstruit un à chaque appel, soit 500 constructions par lot.
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_and_leaves(logs: list[dict[str, Any]]) -> tuple[bytes, list[bytes]]:
    """Renvoie (hklib.canonical_json(logs), hklib.merkle_leaves(logs)) en sérialisant chaque
    événement UNE seule fois : canonical(logs) == "[" + ",".join(canonical(e)) + "]".
    Équivalence vérifiée dans api/tests/test_ingest.py.
    """
    parts = [_ENCODER.encode(event).encode("utf-8") for event in logs]
    return b"[" + b",".join(parts) + b"]", [hashlib.sha256(part).digest() for part in parts]


# --- état d'un processus de calcul ------------------------------------------------------

_CONFIG: dict[str, str] = {}


def init_worker(hmac_key: str, trusted_fingerprint: str) -> None:
    """Initialiseur du pool : les secrets ne transitent qu'une fois, au démarrage du processus."""
    _CONFIG["hmac_key"] = hmac_key
    _CONFIG["trusted_fp"] = trusted_fingerprint


@lru_cache(maxsize=16)
def _load_key(public_key_b64: str) -> ec.EllipticCurvePublicKey:
    return hklib.load_public_key(public_key_b64)


@dataclass(slots=True)
class Analysis:
    """Résultat picklable renvoyé à la boucle principale. Ne contient aucun identifiant en clair."""
    rejected: tuple[str, int, str] | None = None     # premier contrôle raté parmi 1, 3, 4, 5
    peek_source_module: str = ""                     # identification de l'expéditeur d'un refus
    peek_batch_id: str | None = None
    events: int = 0
    pow_bits: int = 0
    checks_done: bool = False                        # contrôles 3 à 5 évalués ?
    batch_id: str = ""
    created_at: str = ""
    created_at_epoch: float = 0.0
    source_module: str = ""
    payload_hash: str = ""
    pow_nonce: int = 0
    pow_difficulty: int = 0
    fingerprint: str = ""
    merkle_root: str = ""
    merkle_leaves: tuple[str, ...] = ()
    rows_copy: bytes = b""                           # lignes `events` nettoyées, format COPY
    archive_events: bytes = b""                      # événements archivés, personnel chiffré (privacy)
    subjects: tuple[str, ...] = ()                   # pseudonymes des sujets (index "k" de l'archive)
    sealed_blocks: tuple[str, ...] = ()              # bloc chiffré de chaque sujet
    batch_keys: tuple[bytes, ...] = field(default=(), repr=False)   # clés de lot, mémoire seulement
    redactions: tuple[int, ...] = ()                 # secrets masqués par famille (redaction.KINDS)
    extra: dict[str, Any] = field(default_factory=dict)


def analyze(body: bytes, min_bits: int) -> Analysis:
    """Contrôles 1, (2), 3, 4, 5.

    `min_bits` = difficulté exigée connue au moment de l'envoi : en dessous, la suite est inutile
    (une inondation de faux lots coûte alors un parsing et un SHA-256, rien de plus). La boucle
    principale tranche ensuite avec la fenêtre exacte.
    """
    out = Analysis()
    try:
        batch = parse_batch(body)
    except Rejected as rej:
        out.rejected = (rej.cause, rej.code, rej.detail)
        _peek(body, out)
        return out

    env = batch.env
    out.peek_source_module, out.peek_batch_id = env.source_module, env.batch_id
    out.events, out.batch_id, out.source_module = len(env.logs), env.batch_id, env.source_module
    out.created_at, out.created_at_epoch = env.created_at, batch.created_at.timestamp()
    out.payload_hash, out.pow_nonce, out.pow_difficulty = env.payload_hash, env.pow_nonce, env.pow_difficulty

    # 2. preuve de travail sur le payload_hash ANNONCÉ : un seul SHA-256
    out.pow_bits = hklib.leading_zero_bits(hklib.pow_digest(env.pow_challenge, env.payload_hash, env.pow_nonce))
    if out.pow_bits < min_bits:
        return out

    out.checks_done = True
    logs = batch.raw["logs"]

    # 3. le contenu reçu correspond-il à l'empreinte annoncée ?
    canonical, leaves = canonical_and_leaves(logs)
    if not hmac.compare_digest(hklib.sha256_hex(canonical), env.payload_hash):
        out.rejected = ("hash", 422, "payload_hash ne correspond pas au contenu")
        return out

    # 4. la clé de l'enveloppe n'est pas une autorité : seule compte l'empreinte de confiance
    try:
        out.fingerprint = hklib.key_fingerprint(env.public_key)
    except ValueError:  # binascii.Error en hérite
        out.rejected = ("key", 403, "clé publique illisible")
        return out
    trusted = _CONFIG.get("trusted_fp", "")
    if not trusted or not hmac.compare_digest(out.fingerprint, trusted):
        out.rejected = ("key", 403, "clé publique non autorisée")
        return out

    # 5. signature ECDSA P-256/SHA-256 (DER) sur ces mêmes octets canoniques
    try:
        _load_key(env.public_key).verify(base64.b64decode(env.signature, validate=True), canonical,
                                         ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, binascii.Error, ValueError, TypeError):
        out.rejected = ("signature", 403, "signature invalide")
        return out

    out.merkle_root = hklib.merkle_root(leaves)
    out.merkle_leaves = tuple(leaf.hex() for leaf in leaves)
    cleaned = [privacy.clean_event(event, _CONFIG["hmac_key"]) for event in logs]
    out.rows_copy = event_rows_copy(env.batch_id, logs, cleaned, batch.event_times, out.merkle_leaves)
    out.archive_events, out.subjects, out.batch_keys, out.sealed_blocks = privacy.seal_events(env.batch_id, logs, cleaned)
    out.redactions = privacy.total_redactions(cleaned)
    return out


# --- lignes `events` au format COPY ---------------------------------------------------

# Ordre des colonnes de COPY_SQL, utilisé par ingest.py.
COPY_COLUMNS = ("log_id", "batch_id", "event_ts", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
                "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content_masked",
                "leaf_index", "leaf_hash")
COPY_SQL = f"COPY events ({', '.join(COPY_COLUMNS)}) FROM STDIN"

# Format texte de COPY : \ tabulation, saut de ligne et retour chariot échappés ; NUL (valide en
# JSON, refusé par Postgres) neutralisé, sinon un lot valide ferait échouer l'écriture.
_COPY_SPECIAL = re.compile(r"[\\\t\n\r\x00]")
_COPY_ESCAPES = str.maketrans({"\\": "\\\\", "\t": "\\t", "\n": "\\n", "\r": "\\r", "\x00": "�"})
_COPY_NULL = "\\N"


def _copy_text(value: str | None) -> str:
    """Champ texte libre (contrôlé par l'expéditeur). translate() est lent : on ne l'appelle que
    si la valeur contient réellement un caractère spécial (rare)."""
    if value is None:
        return _COPY_NULL
    return value.translate(_COPY_ESCAPES) if _COPY_SPECIAL.search(value) else value


def event_rows_copy(batch_id: str, logs: list[dict[str, Any]], cleaned: list[dict[str, Any]],
                    times: list[datetime], leaves_hex: tuple[str, ...]) -> bytes:
    """Lignes de la table `events` au format texte de COPY (le chemin d'insertion le moins coûteux
    pour la base : -30 % de CPU Postgres mesuré face à INSERT ... jsonb_to_recordset).

    Les colonnes d'identification et de contenu viennent de privacy.clean_event (`cleaned`,
    responsable C) : ce module ne décide jamais lui-même de ce qui est conservé en clair.
    """
    # Seuls source_node, action et content_masked sont du texte libre : le reste est validé par le
    # schéma (UUID, énumérations, entier, date) ou produit ici (HMAC et hash en hexadécimal, jamais
    # de caractère spécial). Un seul test par événement sur les trois champs libres réunis (7
    # recherches par ligne coûtaient ~4 ms par lot) ; l'échappement champ par champ reste l'exception.
    text, special = _copy_text, _COPY_SPECIAL.search
    lines = []
    for index, (event, clean, ts, leaf) in enumerate(zip(logs, cleaned, times, leaves_hex)):
        node, action, content = event["source_node"], clean["action"], clean["content_masked"]
        if content is None or special(node + action + content):
            node, action, content = text(node), text(action), text(content)
        lines.append("\t".join((
            event["log_id"], batch_id, ts.isoformat(), event["source_type"], node,
            clean["src_ip_pseudo"], clean["dst_ip_pseudo"], clean["subject_pseudo"], clean["actor_pseudo"],
            action, str(event["status"]), event["event_type"], content, str(index), leaf)))
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def _peek(body: bytes, out: Analysis) -> None:
    """Lecture tolérante d'un lot mal formé, uniquement pour identifier l'expéditeur du refus."""
    try:
        raw = json.loads(body)
    except (ValueError, RecursionError):
        return
    if not isinstance(raw, dict):
        return
    if isinstance(raw.get("source_module"), str):
        out.peek_source_module = raw["source_module"][:64]
    candidate = raw.get("batch_id")
    if isinstance(candidate, str) and _is_uuid(candidate):
        out.peek_batch_id = candidate          # un UUID bien formé seulement, jamais une chaîne arbitraire
    if isinstance(raw.get("logs"), list):
        out.events = min(len(raw["logs"]), MAX_EVENTS)


def _is_uuid(value: str) -> bool:
    parts = value.split("-")
    if [len(part) for part in parts] != [8, 4, 4, 4, 12]:
        return False
    try:
        int("".join(parts), 16)
    except ValueError:
        return False
    return True
