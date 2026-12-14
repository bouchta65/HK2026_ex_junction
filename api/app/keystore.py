"""Clés de données par sujet (parties 3 et 5) - responsable : C.

Hiérarchie de clés (chiffrement d'enveloppe) :

    HK_MASTER_KEY ──HKDF──► KEK (jamais stockée)
        KEK ──AES-256-GCM──► DEK du sujet         table subject_keys.wrapped_key  (1 par sujet)
            DEK ──AES-256-GCM──► clé du lot pour ce sujet   en-tête de l'objet archivé (1 par lot et sujet)
                clé du lot ──AES-256-GCM──► données personnelles de chaque événement   objet archivé

Pourquoi un niveau « clé du lot » : le chiffrement des 500 événements se fait dans les processus de
calcul, AVANT de connaître la DEK (qui est en base). Le processus tire une clé aléatoire par sujet
et par lot ; la boucle principale l'enveloppe ensuite avec la DEK du sujet (une opération AES par
sujet du lot, pas par événement).

Crypto-effacement : `wrapped_key = NULL`. La DEK n'existe plus nulle part (ni en base, ni en mémoire,
la copie en cache est retirée), donc aucune clé de lot de ce sujet ne peut plus être ouverte, dans
aucune archive, même WORM. Les empreintes (Merkle, chaîne de garde, SHA-256 des objets) portent sur
des octets qui ne changent pas : elles restent valides.

Données authentifiées (AAD) à chaque niveau : un bloc chiffré ne peut pas être déplacé vers un autre
sujet, un autre lot ou un autre événement sans que le déchiffrement échoue.
"""

import asyncio
import base64
import logging
import os
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Iterable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from psycopg_pool import AsyncConnectionPool

log = logging.getLogger("hk.keystore")

NONCE_BYTES = 12
CACHE_MAX = 200_000          # sujets gardés en mémoire (une DEK = 32 octets + objet AESGCM)


def derive_kek(master_key: str) -> AESGCM:
    """KEK dérivée de HK_MASTER_KEY (HKDF-SHA256) : la variable d'environnement n'est jamais utilisée
    directement comme clé, quelle que soit sa longueur."""
    if not master_key:
        raise ValueError("HK_MASTER_KEY absente")
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"hk2026/kek",
               info=b"subject-data-keys/v1").derive(master_key.encode("utf-8"))
    return AESGCM(kek)


def seal(aead: AESGCM, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + aead.encrypt(nonce, plaintext, aad)


def open_sealed(aead: AESGCM, blob: bytes, aad: bytes) -> bytes:
    return aead.decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)


@dataclass(frozen=True, slots=True)
class SubjectKey:
    subject_pseudo: str
    key_id: str
    aead: AESGCM | None          # None : clé détruite (sujet effacé)

    @property
    def destroyed(self) -> bool:
        return self.aead is None


def _wrap_aad(subject_pseudo: str, key_id: str) -> bytes:
    return f"hk2026/dek|{subject_pseudo}|{key_id}".encode()


def _batch_aad(batch_id: str, key_id: str) -> bytes:
    return f"hk2026/batch-key|{batch_id}|{key_id}".encode()


class KeyStore:
    """Accès aux DEK. Utilisé uniquement dans le processus principal (une seule instance)."""

    def __init__(self, pool: AsyncConnectionPool, master_key: str) -> None:
        self._pool = pool
        self._kek = derive_kek(master_key)
        self._cache: OrderedDict[str, SubjectKey] = OrderedDict()
        self._lock = asyncio.Lock()            # création de clés et effacement : un à la fois

    # -- cache ------------------------------------------------------------------------

    def _remember(self, key: SubjectKey) -> SubjectKey:
        self._cache[key.subject_pseudo] = key
        self._cache.move_to_end(key.subject_pseudo)
        while len(self._cache) > CACHE_MAX:
            self._cache.popitem(last=False)
        return key

    def forget(self, subject_pseudo: str) -> None:
        """Retire la DEK de la mémoire (appelé par l'effacement, sous `lock`)."""
        self._cache.pop(subject_pseudo, None)

    def _from_row(self, pseudo: str, key_id, wrapped: bytes | None) -> SubjectKey:
        key_id = str(key_id)
        if wrapped is None:
            return SubjectKey(pseudo, key_id, None)
        dek = open_sealed(self._kek, bytes(wrapped), _wrap_aad(pseudo, key_id))
        return SubjectKey(pseudo, key_id, AESGCM(dek))

    # -- lecture / création -----------------------------------------------------------

    async def resolve(self, subject_pseudos: Sequence[str]) -> list[SubjectKey]:
        """Clé de chaque sujet, dans l'ordre demandé ; crée celles qui manquent (1 requête par lot)."""
        missing = [p for p in dict.fromkeys(subject_pseudos) if p not in self._cache]
        if missing:
            async with self._lock:
                missing = [p for p in missing if p not in self._cache]
                if missing:
                    await self._load_or_create(missing)
        return [self._cache[p] for p in subject_pseudos]

    async def _load_or_create(self, pseudos: list[str]) -> None:
        async with self._pool.connection() as conn:
            rows = await (await conn.execute(
                "SELECT subject_pseudo, key_id, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                (pseudos,))).fetchall()
            found = {r[0]: r for r in rows}
            new = [p for p in pseudos if p not in found]
            if new:
                key_ids = [str(uuid.uuid4()) for _ in new]
                deks = [AESGCM.generate_key(bit_length=256) for _ in new]
                wrapped = [seal(self._kek, dek, _wrap_aad(p, k)) for p, k, dek in zip(new, key_ids, deks)]
                # ON CONFLICT : un effacement concurrent a pu créer la ligne (pierre tombale).
                await conn.execute(
                    "INSERT INTO subject_keys (subject_pseudo, key_id, wrapped_key)"
                    " SELECT * FROM unnest(%s::text[], %s::uuid[], %s::bytea[]) ON CONFLICT (subject_pseudo) DO NOTHING",
                    (new, key_ids, wrapped))
                rows = await (await conn.execute(
                    "SELECT subject_pseudo, key_id, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                    (new,))).fetchall()
                found.update({r[0]: r for r in rows})
        for pseudo in pseudos:
            _, key_id, wrapped = found[pseudo]
            self._remember(self._from_row(pseudo, key_id, wrapped))

    async def by_key_ids(self, key_ids: Iterable[str]) -> dict[str, SubjectKey]:
        """Clés par référence (key_id), pour déchiffrer une archive. Lit TOUJOURS la base, jamais le
        cache : un accès déchiffré ne peut pas réutiliser une DEK détruite entre-temps. Ne crée rien."""
        wanted = list(set(key_ids))
        if not wanted:
            return {}
        async with self._pool.connection() as conn:
            rows = await (await conn.execute(
                "SELECT subject_pseudo, key_id, wrapped_key FROM subject_keys WHERE key_id = ANY(%s::uuid[])",
                (wanted,))).fetchall()
        return {str(key_id): self._from_row(pseudo, key_id, wrapped) for pseudo, key_id, wrapped in rows}

    @property
    def lock(self) -> asyncio.Lock:
        """Pris par l'effacement : aucune DEK ne peut être relue puis remise en cache pendant qu'on la détruit."""
        return self._lock

    # -- clés de lot ----------------------------------------------------------------

    @staticmethod
    def wrap_batch_key(key: SubjectKey, batch_key: bytes, batch_id: str) -> str | None:
        """Clé de lot enveloppée par la DEK du sujet (Base64), ou None si le sujet est effacé :
        la clé de lot n'est alors conservée nulle part et ses données sont illisibles dès l'écriture."""
        if key.aead is None:
            return None
        return base64.b64encode(seal(key.aead, batch_key, _batch_aad(batch_id, key.key_id))).decode("ascii")

    @staticmethod
    def unwrap_batch_key(key: SubjectKey, wrapped_b64: str | None, batch_id: str) -> bytes | None:
        if key.aead is None or not wrapped_b64:
            return None
        try:
            return open_sealed(key.aead, base64.b64decode(wrapped_b64), _batch_aad(batch_id, key.key_id))
        except (InvalidTag, ValueError):
            log.warning("clé de lot illisible (lot %s, clé %s)", batch_id, key.key_id)
            return None
