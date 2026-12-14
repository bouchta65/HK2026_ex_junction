"""Partie 5 - journal d'audit chaîné (audit_log, GET /audit/access) - responsable : C.

Chaque ligne est un maillon :

    current_hash = SHA256(previous_hash + canonical_json(contenu))
    contenu      = {"at", "action", "role", "case_id", "reason", "result", "details"}
    premier maillon : previous_hash = 64 « 0 »

- Ajout sérialisé par un verrou consultatif transactionnel : deux lignes ne peuvent pas avoir le
  même parent (et l'index UNIQUE sur previous_hash le garantit en base).
- La table est en ajout seul (déclencheur de 004_privacy.sql) : UPDATE et DELETE sont refusés.
- `details` ne contient jamais de donnée personnelle en clair : pseudonymes, empreintes, compteurs.
- Le vérificateur recalcule la chaîne en tâche de fond et publie hk_chain_valid{chain="audit"}.

Actions journalisées :
    forensic_search    allowed | denied | invalid   recherche (refus = en-tête absent)
    forensic_decrypt   allowed | denied             contenu déchiffré (deux approbations)
    export             denied                       export massif bloqué
    erase              success | denied | failed    crypto-effacement
    privacy_status     allowed                      consultation du statut d'effacement
    audit_read         allowed | denied             lecture du journal lui-même
    integrity_verify   allowed | denied             vérification à la demande
    integrity_incident detected                     corruption détectée (partie 4)
    restore            success | failed             réparation N1 depuis N2/N3 (partie 4)
"""

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from . import hklib, security
from .metrics import metrics

log = logging.getLogger("hk.audit")

AUDIT_LOCK_ID = 0x484B_2026_0002
VERIFY_INTERVAL_S = 10
FULL_VERIFY_EVERY_S = 300
PAGE_MAX = 100
FILTERS = ("action", "result", "case_id")
FILTER_MAX = 128


# --- maillons ---------------------------------------------------------------------

def link_hash(previous_hash: str, at: datetime, action: str, role: str | None, case_id: str | None,
              reason: str | None, result: str, details: dict[str, Any]) -> str:
    content = hklib.canonical_json({
        "at": at.astimezone(timezone.utc).isoformat(), "action": action, "role": role,
        "case_id": case_id, "reason": reason, "result": result, "details": details})
    return hklib.sha256_hex(previous_hash.encode("ascii") + content)


@dataclass(frozen=True, slots=True)
class AuditEntry:
    seq: int
    action: str
    result: str
    current_hash: str

    def count(self) -> None:
        """À appeler APRÈS le COMMIT de la transaction qui contient la ligne."""
        metrics.audit_entries.labels(action=self.action, result=self.result).inc()


async def append(conn: AsyncConnection, action: str, result: str, *, role: str | None = None,
                 case_id: str | None = None, reason: str | None = None,
                 details: dict[str, Any] | None = None) -> AuditEntry:
    """CONTRAT : ajoute un maillon dans la transaction en cours de `conn` (verrou libéré au COMMIT).
    Appeler `entry.count()` après le COMMIT, ou utiliser `write()`."""
    details = details or {}
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
    row = await (await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")).fetchone()
    previous = row[0] if row else hklib.GENESIS_HASH
    at = datetime.now(timezone.utc)
    current = link_hash(previous, at, action, role, case_id, reason, result, details)
    cur = await conn.execute(
        "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s) RETURNING seq",
        (at, action, role, case_id, reason, result, hklib.canonical_json(details).decode("utf-8"), previous, current))
    return AuditEntry((await cur.fetchone())[0], action, result, current)


async def write(pool: AsyncConnectionPool, action: str, result: str, **fields: Any) -> AuditEntry | None:
    """Ajoute un maillon dans sa propre transaction. Ne lève jamais : un journal indisponible est
    signalé dans les logs sans faire échouer l'appelant, qui a déjà pris sa décision."""
    try:
        async with pool.connection() as conn:
            async with conn.transaction():
                entry = await append(conn, action, result, **fields)
        entry.count()
        return entry
    except Exception:  # noqa: BLE001
        log.exception("journal d'audit : écriture impossible (action=%s)", action)
        return None


# --- vérification de la chaîne ----------------------------------------------------------

class ChainVerifier:
    """Recalcule la chaîne : incrémental à chaque passage, intégral toutes les 5 minutes
    (une ligne modifiée directement en base est ainsi retrouvée)."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool
        self.last_seq = 0
        self.last_hash = hklib.GENESIS_HASH
        self.valid = True
        self.broken_at: int | None = None
        self._last_full = 0.0

    async def run(self) -> None:
        while True:
            try:
                await self.verify(full=time.monotonic() - self._last_full > FULL_VERIFY_EVERY_S)
            except Exception:  # noqa: BLE001 - base momentanément indisponible
                log.warning("vérification du journal d'audit reportée", exc_info=True)
            await asyncio.sleep(VERIFY_INTERVAL_S)

    async def verify(self, full: bool = False) -> bool:
        if full:
            self.last_seq, self.last_hash, self.valid, self.broken_at = 0, hklib.GENESIS_HASH, True, None
            self._last_full = time.monotonic()
        if self.valid:
            async with self.pool.connection() as conn:
                cur = await conn.execute(
                    "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
                    " FROM audit_log WHERE seq > %s ORDER BY seq", (self.last_seq,))
                async for seq, at, action, role, case_id, reason, result, details, prev, current in cur:
                    expected = link_hash(prev, at, action, role, case_id, reason, result, details)
                    if prev != self.last_hash or current != expected:
                        self.valid, self.broken_at = False, seq
                        log.error("journal d'audit : chaîne rompue au maillon %s", seq)
                        break
                    self.last_seq, self.last_hash = seq, current
        metrics.chain_valid.labels(chain="audit").set(1 if self.valid else 0)
        return self.valid


async def start(app: FastAPI) -> list[asyncio.Task]:
    app.state.audit_verifier = ChainVerifier(app.state.db)
    return [asyncio.create_task(app.state.audit_verifier.run())]


async def stop(app: FastAPI) -> None:
    """Rien à vider : chaque ligne est écrite dans la transaction de son appelant."""


# --- GET /audit/access ---------------------------------------------------------------

def int_param(request: Request, name: str, default: int, low: int, high: int) -> int | None:
    """Entier borné de la requête ; None si invalide."""
    raw = request.query_params.get(name)
    if raw is None:
        return default
    return int(raw) if raw.isdigit() and low <= int(raw) <= high else None


async def access(request: Request) -> JSONResponse:
    """Journal filtré (action, result, case_id, since, until) et paginé (page, page_size ≤ 100).
    Rôle investigator + dossier + justification exigés ; la lecture est elle-même auditée."""
    app = request.app
    who = security.check_investigator(request)
    if isinstance(who, security.Denied):
        await write(app.state.db, "audit_read", "denied", role=who.role, case_id=who.case_id,
                    reason=who.justification, details={"denied": who.reason})
        return JSONResponse({"detail": who.detail}, status_code=403)

    page = int_param(request, "page", 1, 1, 10_000)
    size = int_param(request, "page_size", 50, 1, PAGE_MAX)
    if page is None or size is None:
        return JSONResponse({"detail": f"page >= 1 et 1 <= page_size <= {PAGE_MAX}"}, status_code=422)

    where, args, applied = [], [], {}
    for name in FILTERS:
        value = request.query_params.get(name)
        if value:
            where.append(f"{name} = %s")        # nom de colonne issu de FILTERS, jamais de la requête
            args.append(value[:FILTER_MAX])
            applied[name] = value[:FILTER_MAX]
    for name, op in (("since", ">="), ("until", "<")):
        value = request.query_params.get(name)
        if value:
            try:
                moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return JSONResponse({"detail": f"{name} : date ISO-8601 attendue"}, status_code=422)
            where.append(f"at {op} %s")
            args.append(moment)
            applied[name] = moment.isoformat()
    clause = f"WHERE {' AND '.join(where)}" if where else ""

    async with app.state.db.connection() as conn:
        total = (await (await conn.execute(f"SELECT count(*) FROM audit_log {clause}", args)).fetchone())[0]
        rows = await (await conn.execute(
            "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
            f" FROM audit_log {clause} ORDER BY seq DESC LIMIT %s OFFSET %s",
            [*args, size, (page - 1) * size])).fetchall()

    await write(app.state.db, "audit_read", "allowed", role=who.role, case_id=who.case_id, reason=who.reason,
                details={"filters": applied, "page": page, "returned": len(rows)})
    verifier: ChainVerifier = app.state.audit_verifier
    return JSONResponse({
        "page": page, "page_size": size, "total": total,
        "chain_valid": verifier.valid,
        "entries": [{
            "seq": seq, "at": at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), "action": action,
            "role": role, "case_id": case_id, "reason": reason, "result": result, "details": details,
            "previous_hash": prev, "current_hash": current,
        } for seq, at, action, role, case_id, reason, result, details, prev, current in rows],
    })
