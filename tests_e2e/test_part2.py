"""Tests de bout en bout de la partie 2 (responsable A), contre la pile qui tourne.

    docker compose up -d --pull never
    python tests_e2e/test_part2.py [--base-url http://localhost:19443] [--kit "../Phase 1 HK_2026"]

Reprend chaque point à vérifier de la partie 2 et, comme le jury, CONSTATE directement dans
TimescaleDB et MinIO (docker compose exec) qu'un refus ne laisse aucune trace hors de `rejections`.
"""

import argparse
import base64
import concurrent.futures
import copy
import importlib.util
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

TEAM_DIR = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[bool, str]] = []

_MINIO_COUNT = """
import os
from minio import Minio
total = 0
for host in ("warm-n1:9000", "cold-n2:9000", "cold-n3:9000"):
    client = Minio(host, os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
    total += sum(1 for _ in client.list_objects("logs", recursive=True, include_version=True))
print(total)
"""


# --- accès directs, comme le jury -------------------------------------------------

def compose(*args: str) -> str:
    out = subprocess.run(["docker", "compose", *args], cwd=TEAM_DIR, capture_output=True, text=True, check=True,
                         env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    return out.stdout.strip()


def sql(query: str) -> str:
    return compose("exec", "-T", "hot", "sh", "-c", f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{query}"')


def state() -> dict[str, int]:
    events, custody, rejections = (int(x) for x in sql(
        "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM custody),"
        " (SELECT count(*) FROM rejections)").split("|"))
    return {"events": events, "custody": custody, "rejections": rejections,
            "minio": int(compose("exec", "-T", "api", "python", "-c", _MINIO_COUNT))}


def post(url: str, payload: bytes) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=payload, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def check(ok: bool, label: str) -> None:
    RESULTS.append((ok, label))
    print(f"[{'PASS' if ok else 'FAIL'}] {label}")


# --- fabrique de lots (clé DEV du kit) --------------------------------------------

class Factory:
    def __init__(self, kit: Path) -> None:
        spec = importlib.util.spec_from_file_location("hkgen", kit / "KIT" / "generator-dev" / "hk2026_generator.py")
        self.gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.gen)
        self.key = self.gen.derive_dev_private_key()
        self.seed = int.from_bytes(os.urandom(4), "big")

    def batch(self, count: int = 5, created_at: datetime | None = None, key=None) -> dict:
        self.seed += 1
        return self.gen.generate_batch(seed=self.seed, count=count, scenario="mixed",
                                       created_at=created_at or datetime.now(timezone.utc),
                                       difficulty=8, private_key=key or self.key)

    def bad_pow(self, batch: dict) -> dict:
        batch["pow_nonce"] = self.gen.find_invalid_pow_nonce(batch["pow_challenge"], batch["payload_hash"], 6)
        return batch

    def repow(self, batch: dict) -> dict:
        batch["pow_nonce"], _ = self.gen.find_pow(batch["pow_challenge"], batch["payload_hash"], 8)
        return batch


def body(batch: dict) -> bytes:
    return json.dumps(batch, ensure_ascii=False).encode()


def archives_idle(url: str, timeout: float = 15.0) -> None:
    """L'archivage d'un lot ACCEPTÉ est asynchrone (< 5 s) : on attend qu'il soit fini avant de
    mesurer, pour qu'un objet d'un lot précédent ne soit pas pris pour une trace du refus."""
    metrics_url = url.rsplit("/", 2)[0] + "/metrics"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with urllib.request.urlopen(metrics_url, timeout=10) as resp:
            text = resp.read().decode()
        pending = [float(line.rsplit(" ", 1)[1]) for line in text.splitlines()
                   if line.startswith("hk_replication_pending_objects{")]
        if pending and not any(pending):
            return
        time.sleep(0.2)


def expect_rejected(url: str, label: str, payload: bytes, code: int, cause: str) -> None:
    archives_idle(url)
    before = state()
    status, resp = post(url, payload)
    for _ in range(50):                        # les refus sont écrits en arrière-plan (< 1 s)
        after = state()
        if after["rejections"] > before["rejections"]:
            break
        time.sleep(0.1)
    check(status == code and resp.get("cause") == cause,
          f"{label} -> HTTP {status} {resp.get('cause')} (attendu {code} {cause})")
    check(after["events"] == before["events"] and after["custody"] == before["custody"]
          and after["minio"] == before["minio"] and after["rejections"] == before["rejections"] + 1,
          f"{label} -> aucune trace (events, custody, MinIO), 1 ligne rejections")


# --- scénarios ---------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:19443")
    parser.add_argument("--kit", type=Path, default=TEAM_DIR.parent / "Phase 1 HK_2026")
    args = parser.parse_args()
    url = args.base_url.rstrip("/") + "/ingest/batch"
    f = Factory(args.kit)
    corpus = args.kit / "KIT" / "sample-corpus"
    other_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)

    print("== lot valide")
    before = state()
    batch = f.batch(25)
    status, resp = post(url, body(batch))
    check(status == 202, f"lot valide du générateur accepté (HTTP {status})")
    after = state()
    check(after["events"] == before["events"] + 25 and after["custody"] == before["custody"] + 1,
          "25 lignes events + 1 maillon custody")
    leaked = sql(f"SELECT count(*) FROM events WHERE batch_id = '{batch['batch_id']}' AND (src_ip_pseudo LIKE '%.%'"
                 " OR dst_ip_pseudo LIKE '%.%' OR subject_pseudo LIKE 'subject-%' OR actor_pseudo LIKE 'user-%')")
    check(leaked == "0", "aucune IP, aucun subject_id, aucun actor en clair dans events")
    root = sql(f"SELECT merkle_root FROM custody WHERE batch_id = '{batch['batch_id']}'")
    expected_root = _merkle_root(f, batch["logs"])
    check(root == expected_root == resp.get("merkle_root"), "racine Merkle recalculée à la main identique")
    status, _ = post(url, body(f.batch(500)))
    check(status == 202, f"lot de 500 événements accepté (HTTP {status})")

    print("== sample-corpus")
    for name, code, cause in (("04-invalid-signature-batch.json", 403, "signature"),
                              ("07-insufficient-pow-batch.json", 429, "pow"),
                              ("08-clock-skew-future.json", 422, "clock")):
        expect_rejected(url, name, (corpus / name).read_bytes(), code, cause)

    print("== contrôle 1 : structure")
    for label, mutate in (
        ("champ inconnu (enveloppe)", lambda b: b.update(extra=1)),
        ("champ inconnu (événement)", lambda b: b["logs"][0].update(extra=1)),
        ("champ obligatoire absent", lambda b: b.pop("signature")),
        ("logs vide", lambda b: b.update(logs=[])),
        ("status booléen", lambda b: b["logs"][0].update(status=True)),
        ("batch_id non UUID", lambda b: b.update(batch_id="not-a-uuid")),
        ("pow_difficulty 7", lambda b: b.update(pow_difficulty=7)),
    ):
        bad = f.batch(3)
        mutate(bad)
        expect_rejected(url, label, body(bad), 422, "structure")
    big = f.batch(500)
    big["logs"].append(copy.deepcopy(big["logs"][0]))
    expect_rejected(url, "501 événements", body(big), 422, "structure")
    expect_rejected(url, "JSON tronqué", b'{"batch_id": ', 422, "structure")
    expect_rejected(url, "clé JSON dupliquée",
                    body(f.batch(2)).replace(b'"source_module"', b'"source_module": "x", "source_module"', 1),
                    422, "structure")

    print("== contrôles 2 à 6")
    expect_rejected(url, "PoW invalide", body(f.bad_pow(f.batch())), 429, "pow")
    tampered = f.batch()
    tampered["logs"][0]["action"] = "tampered"
    expect_rejected(url, "log modifié en transit", body(tampered), 422, "hash")
    expect_rejected(url, "lot bien signé avec une AUTRE clé", body(f.batch(key=other_key)), 403, "key")
    mitm = f.batch()
    mitm["logs"][0]["action"] = "tampered"
    mitm["payload_hash"] = f.gen.sha256_hex(f.gen.canonical_json(mitm["logs"]))
    expect_rejected(url, "homme du milieu (hash + PoW recalculés)", body(f.repow(mitm)), 403, "signature")
    for minutes in (-5, 5):
        expect_rejected(url, f"horloge décalée de {minutes:+d} min",
                        body(f.batch(created_at=now + timedelta(minutes=minutes))), 422, "clock")

    print("== contrôle 7 : rejeu")
    first = f.batch(10)
    status, _ = post(url, body(first))
    check(status == 202, f"premier envoi accepté (HTTP {status})")
    expect_rejected(url, "rejeu à l'identique", body(first), 409, "replay")
    expect_rejected(url, "rejeu sous un nouveau batch_id", body(dict(first, batch_id=str(uuid.uuid4()))),
                    409, "replay")

    print("== plusieurs défauts : le premier contrôle raté l'emporte")
    multi = f.bad_pow(f.batch(key=other_key, created_at=now - timedelta(minutes=10)))
    expect_rejected(url, "PoW + clé + horloge -> pow", body(multi), 429, "pow")
    multi = f.batch(key=other_key)
    multi["logs"][0]["action"] = "x"
    expect_rejected(url, "hash + clé -> hash", body(multi), 422, "hash")
    multi = f.batch(key=other_key, created_at=now + timedelta(minutes=10))
    expect_rejected(url, "clé + horloge -> key", body(multi), 403, "key")
    multi = f.bad_pow(f.batch())
    multi["extra"] = True
    expect_rejected(url, "structure + PoW -> structure", body(multi), 422, "structure")

    print("== concurrence")
    same = body(f.batch(20))
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        codes = [s for s, _ in pool.map(lambda _: post(url, same), range(20))]
    check(codes.count(202) == 1 and codes.count(409) == 19,
          f"20 envois simultanés du même lot : 1 accepté, 19 rejeux ({codes.count(202)}/{codes.count(409)})")
    payloads = [body(f.batch(50)) for _ in range(100)]
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        codes = [s for s, _ in pool.map(lambda p: post(url, p), payloads)]
    check(codes.count(202) == 100, f"100 lots en parallèle acceptés ({codes.count(202)}/100)")
    branches = sql("SELECT count(*) - count(DISTINCT previous_hash) FROM custody")
    orphans = sql("SELECT count(*) FROM custody c LEFT JOIN custody p ON p.current_hash = c.previous_hash"
                  " WHERE p.seq IS NULL AND c.previous_hash <> repeat('0', 64)")
    genesis = sql("SELECT count(*) FROM custody WHERE previous_hash = repeat('0', 64)")
    check((branches, orphans, genesis) == ("0", "0", "1"),
          f"chaîne de garde : 0 branche, 0 maillon orphelin, 1 genèse ({branches}/{orphans}/{genesis})")
    check(_chain_recomputes(f), "chaque current_hash recalculé avec hklib.custody_hash est identique")

    print("== métriques")
    text = urllib.request.urlopen(args.base_url.rstrip("/") + "/metrics", timeout=10).read().decode()
    for name in ("hk_logs_received_total", "hk_logs_accepted_total", 'hk_batches_total{result="accepted"}',
                 "hk_ingestion_seconds_count", 'hk_pow_validations_total{result="rejected"}', "hk_pow_difficulty",
                 'hk_rejections_total{cause="replay"}', "hk_pow_window_events"):
        line = next((l for l in text.splitlines() if l.startswith(name)), "")
        check(bool(line), f"métrique exposée : {line or name}")

    failed = [label for ok, label in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} PASS")
    return 1 if failed else 0


def _merkle_root(f: Factory, logs: list[dict]) -> str:
    import hashlib
    level = [hashlib.sha256(f.gen.canonical_json(e)).digest() for e in logs]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def _chain_recomputes(f: Factory) -> bool:
    import hashlib
    rows = sql("SELECT previous_hash, batch_id, payload_hash, merkle_root, created_at, source_module,"
               " pow_nonce, pow_difficulty, current_hash FROM custody ORDER BY seq")
    previous = "0" * 64
    for line in rows.splitlines():
        prev, batch_id, payload, root, created, module, nonce, difficulty, current = line.split("|")
        text = ":".join([prev, batch_id, payload, root, created, module, nonce, difficulty])
        if prev != previous or hashlib.sha256(text.encode()).hexdigest() != current:
            return False
        previous = current
    return True


if __name__ == "__main__":
    sys.exit(main())
