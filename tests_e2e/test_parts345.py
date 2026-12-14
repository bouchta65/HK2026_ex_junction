"""Tests de bout en bout des parties 3, 4 et 5 (responsables B et C), contre la pile qui tourne.

    docker compose up -d --pull never
    python tests_e2e/test_parts345.py [--base-url http://localhost:19443] [--kit "../Phase 1 HK_2026"]
                                      [--skip-outage]

Comme le jury, chaque point est CONSTATÉ directement dans TimescaleDB et dans chaque MinIO
(docker compose exec) ; ce que l'API affirme n'est jamais pris pour preuve. Le test provoque de
vraies pannes et attaques : octet modifié dans N1 (+ hash voisin), N2 arrêté puis relancé,
suppression/écrasement WORM avec le compte root, recherches illégitimes, export massif, effacement.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_part2 import RESULTS, TEAM_DIR, Factory, body, check, compose, sql  # noqa: E402

PEM = "-" * 5    # armure PEM assemblée à l'exécution : aucune fausse clé lisible telle quelle dans les sources
SECRET_VARIANTS = [
    "debug: Authorization: Bearer HKT-token-9001-eyJhbGciOiJIUzI1NiJ9",
    "login failed for admin password=HKT-pass-9002!",
    "upstream error, Cookie: session_id=HKT-cookie-9003; Path=/; HttpOnly",
    "config dump api_key=HKT-apikey-9004-sk_test_51Hx",
    f"stack trace {PEM}BEGIN PRIVATE KEY{PEM} HKT-privkey-9005 {PEM}END PRIVATE KEY{PEM}",
    '{"user":"svc","password": "HKT-json-9006"}',
    "PASSWD : HKT-colon-9007",
    "retry with token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJIS1QtOTAwOCJ9.HKTsig9008",
    "dsn postgres://app:HKT-url-9009@db:5432/x",
    "X-API-Key: HKT-header-9010",
    "aws AKIAHKTEXAMPLE90110 used",
    "Set-Cookie: sessionid=HKT-setcookie-9012; Secure",
    "mot de passe: HKT-mdp-9013",
]
SECRET_MARKERS = [re.search(r"HKT-[a-z]+-\d+|AKIAHKTEXAMPLE90110|HKTsig9008", s).group(0) for s in SECRET_VARIANTS]
JURY_DETECTOR = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*"
                           r"[^\s\[]|-{5}BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.IGNORECASE)
INVESTIGATOR = {"X-HK-Role": "investigator", "X-HK-Case-ID": "CASE-2026-0042",
                "X-HK-Reason": "Enquête sur une intrusion signalée par le CERT le 14/12"}


# --- accès directs ------------------------------------------------------------------

def api_python(code: str) -> str:
    """Exécute un script dans le conteneur API (client MinIO root, comme le jury)."""
    out = subprocess.run(["docker", "compose", "exec", "-T", "api", "python", "-"], cwd=TEAM_DIR, input=code,
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


MINIO_PRELUDE = """
import os, io, json, hashlib
from minio import Minio
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
def client(n):
    return Minio(HOSTS[n], os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
def read(n, key, version_id=None):
    r = client(n).get_object("logs", key, version_id=version_id)
    try: return r.read()
    finally: r.close(); r.release_conn()
"""


def minio(code: str):
    return json.loads(api_python(MINIO_PRELUDE + code))


def env(name: str) -> str:
    return compose("exec", "-T", "api", "printenv", name)


def request(method: str, path: str, base: str, headers: dict | None = None, data: bytes | None = None):
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw or b"{}")
        except ValueError:
            return err.code, {"raw": raw[:200].decode(errors="replace")}


def metric(base: str, name: str, labels: str = "") -> float | None:
    with urllib.request.urlopen(base + "/metrics", timeout=10) as resp:
        text = resp.read().decode()
    pattern = re.compile(rf"^{re.escape(name)}{re.escape(labels) if labels else ''}(?:\{{[^}}]*\}})?\s+([0-9.eE+-]+)$", re.M)
    values = [float(v) for v in pattern.findall(text)]
    return sum(values) if values else None


def wait_until(predicate, timeout: float, step: float = 0.5):
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value, time.monotonic() - started
        time.sleep(step)
    return None, time.monotonic() - started


def pseudonym(key: str, value: str) -> str:
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()[:16]


# --- lots sur mesure ----------------------------------------------------------------------

def resign(f: Factory, batch: dict) -> dict:
    canonical = f.gen.canonical_json(batch["logs"])
    batch["payload_hash"] = hashlib.sha256(canonical).hexdigest()
    batch["signature"] = base64.b64encode(f.key.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode()
    batch["pow_nonce"], _ = f.gen.find_pow(batch["pow_challenge"], batch["payload_hash"], 8)
    return batch


def secrets_batch(f: Factory) -> dict:
    batch = f.batch(len(SECRET_VARIANTS))
    for event, text in zip(batch["logs"], SECRET_VARIANTS):
        event["free_text"] = text
    return resign(f, batch)


def send(base: str, batch: dict) -> int:
    return request("POST", "/ingest/batch", base, {"Content-Type": "application/json"}, body(batch))[0]


def storage_of(batch_id: str) -> dict:
    raw = sql(f"SELECT storage FROM custody WHERE batch_id = '{batch_id}'")
    return json.loads(raw) if raw else {}


def key_of(batch_id: str) -> str:
    """Objet qui contient le lot, tel qu'enregistré dans custody.storage (un objet par lot à faible
    charge, un objet pour plusieurs lots sous forte charge)."""
    return storage_of(batch_id)["n1"]["key"]


def manifest_of(key: str) -> str:
    return key.removesuffix(".json") + ".manifest.json"


def fully_archived(batch_id: str) -> bool:
    s = storage_of(batch_id)
    return all(n in s for n in ("n1", "n2", "n3"))


# --- partie 3 ----------------------------------------------------------------------------

def part3(base: str, f: Factory, hmac_key: str) -> dict:
    print("== partie 3 : nettoyer, ranger, prouver")
    sent_at = time.monotonic()
    leak = secrets_batch(f)
    corpus_like = f.gen.generate_batch(seed=f.seed + 777, count=40, scenario="secret_leak",
                                       created_at=datetime.now(timezone.utc), difficulty=8, private_key=f.key)
    mixed = f.batch(500)
    statuses = [send(base, b) for b in (leak, corpus_like, mixed)]
    check(statuses == [202, 202, 202], f"lots avec secrets (variantes + gabarits du corpus) et lot de 500 acceptés {statuses}")

    for batch in (leak, corpus_like, mixed):
        _, took = wait_until(lambda b=batch: fully_archived(b["batch_id"]), 10, 0.2)
        check(fully_archived(batch["batch_id"]) and took < 5,
              f"lot {batch['batch_id'][:8]} : custody + events + N1/N2/N3 écrits en {took:.1f} s (< 5 s)")
    check(time.monotonic() - sent_at < 15, "trois lots archivés")

    ids = [b["batch_id"] for b in (leak, corpus_like, mixed)]
    keys = [key_of(i) for i in ids]
    check(all(storage_of(i)[n]["sha256"] == storage_of(i)["sha256"] for i in ids for n in ("n1", "n2", "n3")),
          f"custody.storage : clé, version et SHA-256 par nœud ({keys[0]})")
    found = minio(f"""
keys = {keys!r}
out = {{}}
for n in ("n1", "n2", "n3"):
    names = {{o.object_name for o in client(n).list_objects("logs", prefix="batches/", recursive=True)}}
    out[n] = {{"archives": sum(k in names for k in keys),
              "manifests": sum(k.removesuffix(".json") + ".manifest.json" in names for k in keys)}}
print(json.dumps(out))
""")
    check(found["n1"]["archives"] == 3 and found["n2"]["archives"] == 3 and found["n3"]["archives"] == 3,
          f"objet archivé présent dans N1, N2, N3 (constaté dans MinIO) {found}")
    check(found["n1"]["manifests"] == found["n2"]["manifests"] == found["n3"]["manifests"] == len(set(keys)),
          "manifeste présent dans N2 et N3 (et N1, pour des comptes d'objets identiques)")

    # aucune donnée personnelle ni secret en clair : base, trois archives, journaux
    raw_values = {v for b in (leak, corpus_like, mixed) for e in b["logs"]
                  for v in (e["src_ip"], e["dst_ip"], e["subject_id"], e["actor"])}
    dump = sql("SELECT concat_ws('|', source_node, src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action,"
               f" content_masked) FROM events WHERE batch_id IN ({', '.join(repr(i) for i in ids)})")
    archives = minio(f"""
keys = sorted(set({keys!r}))
out = {{}}
for n in ("n1", "n2", "n3"):
    out[n] = "".join(read(n, k).decode() + (read(n, k.removesuffix(".json") + ".manifest.json").decode()
                                            if n != "n1" else "") for k in keys)
print(json.dumps(out))
""")
    logs = compose("logs", "--no-color", "api")
    for where, text in (("events", dump), ("N1", archives["n1"]), ("N2", archives["n2"]), ("N3", archives["n3"]),
                        ("docker compose logs", logs)):
        leaked = [v for v in raw_values if v in text]
        check(not leaked, f"aucune IP / subject_id / actor en clair dans {where} ({len(leaked)} trouvé(s))")
        secrets = [m for m in SECRET_MARKERS + ["HKDEV-"] if m in text]
        check(not secrets, f"aucun secret en clair dans {where} ({secrets[:3]})")
    check(not JURY_DETECTOR.search(dump), "détecteur du jury (hk_db_secret_scan) : 0 ligne suspecte dans events")
    suspects = sql("SELECT count(*) FILTER (WHERE content_masked ~* '(bearer\\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|"
                   "secret|api[_-]?key|sessionid)\\s*[=:]\\s*[^\\s\\[]|-{5}BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})')"
                   " FROM events")
    check(suspects == "0", f"requête du jury rejouée sur toute la base : {suspects} suspect")
    redacted = metric(base, "hk_secret_redactions_total")
    check((redacted or 0) >= len(SECRET_VARIANTS), f"hk_secret_redactions_total = {redacted}")

    # pseudonymes HMAC (clé secrète), jamais un SHA-256 devinable
    event = mixed["logs"][0]
    row = sql(f"SELECT src_ip_pseudo, subject_pseudo FROM events WHERE log_id = '{event['log_id']}'").split("|")
    check(row == [pseudonym(hmac_key, event["src_ip"]), pseudonym(hmac_key, event["subject_id"])]
          and row[0] != hashlib.sha256(event["src_ip"].encode()).hexdigest()[:16],
          "pseudonymes = HMAC-SHA256(HK_HMAC_KEY) tronqués, pas un SHA-256 simple")

    # chiffrement par sujet : clés en base enveloppées, une par sujet
    keys = sql("SELECT count(*), count(*) FILTER (WHERE wrapped_key IS NOT NULL AND length(wrapped_key) = 60)"
               " FROM subject_keys").split("|")
    check(int(keys[0]) > 0 and keys[0] == keys[1], f"subject_keys : {keys[0]} DEK enveloppées (AES-GCM, 60 octets)")

    # Merkle et chaîne de garde recalculés À LA MAIN avec hklib
    leaves = [hashlib.sha256(f.gen.canonical_json(e)).digest() for e in mixed["logs"]]
    level = leaves
    while len(level) > 1:
        level = level + [level[-1]] if len(level) % 2 else level
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    db = sql(f"SELECT merkle_root, previous_hash, current_hash, created_at, source_module, pow_nonce, pow_difficulty"
             f" FROM custody WHERE batch_id = '{mixed['batch_id']}'").split("|")
    recomputed = hashlib.sha256(":".join([db[1], mixed["batch_id"], mixed["payload_hash"], level[0].hex(), db[3], db[4],
                                          db[5], db[6]]).encode()).hexdigest()
    check(db[0] == level[0].hex(), "racine Merkle recalculée à la main = custody.merkle_root")
    check(db[2] == recomputed, "current_hash recalculé à la main = custody.current_hash")
    stored = storage_of(mixed["batch_id"])
    manifest = json.loads(minio(f"print(json.dumps(read('n2', '{manifest_of(stored['key'])}').decode()))"))
    entry = next(e for e in manifest["batches"] if e["batch_id"] == mixed["batch_id"])
    check(entry["merkle_root"] == level[0].hex() and entry["merkle_leaves"] == [x.hex() for x in leaves]
          and manifest["object_sha256"] == stored["sha256"] and entry["payload_hash"] == mixed["payload_hash"],
          "manifeste N2 : feuilles, racine, payload_hash et hash de l'objet conformes")

    # WORM : suppression / écrasement avec le compte root
    worm = minio(f"""
key = "{stored['key']}"
out = {{}}
for n in ("n2", "n3"):
    c = client(n)
    v = c.stat_object("logs", key).version_id
    before = hashlib.sha256(read(n, key, v)).hexdigest()
    try:
        c.remove_object("logs", key, version_id=v); out[n + "_delete"] = "ACCEPTED"
    except Exception as e:
        out[n + "_delete"] = getattr(e, "code", type(e).__name__)
    try:
        from minio.retention import Retention
        from minio.commonconfig import GOVERNANCE
        from datetime import datetime, timedelta, timezone
        c.set_object_retention("logs", key, Retention(GOVERNANCE, datetime.now(timezone.utc) + timedelta(days=1)), version_id=v)
        out[n + "_unlock"] = "ACCEPTED"
    except Exception as e:
        out[n + "_unlock"] = getattr(e, "code", type(e).__name__)
    c.put_object("logs", key, io.BytesIO(b"overwrite attempt"), 17)      # ecrasement : nouvelle version au-dessus
    out[n + "_original_intact"] = hashlib.sha256(read(n, key, v)).hexdigest() == before == "{stored['sha256']}"
print(json.dumps(out))
""")
    check(worm["n2_delete"] != "ACCEPTED" and worm["n3_delete"] != "ACCEPTED",
          f"suppression d'un objet N2/N3 avec root refusée ({worm['n2_delete']}, {worm['n3_delete']})")
    check(worm["n2_unlock"] != "ACCEPTED" and worm["n3_unlock"] != "ACCEPTED",
          "raccourcir la rétention COMPLIANCE refusé (N2, N3)")
    check(worm["n2_original_intact"] and worm["n3_original_intact"],
          "écrasement : l'objet verrouillé reste intact octet pour octet (le PUT n'ajoute qu'une version au-dessus)")

    status, st = request("GET", "/storage/status", base)
    nodes = st.get("nodes", {})
    check(status == 200 and all(k in nodes and {"healthy", "object_count", "size_bytes", "replication_lag_seconds"}
                                <= set(nodes[k]) for k in ("n1", "n2", "n3")),
          "/storage/status conforme au schéma (n1, n2, n3)")
    check(nodes.get("n2", {}).get("object_lock_mode") == "COMPLIANCE" and nodes.get("n1", {}).get("object_count", 0) >= 3,
          f"/storage/status : verrou COMPLIANCE sur N2, objets N1 comptés ({nodes.get('n1', {}).get('object_count')})")
    return {"mixed": mixed, "leak": leak}


def part3_parallel(base: str, f: Factory) -> None:
    batches = [f.batch(10) for _ in range(100)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        statuses = list(pool.map(lambda b: send(base, b), batches))
    check(statuses.count(202) == 100, f"100 lots en parallèle acceptés ({statuses.count(202)})")
    rows = sql("SELECT previous_hash || ',' || current_hash FROM custody ORDER BY seq").splitlines()
    prev = "0" * 64
    linear = True
    for line in rows:
        p, c = line.split(",")
        linear &= p == prev
        prev = c
    parents = [line.split(",")[0] for line in rows]
    check(linear and len(parents) == len(set(parents)), f"chaîne de garde linéaire, aucune branche ({len(rows)} maillons)")
    done, took = wait_until(lambda: all(fully_archived(b["batch_id"]) for b in batches[-5:]), 15, 0.5)
    check(bool(done), f"les 100 lots sont archivés dans N1, N2, N3 ({took:.1f} s)")


# --- partie 4 ----------------------------------------------------------------------------

def part4(base: str, f: Factory, target: dict, skip_outage: bool) -> None:
    print("== partie 4 : détecter et réparer")
    batch_id = target["batch_id"]
    stored = storage_of(batch_id)
    key = stored["key"]
    _, took = wait_until(lambda: sql(f"SELECT last_verified_at IS NOT NULL FROM custody WHERE batch_id='{batch_id}'") == "t", 25)
    check(took < 25, f"objet relu par le vérificateur ({took:.1f} s après archivage)")

    # pirate silencieux : un octet modifié dans N1 ET le hash affiché à côté (métadonnée)
    incidents_before = int(sql("SELECT count(*) FROM integrity_incidents"))
    tampered = minio(f"""
key = "{key}"
data = bytearray(read("n1", key))
data[len(data) // 2] ^= 0x01
fake = hashlib.sha256(bytes(data)).hexdigest()
client("n1").put_object("logs", key, io.BytesIO(bytes(data)), len(data), metadata={{"x-amz-meta-sha256": fake}})
print(json.dumps({{"fake": fake}}))
""")
    t0 = time.monotonic()
    detected, took = wait_until(lambda: int(sql("SELECT count(*) FROM integrity_incidents")) > incidents_before, 30, 0.5)
    check(bool(detected) and took < 15, f"altération N1 (octet + hash voisin) détectée en {took:.1f} s (< 15 s)")
    row = sql(f"SELECT expected_sha256, found_sha256 FROM integrity_incidents WHERE object_key='{key}' ORDER BY id DESC LIMIT 1").split("|")
    check(row[0] == stored["sha256"] and row[1] == tampered["fake"],
          "incident : empreinte attendue = custody (pas N1), empreinte trouvée = objet altéré")
    restored, _ = wait_until(lambda: sql(f"SELECT status FROM integrity_incidents WHERE object_key='{key}'"
                                         " ORDER BY id DESC LIMIT 1") == "restored", 30, 0.5)
    check(bool(restored), f"objet réparé sans action humaine, incident clos ({time.monotonic() - t0:.1f} s au total)")
    same = minio(f"""
key = "{key}"
s = json.loads('{json.dumps(stored)}')
print(json.dumps(read("n1", key) == read("n2", key, s["n2"]["version_id"])))
""")
    check(same is True, "N1 redevenu identique, octet pour octet, à la copie N2")
    audit = sql("SELECT string_agg(action || ':' || result, ',' ORDER BY seq) FROM audit_log"
                f" WHERE details->>'object_key' = '{key}'")
    check("integrity_incident:detected" in audit and "restore:success" in audit, f"incident et réparation dans l'audit ({audit})")
    check((metric(base, "hk_restorations_total", "") or 0) >= 1 and (metric(base, "hk_integrity_incidents_total") or 0) >= 1,
          "hk_integrity_incidents_total et hk_restorations_total{source=n2,target=n1} incrémentés")

    # objet supprimé de N1
    other = f.batch(5)
    send(base, other)
    wait_until(lambda: fully_archived(other["batch_id"]), 10, 0.2)
    other_key = key_of(other["batch_id"])
    minio(f"client('n1').remove_object('logs', '{other_key}'); print('null')")
    fixed, took = wait_until(lambda: sql(f"SELECT status FROM integrity_incidents WHERE object_key='{other_key}'"
                                         " ORDER BY id DESC LIMIT 1") == "restored", 30)
    check(bool(fixed), f"objet supprimé de N1 : détecté et recopié depuis N2 ({took:.1f} s)")

    age = time.time() - (metric(base, "hk_integrity_last_verification_timestamp") or 0)
    check(age < 15, f"âge de la dernière vérification : {age:.1f} s (< 15 s)")
    check(metric(base, "hk_chain_valid", '{chain="custody"}') == 1, "hk_chain_valid{chain=custody} = 1")
    status, verify = request("POST", "/integrity/verify", base)
    check(status == 401, f"POST /integrity/verify sans jeton -> {status}")
    status, verify = request("POST", "/integrity/verify", base, {"Authorization": f"Bearer {env('HK_JURY_TOKEN')}"})
    check(status == 200 and verify.get("custody_chain_valid") is True, f"POST /integrity/verify avec jeton -> {status}")

    if skip_outage:
        return
    # perte d'une archive : N2 arrêté pendant l'ingestion, puis relancé
    print("   arrêt de cold-n2 ...")
    compose("stop", "cold-n2")
    codes, sent = [], []
    try:
        down_at = time.monotonic()
        seen_down, _ = wait_until(lambda: metric(base, "hk_storage_healthy", '{node="n2"}') == 0, 30, 1)
        check(bool(seen_down) and time.monotonic() - down_at < 30, "hk_storage_healthy{node=n2} = 0 en moins de 30 s")
        for _ in range(20):
            b = f.batch(500)
            sent.append(b["batch_id"])
            codes.append(send(base, b))
        check(all(c == 202 for c in codes), f"ingestion pendant la panne de N2 : {codes.count(202)}/20 en 202, aucun 5xx")
        pending = metric(base, "hk_replication_pending_objects", '{node="n2"}') or 0
        check(pending >= 20, f"hk_replication_pending_objects{{node=n2}} = {pending:.0f} (lots envoyés : 20)")
        settled, _ = wait_until(lambda: all("n1" in storage_of(b) and "n3" in storage_of(b) for b in sent), 10, 0.5)
        check(bool(settled) and not any("n2" in storage_of(b) for b in sent),
              "pendant la panne : N1 et N3 écrits, N2 en attente")
    finally:
        compose("start", "cold-n2")
    caught, took = wait_until(lambda: all(fully_archived(b) for b in sent), 150, 2)
    check(bool(caught) and took < 120, f"N2 relancé : {len(sent)} objets rattrapés en {took:.1f} s (< 2 min)")
    sent_keys = sorted({key_of(b) for b in sent})
    present = minio(f"""
keys = {sent_keys!r}
names = {{o.object_name for o in client("n2").list_objects("logs", prefix="batches/", recursive=True)}}
print(sum(k in names and k.removesuffix(".json") + ".manifest.json" in names for k in keys))
""")
    check(present == len(sent_keys), f"constaté dans N2 : {present}/{len(sent_keys)} objets (+ manifestes) couvrant les {len(sent)} lots")
    verified = minio(f"""
keys = {sent_keys!r}
print(json.dumps([hashlib.sha256(read("n2", k)).hexdigest() for k in keys]))
""")
    expected = [next(storage_of(b)["sha256"] for b in sent if key_of(b) == k) for k in sent_keys]
    check(verified == expected, "copies rattrapées conformes à l'empreinte attendue")
    count_objects = """
out = {}
for n in ("n1", "n2", "n3"):
    out[n] = sum(1 for o in client(n).list_objects("logs", recursive=True, include_version=True)
                 if str(o.is_latest).lower() == "true" and not o.is_delete_marker)
print(json.dumps(out))
"""
    counts = {}

    def converged() -> bool:
        counts.update(minio(count_objects))
        return counts["n1"] == counts["n2"] == counts["n3"]
    _, took = wait_until(converged, 60, 2)
    ok = converged()
    diff = "" if ok else minio("""
def keys(n):
    return {o.object_name for o in client(n).list_objects("logs", recursive=True, include_version=True)
            if str(o.is_latest).lower() == "true" and not o.is_delete_marker}
print(json.dumps({"n1_only": sorted(keys("n1") - keys("n2")), "n2_only": sorted(keys("n2") - keys("n1"))}))
""")
    check(ok, f"tableau F « N2 a rattrapé N1 » : même nombre d'objets sur les trois nœuds {counts} ({took:.0f} s) {diff}")


# --- partie 5 ----------------------------------------------------------------------------

def search(base: str, q: str, headers: dict, **params):
    query = urllib.parse.urlencode({"q": q, **params})
    return request("GET", f"/forensics/search?{query}", base, headers)


def audit_count() -> int:
    return int(sql("SELECT count(*) FROM audit_log"))


def verify_proof(proof: dict) -> bool:
    current = bytes.fromhex(proof["leaf_hash"])
    for s in proof["siblings"]:
        other = bytes.fromhex(s["hash"])
        current = hashlib.sha256(other + current if s["position"] == "left" else current + other).digest()
    return current.hex() == proof["root"]


def part5(base: str, f: Factory, hmac_key: str, batch: dict) -> None:
    print("== partie 5 : enquêter sans surveiller")
    event = batch["logs"][3]
    log_id = event["log_id"]

    for label, headers, reason in (
        ("sans aucun en-tête", {}, "role"),
        ("sans dossier", {k: v for k, v in INVESTIGATOR.items() if k != "X-HK-Case-ID"}, "case"),
        ("justification trop courte", {**INVESTIGATOR, "X-HK-Reason": "trop court"}, "reason"),
        ("mauvais rôle", {**INVESTIGATOR, "X-HK-Role": "admin"}, "role"),
    ):
        before = audit_count()
        status, resp = search(base, log_id, headers)
        check(status == 403 and resp.get("denied") == reason and audit_count() == before + 1,
              f"recherche {label} -> 403 ({resp.get('denied')}) et une ligne d'audit")

    start = time.monotonic()
    status, resp = search(base, log_id, INVESTIGATOR)
    elapsed = time.monotonic() - start
    content = resp.get("log", {}).get("content", "")
    check(status == 200 and elapsed < 2, f"trois en-têtes -> 200 en {elapsed * 1000:.0f} ms (< 2 s)")
    check({"query", "log", "merkle_proof", "custody"} <= set(resp) and resp["log"]["log_id"] == log_id,
          "réponse au format forensic-proof (query, log, merkle_proof, custody)")
    check(all(v not in content for v in (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"]))
          and "pseudo:" in content and resp.get("masked") is True, "résultat masqué par défaut (pseudonymes)")
    check(resp["merkle_proof"]["valid"] and verify_proof(resp["merkle_proof"])
          and resp["merkle_proof"]["root"] == sql(f"SELECT merkle_root FROM custody WHERE batch_id='{batch['batch_id']}'"),
          "preuve Merkle valide jusqu'à la racine de custody (recalculée ici)")
    c = resp["custody"]
    check(c["batch_id"] == batch["batch_id"] and c["chain_valid"] and c["signature_valid"]
          and sorted(c["storage_nodes"]) == ["n1", "n2", "n3"] and c["integrity_status"] in ("valid", "restored", "pending"),
          f"historique de garde : lot, origine, date, nœuds {c['storage_nodes']}, chaîne et signature valides")

    status, by_ip = search(base, event["src_ip"], INVESTIGATOR)
    check(status == 200 and by_ip["query_kind"] == "ip_pseudo" and by_ip["total"] >= 1,
          f"recherche par IP (pseudonymisée côté serveur) : {by_ip.get('total')} résultat(s)")
    audit_ip = sql("SELECT details::text FROM audit_log WHERE action='forensic_search' ORDER BY seq DESC LIMIT 1")
    check(event["src_ip"] not in audit_ip, "l'IP cherchée n'apparaît pas en clair dans l'audit")
    status, by_batch = search(base, batch["batch_id"], INVESTIGATOR, page_size=100)
    check(status == 200 and len(by_batch["results"]) == 100 and all(r["merkle_proof"]["valid"] for r in by_batch["results"]),
          "recherche par batch_id : page de 100, chaque preuve Merkle valide")

    approvals = {"X-HK-Approval-A": env("HK_APPROVAL_A"), "X-HK-Approval-B": env("HK_APPROVAL_B")}
    status, one = search(base, log_id, {**INVESTIGATOR, "X-HK-Approval-A": approvals["X-HK-Approval-A"]})
    check(status == 200 and one["decrypted"] is False and event["subject_id"] not in one["log"]["content"],
          "une seule approbation : contenu NON déchiffré")
    status, wrong = search(base, log_id, {**INVESTIGATOR, **approvals, "X-HK-Approval-B": "faux"})
    check(status == 200 and wrong["decrypted"] is False, "approbation B fausse : contenu NON déchiffré")
    before = audit_count()
    status, two = search(base, log_id, {**INVESTIGATOR, **approvals})
    plain = json.loads(two["log"]["content"]) if status == 200 else {}
    check(status == 200 and two["decrypted"] and plain.get("subject_id") == event["subject_id"]
          and plain.get("src_ip") == event["src_ip"], "deux approbations : contenu déchiffré (IP, sujet)")
    check(audit_count() == before + 2 and "forensic_decrypt:allowed" in sql(
        "SELECT action || ':' || result FROM audit_log ORDER BY seq DESC LIMIT 1"), "accès déchiffré audité")

    leak_batch = f.batch(1)
    leak_batch["logs"][0]["free_text"] = "login failed password=HKT-decrypt-9999"
    send(base, resign(f, leak_batch))
    wait_until(lambda: fully_archived(leak_batch["batch_id"]), 10, 0.2)
    status, dec = search(base, leak_batch["logs"][0]["log_id"], {**INVESTIGATOR, **approvals})
    check(status == 200 and "HKT-decrypt-9999" not in dec["log"]["content"] and "REDACTED" in dec["log"]["content"],
          "même déchiffré, un secret reste masqué (jamais stocké)")

    denied_export = metric(base, "hk_forensic_denials_total", '{reason="export"}') or 0
    for label, q, params in (("page_size=10000", log_id, {"page_size": 10000}), ("limit=5000", log_id, {"limit": 5000}),
                             ("joker q=*", "*", {}), ("export=csv", log_id, {"export": "csv"}),
                             ("page 50", batch["batch_id"], {"page": 50})):
        status, resp = search(base, q, INVESTIGATOR, **params)
        check(status in (403, 429) and resp.get("denied") == "export", f"export massif ({label}) -> {status}")
    burst = {**INVESTIGATOR, "X-HK-Case-ID": f"CASE-BURST-{random.randrange(10**6)}"}
    codes = [search(base, log_id, burst)[0] for _ in range(65)]
    check(codes[:60].count(200) == 60 and codes[60:].count(429) == 5,
          f"rafale de 65 recherches sur un dossier : 60 servies, {codes.count(429)} refus 429 au-delà de 60/min")
    check((metric(base, "hk_forensic_denials_total", '{reason="export"}') or 0) >= denied_export + 6,
          "hk_forensic_denials_total{reason=export} incrémenté")

    # journal d'audit
    status, _ = request("GET", "/audit/access", base)
    check(status == 403, f"GET /audit/access sans rôle -> {status}")
    status, page = request("GET", "/audit/access?action=forensic_search&result=denied&page_size=5", base, INVESTIGATOR)
    check(status == 200 and 0 < len(page["entries"]) <= 5 and all(e["action"] == "forensic_search" for e in page["entries"]),
          f"GET /audit/access filtré et paginé ({page.get('total')} lignes forensic_search/denied)")
    rows = sql("SELECT json_build_object('at', at, 'action', action, 'role', role, 'case_id', case_id, 'reason', reason,"
               " 'result', result, 'details', details, 'p', previous_hash, 'c', current_hash) FROM audit_log ORDER BY seq").splitlines()
    prev, intact = "0" * 64, True
    for line in rows:
        r = json.loads(line)
        at = datetime.fromisoformat(r["at"]).astimezone(timezone.utc).isoformat()
        content = json.dumps({"at": at, "action": r["action"], "role": r["role"], "case_id": r["case_id"],
                              "reason": r["reason"], "result": r["result"], "details": r["details"]},
                             sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        intact &= r["p"] == prev and r["c"] == hashlib.sha256(prev.encode() + content).hexdigest()
        prev = r["c"]
    check(intact, f"chaîne audit_log recalculée ici : intacte ({len(rows)} lignes)")
    tamper = subprocess.run(["docker", "compose", "exec", "-T", "hot", "sh", "-c",
                             'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "UPDATE audit_log SET result=\'x\' WHERE seq=1"'],
                            cwd=TEAM_DIR, capture_output=True, text=True)
    check(tamper.returncode != 0 and "ajout seul" in tamper.stderr, "audit_log en ajout seul : UPDATE refusé par la base")
    check(metric(base, "hk_chain_valid", '{chain="audit"}') == 1, "hk_chain_valid{chain=audit} = 1")
    personal = [v for v in (event["src_ip"], event["subject_id"], event["actor"]) if v in "\n".join(rows)]
    check(not personal, "aucune donnée personnelle en clair dans audit_log")

    # crypto-effacement
    subject = event["subject_id"]
    pseudo = pseudonym(hmac_key, subject)
    token = {"Authorization": f"Bearer {env('HK_JURY_TOKEN')}"}
    status, _ = request("POST", f"/privacy/erase/{subject}", base)
    check(status == 401, f"effacement sans jeton -> {status}")
    status, _ = request("POST", f"/privacy/erase/{subject}", base, {**token, "X-HK-Approval-A": approvals["X-HK-Approval-A"]})
    check(status == 403, f"effacement avec une seule approbation -> {status}")
    check(sql(f"SELECT wrapped_key IS NOT NULL FROM subject_keys WHERE subject_pseudo='{pseudo}'") == "t",
          "après refus : la clé du sujet est intacte")
    # lecture de la VERSION verrouillée enregistrée à l'archivage (la partie 3 a empilé une version au-dessus)
    versions = {n: storage_of(batch["batch_id"])[n]["version_id"] for n in ("n2", "n3")}
    worm_read = f"""
k = "{key_of(batch['batch_id'])}"
v = {versions!r}
print(json.dumps([hashlib.sha256(read(n, k, v[n])).hexdigest() for n in ("n2", "n3")]))
"""
    worm_before = minio(worm_read)
    chain_before = sql("SELECT string_agg(current_hash, '' ORDER BY seq) FROM custody")
    status, erased = request("POST", f"/privacy/erase/{subject}", base, {**token, **approvals})
    check(status == 200 and erased.get("proof", {}).get("destroyed_key_id"), f"effacement avec jeton + deux approbations -> {status}")
    key_row = sql(f"SELECT wrapped_key IS NULL, destroyed_at IS NOT NULL FROM subject_keys WHERE subject_pseudo='{pseudo}'")
    check(key_row == "t|t", "subject_keys : wrapped_key = NULL, destroyed_at renseigné")
    check(sql(f"SELECT count(*) FROM events WHERE subject_pseudo='{pseudo}'") == "0", "base chaude : plus aucune ligne liée au sujet")
    status, after = search(base, log_id, {**INVESTIGATOR, **approvals})
    check(status == 200 and subject not in after["log"]["content"] and event["src_ip"] not in after["log"]["content"]
          and after["custody"]["integrity_status"] == "erased", "même avec les deux approbations : données du sujet illisibles")
    check(after["merkle_proof"]["valid"] and verify_proof(after["merkle_proof"]), "racine Merkle toujours valide après effacement")
    check(sql("SELECT string_agg(current_hash, '' ORDER BY seq) FROM custody").startswith(chain_before),
          "chaîne de garde inchangée par l'effacement")
    worm_after = minio(worm_read)
    check(worm_after == worm_before == [storage_of(batch["batch_id"])["sha256"]] * 2, "objets WORM N2/N3 inchangés")
    readable = minio(f"""
doc = json.loads(read("n3", "{key_of(batch['batch_id'])}", "{versions['n3']}"))
print(json.dumps(any(v in json.dumps(doc) for v in {[subject, event['src_ip'], event['actor']]!r})))
""")
    check(readable is False, "lecture directe de N3 : rien de lisible sur le sujet")
    status, st = request("GET", f"/privacy/status/{subject}", base)
    check(status == 200 and st["erased"] and st["proof"]["proof_hash"] == erased["proof"]["proof_hash"]
          and subject not in json.dumps(st), "GET /privacy/status : effacé, preuve consultable, sans donnée personnelle")
    status, unknown = request("GET", "/privacy/status/sujet-jamais-vu-123", base)
    check(status == 200 and unknown == {"subject_pseudo": pseudonym(hmac_key, "sujet-jamais-vu-123"), "erased": False},
          "sujet non effacé : la réponse ne révèle rien d'autre")
    check(sql(f"SELECT count(*) FROM privacy_erasures WHERE subject_pseudo='{pseudo}'") == "1"
          and "erase:success" in sql("SELECT string_agg(action || ':' || result, ',') FROM audit_log WHERE action='erase'"),
          "preuve d'effacement en base et ligne d'audit")
    erased_gauge, _ = wait_until(lambda: (metric(base, "hk_privacy_subjects", '{state="erased"}') or 0) >= 1, 15, 1)
    check(bool(erased_gauge), "hk_privacy_subjects{state=erased} >= 1")
    new_batch = f.batch(3)
    for e in new_batch["logs"]:
        e["subject_id"] = subject
    send(base, resign(f, new_batch))
    wait_until(lambda: fully_archived(new_batch["batch_id"]), 10, 0.2)
    status, later = search(base, new_batch["logs"][0]["log_id"], {**INVESTIGATOR, **approvals})
    check(status == 200 and subject not in later["log"]["content"],
          "données reçues APRÈS l'effacement : illisibles elles aussi")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:19443")
    parser.add_argument("--kit", type=Path, default=TEAM_DIR.parent / "Phase 1 HK_2026")
    parser.add_argument("--skip-outage", action="store_true", help="ne pas arrêter cold-n2")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    f = Factory(args.kit)
    hmac_key = env("HK_HMAC_KEY")

    batches = part3(base, f, hmac_key)
    part3_parallel(base, f)
    part4(base, f, batches["leak"], args.skip_outage)
    part5(base, f, hmac_key, batches["mixed"])

    failed = [label for ok, label in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications réussies")
    for label in failed:
        print(f"  ÉCHEC : {label}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
