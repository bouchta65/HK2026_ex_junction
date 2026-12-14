"""Tests unitaires de la partie 2 (sans base, sans réseau, sans kit) : python -m pytest api/tests -q

Couvre : équivalence de la canonicalisation optimisée avec hklib, contrôle de structure strict,
JSON hostile, ordre des contrôles 1 -> 5 (premier échec gagnant), fenêtre glissante PoW.
"""

import base64
import copy
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, ingest, pipeline, privacy  # noqa: E402

HMAC_KEY = "test-hmac-key"


# --- fabrique de lots -----------------------------------------------------------

def _public_key_b64(key: ec.EllipticCurvePrivateKey) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


TRUSTED_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
TRUSTED_FP = hklib.key_fingerprint(_public_key_b64(TRUSTED_KEY))


def make_event(i: int = 0, **override) -> dict:
    event = {
        "log_id": str(uuid.uuid4()), "timestamp": "2026-01-01T12:00:00.000Z",
        "source_type": "http", "source_node": "node-01", "src_ip": f"198.51.100.{i % 250 + 1}",
        "dst_ip": "203.0.113.9", "subject_id": f"subject-{i:03d}", "actor": f"user-{i:03d}",
        "action": "read_profile", "status": 200,
        "free_text": "Opération « locale » terminée ✓ \\ \" \n\t", "event_type": "normal",
    }
    event.update(override)
    return event


def find_nonce(challenge: str, payload_hash: str, bits: int, valid: bool = True) -> int:
    nonce = 0
    while (hklib.leading_zero_bits(hklib.pow_digest(challenge, payload_hash, nonce)) >= bits) != valid:
        nonce += 1
    return nonce


def make_batch(count: int = 3, key=TRUSTED_KEY, pow_bits: int = 8, logs: list | None = None) -> dict:
    logs = logs if logs is not None else [make_event(i) for i in range(count)]
    canonical = hklib.canonical_json(logs)
    payload_hash = hklib.sha256_hex(canonical)
    challenge = "challenge-" + uuid.uuid4().hex[:8]
    return {
        "batch_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source_module": "unit-test", "public_key": _public_key_b64(key), "payload_hash": payload_hash,
        "signature": base64.b64encode(key.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode(),
        "pow_challenge": challenge, "pow_nonce": find_nonce(challenge, payload_hash, pow_bits),
        "pow_difficulty": 8, "logs": logs,
    }


def body(value) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode()


@pytest.fixture(autouse=True)
def worker_config():
    pipeline.init_worker(HMAC_KEY, TRUSTED_FP)


# --- canonicalisation ------------------------------------------------------------

@pytest.mark.parametrize("count", [1, 2, 3, 7, 500])
def test_single_pass_canonicalisation_equals_hklib(count):
    logs = [make_event(i, free_text="é \x00" * (i % 3)) for i in range(count)]
    canonical, leaves = pipeline.canonical_and_leaves(logs)
    assert canonical == hklib.canonical_json(logs)
    assert leaves == hklib.merkle_leaves(logs)


# --- contrôle 1 : structure --------------------------------------------------------

def test_valid_batch_parses():
    batch = make_batch()
    parsed = pipeline.parse_batch(body(batch))
    assert parsed.raw == batch and len(parsed.event_times) == 3


STRUCTURE_DEFECTS = {
    "extra envelope field": lambda b: b.update(extra=1),
    "extra event field": lambda b: b["logs"][0].update(extra=1),
    "missing field": lambda b: b.pop("pow_nonce"),
    "no events": lambda b: b.update(logs=[]),
    "501 events": lambda b: b.update(logs=[make_event()] * 501),
    "status bool": lambda b: b["logs"][0].update(status=True),
    "status float": lambda b: b["logs"][0].update(status=200.0),
    "status string": lambda b: b["logs"][0].update(status="200"),
    "status > 599": lambda b: b["logs"][0].update(status=600),
    "negative nonce": lambda b: b.update(pow_nonce=-1),
    "nonce > bigint": lambda b: b.update(pow_nonce=2**63),
    "difficulty 7": lambda b: b.update(pow_difficulty=7),
    "uppercase hash": lambda b: b.update(payload_hash=b["payload_hash"].upper()),
    "batch_id not uuid": lambda b: b.update(batch_id=b["batch_id"].replace("-", "")),
    "naive created_at": lambda b: b.update(created_at="2026-01-01T12:00:00"),
    "impossible date": lambda b: b.update(created_at="2026-02-30T12:00:00Z"),
    "trailing newline": lambda b: b.update(created_at=b["created_at"] + "\n"),
    "bad base64 key": lambda b: b.update(public_key="!" * 120),
    "empty source_module": lambda b: b.update(source_module=""),
    "free_text > 4096": lambda b: b["logs"][0].update(free_text="x" * 4097),
    "unknown event_type": lambda b: b["logs"][0].update(event_type="other"),
}


@pytest.mark.parametrize("mutate", STRUCTURE_DEFECTS.values(), ids=STRUCTURE_DEFECTS.keys())
def test_structure_defects_are_422(mutate):
    batch = make_batch()
    mutate(batch)
    with pytest.raises(pipeline.Rejected) as exc:
        pipeline.parse_batch(body(batch))
    assert (exc.value.cause, exc.value.code) == ("structure", 422)


HOSTILE = {"empty": b"", "array": b"[]", "null": b"null", "truncated": b"{", "nan": b'{"a": NaN}',
           "bad utf-8": b"\xff\xfe", "deep nesting": b"[" * 100_000, "duplicate key": b'{"a": 1, "a": 2}'}


@pytest.mark.parametrize("raw", HOSTILE.values(), ids=HOSTILE.keys())
def test_hostile_json_is_422(raw):
    with pytest.raises(pipeline.Rejected) as exc:
        pipeline.parse_batch(raw)
    assert exc.value.code == 422


def test_error_detail_never_echoes_input():
    batch = make_batch()
    batch["logs"][0]["status"] = "SECRET-VALUE-123"
    with pytest.raises(pipeline.Rejected) as exc:
        pipeline.parse_batch(body(batch))
    assert "SECRET-VALUE-123" not in exc.value.detail


# --- contrôles 2 à 5 : analyse complète, ordre respecté ----------------------------------

def test_valid_batch_passes_all_checks():
    batch = make_batch(5)
    a = pipeline.analyze(body(batch), 8)
    assert a.rejected is None and a.checks_done and a.pow_bits >= 8
    assert a.fingerprint == TRUSTED_FP
    assert a.merkle_root == hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
    rows = [line.split("\t") for line in a.rows_copy.decode().splitlines()]
    columns = pipeline.COPY_COLUMNS
    assert len(rows) == 5 and all(len(row) == len(columns) for row in rows)
    assert [int(row[columns.index("leaf_index")]) for row in rows] == list(range(5))
    assert [row[columns.index("leaf_hash")] for row in rows] == list(a.merkle_leaves)
    assert {row[columns.index("batch_id")] for row in rows} == {batch["batch_id"]}


def test_rows_never_contain_identifiers_in_clear():
    batch = make_batch(5)
    rows = pipeline.analyze(body(batch), 6).rows_copy.decode()
    for event in batch["logs"]:
        for value in (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"], event["free_text"]):
            assert value not in rows


def test_copy_escaping_keeps_one_line_per_row():
    hostile = "a\tb\nc\rd\\e\x00f"
    logs = [make_event(0, action=hostile, source_node=hostile[:60])]
    cleaned = [privacy.clean_event(event, "k") for event in logs]
    copy = pipeline.event_rows_copy("b", logs, cleaned, [datetime.now(timezone.utc)], ("00",)).decode()
    lines = copy.splitlines()
    assert len(lines) == 1 and len(lines[0].split("\t")) == len(pipeline.COPY_COLUMNS)
    assert "\x00" not in copy
    assert "a\\tb\\nc\\rd\\\\e�f" in copy           # échappements du format texte de COPY
    assert lines[0].split("\t")[pipeline.COPY_COLUMNS.index("content_masked")] == pipeline._copy_text(cleaned[0]["content_masked"])


def test_insufficient_pow_stops_before_expensive_checks():
    batch = make_batch()
    batch["pow_nonce"] = find_nonce(batch["pow_challenge"], batch["payload_hash"], 6, valid=False)
    a = pipeline.analyze(body(batch), 6)
    assert a.pow_bits < 6 and not a.checks_done and a.rejected is None


def test_tampered_content_is_hash_422():
    batch = make_batch()
    batch["logs"][0]["action"] = "tampered"
    assert pipeline.analyze(body(batch), 6).rejected[:2] == ("hash", 422)


def test_other_key_is_key_403():
    assert pipeline.analyze(body(make_batch(key=OTHER_KEY)), 6).rejected[:2] == ("key", 403)


def test_resealed_by_attacker_is_signature_403():
    # L'attaquant modifie un log, recalcule le hash et la PoW, mais ne peut pas re-signer.
    batch = make_batch()
    batch["logs"][0]["action"] = "tampered"
    batch["payload_hash"] = hklib.payload_hash(batch["logs"])
    batch["pow_nonce"] = find_nonce(batch["pow_challenge"], batch["payload_hash"], 8)
    assert pipeline.analyze(body(batch), 6).rejected[:2] == ("signature", 403)


def test_garbage_signature_is_signature_403():
    batch = make_batch()
    batch["signature"] = base64.b64encode(b"\x30" * 70).decode()
    assert pipeline.analyze(body(batch), 6).rejected[:2] == ("signature", 403)


def test_first_failing_check_wins():
    # hash + clé + signature fausses : c'est le hash (contrôle 3) qui est signalé
    batch = make_batch(key=OTHER_KEY)
    batch["logs"][0]["action"] = "tampered"
    assert pipeline.analyze(body(batch), 6).rejected[0] == "hash"
    # structure + PoW fausses : c'est la structure (contrôle 1)
    batch = make_batch()
    batch["pow_nonce"] = find_nonce(batch["pow_challenge"], batch["payload_hash"], 6, valid=False)
    batch["extra"] = 1
    assert pipeline.analyze(body(batch), 6).rejected[0] == "structure"


def test_untrusted_configuration_rejects_everything():
    pipeline.init_worker(HMAC_KEY, "")
    assert pipeline.analyze(body(make_batch()), 6).rejected[0] == "key"


def test_rejection_peek_only_keeps_wellformed_batch_id():
    a = pipeline.analyze(b'{"batch_id": "DROP TABLE x", "source_module": "m", "logs": [1, 2]}', 6)
    assert a.rejected[0] == "structure" and a.peek_batch_id is None
    assert a.peek_source_module == "m" and a.events == 2


# --- contrôle 2 : fenêtre glissante ---------------------------------------------------

def test_pow_window_switches_and_decays(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(ingest.time, "monotonic", lambda: clock[0])
    window = ingest.PowWindow()
    assert window.register(20_000) == 6        # exactement 20 000 : 6 bits
    assert window.register(1) == 8             # au-delà, lot courant compris : 8 bits
    clock[0] += 0.999
    assert window.register(1) == 8             # toujours dans la même seconde
    clock[0] += 0.002                          # les deux premiers lots sortent de la fenêtre
    assert window.current_bits() == 6
    window.tick()
    assert ingest.metrics.pow_difficulty._value.get() == 6
    assert ingest.metrics.pow_window_events._value.get() == 1


def test_analysis_is_picklable():
    import pickle
    a = pipeline.analyze(body(make_batch()), 6)
    assert pickle.loads(pickle.dumps(a)) == a


def test_body_copy_is_not_mutated():
    batch = make_batch()
    snapshot = copy.deepcopy(batch)
    pipeline.analyze(body(batch), 6)
    assert batch == snapshot
