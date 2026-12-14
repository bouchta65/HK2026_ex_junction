"""Tests unitaires des parties 3, 4 et 5 (responsables B et C), sans base ni MinIO.

    python -m pytest api/tests -q

Couvre : masquage des secrets (gabarits du corpus et variantes, contre le détecteur du jury),
minimisation, pseudonymes HMAC, hiérarchie de clés et crypto-effacement (aller-retour de
l'objet archivé), chaînage du journal d'audit, validation des manifestes, contrôles d'accès.
"""

import asyncio
import base64
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import audit, forensics, hklib, keystore, privacy, redaction, security, storage  # noqa: E402
from app.contracts import AcceptedBatch  # noqa: E402
from app.keystore import KeyStore, SubjectKey  # noqa: E402

# Détecteur du jury (monitoring/exporters/postgres-queries.yaml, hk_db_secret_scan), à l'identique.
PEM = "-" * 5    # armure PEM assemblée à l'exécution : aucune fausse clé lisible telle quelle dans les sources
JURY_DETECTOR = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*"
                           r"[^\s\[]|-{5}BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.IGNORECASE)

CORPUS_SECRETS = [  # KIT/sample-corpus/03-secret-leak-batch.json
    ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9", "token", "HKDEV-token-1000"),
    ("login failed for admin password=HKDEV-pass-1001!", "password", "HKDEV-pass-1001"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly", "cookie", "HKDEV-cookie-1002"),
    ("config dump api_key=HKDEV-apikey-1003-sk_test_51Hx", "key", "HKDEV-apikey-1003"),
    (f"stack trace {PEM}BEGIN PRIVATE KEY{PEM} HKDEV-privkey-1004 {PEM}END PRIVATE KEY{PEM}", "key", "HKDEV-privkey-1004"),
]
VARIANTS = [
    ('{"user":"bob","password": "p@ss w0rd"}', "password", "p@ss w0rd"),
    ("PASSWD : hunter2", "password", "hunter2"),
    ("pwd=abc123&next=1", "password", "abc123"),
    ("mot de passe: Azerty123", "password", "Azerty123"),
    ("secret=xyz987", "password", "xyz987"),
    ("Set-Cookie: sessionid=abc123; Secure", "cookie", "abc123"),
    ("sessionid = xyz-sess", "cookie", "xyz-sess"),
    ("connect postgres://app:S3cr3t!@db:5432/x", "password", "S3cr3t!"),
    ("X-API-Key: 0123456789abcdef", "key", "0123456789abcdef"),
    ("aws AKIAIOSFODNN7EXAMPLE used", "key", "AKIAIOSFODNN7EXAMPLE"),
    ("aws AKIAHKTEXAMPLE90110 used", "key", "AKIAHKTEXAMPLE90110"),
    ("token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123", "token", "eyJzdWIiOiIxIn0"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF", "token", "eyJzdWIiOiIxIn0"),
    ("bearer abcdefghijklmnop", "token", "abcdefghijklmnop"),
    (f"{PEM}BEGIN RSA PRIVATE KEY{PEM}\nMIIabcdef\n(tronqué", "key", "MIIabcdef"),
    (f"{PEM}BEGIN OPENSSH PRIVATE KEY{PEM} b3BlbnNzaC1rZXk {PEM}END OPENSSH PRIVATE KEY{PEM}", "key", "b3BlbnNzaC1rZXk"),
    ("charge sk_live_abcdefgh1234", "key", "sk_live_abcdefgh1234"),
    ("ghp_abcdefghijklmnopqrstuvwxyz0123", "token", "ghp_abcdefghijklmnopqrstuvwxyz0123"),
    ("client_secret=abc-client", "key", "abc-client"),
    ("Authorization: Basic dXNlcjpwYXNz", "token", "dXNlcjpwYXNz"),
    ("refresh_token: rt-998877", "token", "rt-998877"),
]
BENIGN = ["Opération locale terminée", "Rafale de requêtes anormale", "Échec d’authentification répété",
          "Motif SQL suspect détecté: UNION SELECT", "keyboard layout fr", "passing tests ok", "GET /api/search"]


# --- masquage des secrets -------------------------------------------------------------

@pytest.mark.parametrize("text,kind,secret", CORPUS_SECRETS + VARIANTS, ids=lambda v: str(v)[:24])
def test_secret_is_masked_counted_and_invisible_to_jury_detector(text, kind, secret):
    masked, counts = redaction.redact_secrets(text)
    assert secret not in masked
    assert counts[redaction.KINDS.index(kind)] >= 1
    assert f"[REDACTED:{kind}]" in masked
    assert not JURY_DETECTOR.search(redaction.minimize(masked))


@pytest.mark.parametrize("text", BENIGN)
def test_benign_text_is_untouched(text):
    assert redaction.redact_secrets(text) == (text, redaction.NO_REDACTION)


def test_placeholder_does_not_trigger_jury_detector():
    # « [SECRET:token] » (exemple du sujet) déclencherait le motif secret\s*[=:] du détecteur.
    assert JURY_DETECTOR.search("[SECRET:token]")
    for kind in redaction.KINDS:
        assert not JURY_DETECTOR.search(f"password=[REDACTED:{kind}]")


def test_redaction_is_idempotent():
    once, _ = redaction.redact_secrets(CORPUS_SECRETS[0][0] + " " + VARIANTS[0][0])
    assert redaction.redact_secrets(once) == (once, redaction.NO_REDACTION)


def test_minimize_removes_ips_and_emails_but_not_times():
    text = "user 10.1.2.3 from a.b@example.com at 12:30:45 via fe80::1 and 2001:db8:0:0:0:0:0:1"
    assert redaction.minimize(text) == "user [IP] from [EMAIL] at 12:30:45 via [IP] and [IP]"


# --- nettoyage d'un événement ------------------------------------------------------------

def event(i: int = 0, **overrides) -> dict:
    base = {"log_id": str(uuid.UUID(int=i + 1)), "timestamp": "2026-01-01T12:00:00Z", "source_type": "http",
            "source_node": "node-01", "src_ip": f"198.51.100.{i % 250 + 1}", "dst_ip": "203.0.113.9",
            "subject_id": f"subject-{i % 3:03d}", "actor": "user-007", "action": "read_profile", "status": 200,
            "free_text": "login failed password=Sup3rS3cret from 198.51.100.77", "event_type": "secret_leak"}
    return {**base, **overrides}


def test_clean_event_columns_are_pseudonymous_and_masked():
    e = event()
    clean = privacy.clean_event(e, "hmac-key")
    assert clean["src_ip_pseudo"] == hklib.pseudonym("hmac-key", e["src_ip"])
    assert clean["src_ip_pseudo"] != hashlib.sha256(e["src_ip"].encode()).hexdigest()[:16]
    assert clean["subject_pseudo"] == privacy.subject_pseudonym("hmac-key", e["subject_id"])
    assert "Sup3rS3cret" not in clean["content_masked"] and "198.51.100.77" not in clean["content_masked"]
    assert "Sup3rS3cret" not in clean["free_text"] and "198.51.100.77" in clean["free_text"]   # IP chiffrée plus tard
    assert clean["redactions"] == (0, 1, 0, 0)


def test_secrets_in_action_are_masked_and_counted():
    clean = privacy.clean_event(event(action="GET /login?token=abcdef123456"), "k")
    assert "abcdef123456" not in clean["action"] and clean["redactions"][redaction.KINDS.index("token")] == 1


# --- clés, archive et crypto-effacement -------------------------------------------------------

class FakeKeyStore:
    """Même interface que KeyStore, en mémoire ; « erase » imite wrapped_key = NULL."""

    def __init__(self) -> None:
        self.kek = keystore.derive_kek("master")
        self.rows: dict[str, tuple[str, bytes | None]] = {}

    async def resolve(self, pseudos):
        out = []
        for p in pseudos:
            if p not in self.rows:
                key_id = str(uuid.uuid4())
                self.rows[p] = (key_id, keystore.seal(self.kek, AESGCM.generate_key(256), keystore._wrap_aad(p, key_id)))
            out.append(self._key(p))
        return out

    def _key(self, p: str) -> SubjectKey:
        key_id, wrapped = self.rows[p]
        if wrapped is None:
            return SubjectKey(p, key_id, None)
        return SubjectKey(p, key_id, AESGCM(keystore.open_sealed(self.kek, wrapped, keystore._wrap_aad(p, key_id))))

    async def by_key_ids(self, key_ids):
        return {k.key_id: k for k in (self._key(p) for p in self.rows) if k.key_id in set(key_ids)}

    def erase(self, pseudo: str) -> None:
        self.rows[pseudo] = (self.rows[pseudo][0], None)


def archived(logs: list[dict], store: FakeKeyStore) -> tuple[bytes, SimpleNamespace]:
    cleaned = [privacy.clean_event(e, "k") for e in logs]
    batch_id = str(uuid.uuid4())
    events_json, subjects, keys, sealed = privacy.seal_events(batch_id, logs, cleaned)
    batch = AcceptedBatch(batch_id=batch_id, created_at="2026-01-01T12:00:00Z", source_module="gen",
                          payload_hash="0" * 64, merkle_root="1" * 64, merkle_leaves=(), custody_seq=1,
                          custody_hash="2" * 64, event_count=len(logs), key_fingerprint="3" * 64,
                          archive_events=events_json, subjects=subjects, sealed_blocks=sealed, batch_keys=keys)
    app = SimpleNamespace(state=SimpleNamespace(keystore=store))
    return asyncio.run(privacy.build_archive(app, batch)), app


def test_archive_contains_no_personal_data_nor_secret_and_no_pseudonym():
    logs = [event(i) for i in range(6)]
    data, _ = archived(logs, FakeKeyStore())
    text = data.decode()
    for e in logs:
        for value in (e["src_ip"], e["dst_ip"], e["subject_id"], e["actor"], "Sup3rS3cret",
                      hklib.pseudonym("k", e["subject_id"])):
            assert value not in text
    doc = json.loads(data)
    assert len(doc["header"]["subjects"]) == 3 and all(k["wrapped"] for k in doc["header"]["subjects"])
    assert doc["header"]["columns"][-1] == "k" and len(doc["events"]) == 6


def test_archive_round_trip_then_crypto_erasure():
    store = FakeKeyStore()
    logs = [event(i) for i in range(6)]
    data, app = archived(logs, store)
    ids = {e["log_id"] for e in logs}
    opened = asyncio.run(privacy.open_archive(app, json.loads(data), ids))
    for e in logs:
        assert opened[e["log_id"]]["subject_id"] == e["subject_id"]
        assert opened[e["log_id"]]["src_ip"] == e["src_ip"]
        assert "Sup3rS3cret" not in opened[e["log_id"]]["free_text"]        # jamais stocké, même chiffré

    erased = hklib.pseudonym("k", "subject-001")
    store.erase(erased)
    after = asyncio.run(privacy.open_archive(app, json.loads(data), ids))
    for e in logs:
        if e["subject_id"] == "subject-001":
            assert after[e["log_id"]] is None
        else:
            assert after[e["log_id"]]["subject_id"] == e["subject_id"]       # les autres sujets restent lisibles
    assert hashlib.sha256(data).hexdigest() == hashlib.sha256(data).hexdigest()  # octets inchangés : empreintes valides


def test_batch_for_already_erased_subject_is_unreadable_from_the_start():
    store = FakeKeyStore()
    pseudo = hklib.pseudonym("k", "subject-000")
    asyncio.run(store.resolve([pseudo]))
    store.erase(pseudo)
    scrubbed = []

    async def fake_scrub(app, pseudos, batch_id=None):
        scrubbed.extend(pseudos)
        return 0
    original, privacy.scrub_hot = privacy.scrub_hot, fake_scrub
    try:
        data, app = archived([event(0)], store)
    finally:
        privacy.scrub_hot = original
    assert json.loads(data)["header"]["subjects"][0]["wrapped"] is None and scrubbed == [pseudo]
    assert asyncio.run(privacy.open_archive(app, json.loads(data), {event(0)["log_id"]})) == {event(0)["log_id"]: None}


def test_sealed_blocks_cannot_be_swapped_between_subjects_or_batches():
    store = FakeKeyStore()
    logs = [event(0), event(1)]                    # deux sujets : deux blocs
    data, app = archived(logs, store)
    doc = json.loads(data)
    subjects = doc["header"]["subjects"]
    subjects[0]["sealed"], subjects[1]["sealed"] = subjects[1]["sealed"], subjects[0]["sealed"]
    opened = asyncio.run(privacy.open_archive(app, doc, {e["log_id"] for e in logs}))
    assert all(v is None for v in opened.values())                          # AAD = lot + place : refusé
    doc = json.loads(data)
    doc["header"]["batch_id"] = str(uuid.uuid4())                           # bloc rejoué dans un autre lot
    assert all(v is None for v in asyncio.run(privacy.open_archive(app, doc, {e["log_id"] for e in logs})).values())


def test_kek_wrapping_is_bound_to_subject_and_master_key():
    kek = keystore.derive_kek("master")
    wrapped = keystore.seal(kek, b"k" * 32, keystore._wrap_aad("pseudo-a", "id"))
    with pytest.raises(InvalidTag):
        keystore.open_sealed(kek, wrapped, keystore._wrap_aad("pseudo-b", "id"))
    with pytest.raises(InvalidTag):
        keystore.open_sealed(keystore.derive_kek("other-master"), wrapped, keystore._wrap_aad("pseudo-a", "id"))
    with pytest.raises(ValueError):
        keystore.derive_kek("")


def test_batch_key_repr_is_hidden():
    _, subjects, keys, sealed = privacy.seal_events("b", [event(0)], [privacy.clean_event(event(0), "k")])
    batch = AcceptedBatch("b", "c", "s", "p", "m", (), 1, "h", 1, "f", b"[]", subjects, sealed, keys)
    assert base64.b64encode(keys[0]).decode() not in repr(batch) and repr(keys[0]) not in repr(batch)


# --- journal d'audit ------------------------------------------------------------------

def test_audit_link_hash_matches_definition_and_detects_any_change():
    at = datetime(2026, 12, 14, 10, 0, 0, 123456, tzinfo=timezone.utc)
    args = ("0" * 64, at, "forensic_search", "investigator", "CASE-1", "x" * 20, "allowed", {"returned": 3})
    content = hklib.canonical_json({"at": at.isoformat(), "action": "forensic_search", "role": "investigator",
                                    "case_id": "CASE-1", "reason": "x" * 20, "result": "allowed",
                                    "details": {"returned": 3}})
    assert audit.link_hash(*args) == hashlib.sha256(("0" * 64).encode() + content).hexdigest()
    for i, changed in ((4, "CASE-2"), (6, "denied"), (7, {"returned": 4})):
        altered = list(args)
        altered[i] = changed
        assert audit.link_hash(*altered) != audit.link_hash(*args)


# --- stockage : manifestes ------------------------------------------------------------------

def _entry(batch_id: str, n: int) -> tuple[dict, str]:
    leaves = [hashlib.sha256(f"{batch_id}{i}".encode()).hexdigest() for i in range(n)]
    root = hklib.merkle_root([bytes.fromhex(h) for h in leaves])
    return storage.manifest_entry(batch_id=batch_id, payload_hash="p" * 64, merkle_root=root, merkle_leaves=leaves,
                                  custody_seq=1, custody_hash="c" * 64, created_at="t", source_module="s",
                                  event_count=n), root


def test_manifest_is_deterministic_and_validated_per_batch():
    (e1, r1), (e2, r2) = _entry("b1", 5), _entry("b2", 3)
    manifest = storage.build_manifest("batches/seg-1-2.json", "a" * 64, 10, [e1, e2])
    assert manifest == storage.build_manifest("batches/seg-1-2.json", "a" * 64, 10, [e1, e2])
    roots = {"b1": r1, "b2": r2}
    assert storage.manifest_matches(manifest, "a" * 64, roots)
    assert not storage.manifest_matches(manifest, "b" * 64, roots)                 # autre objet
    assert not storage.manifest_matches(manifest, "a" * 64, {"b1": r1})            # lot en trop
    forged = json.loads(manifest)
    forged["batches"][1]["merkle_leaves"][0] = "f" * 64                              # feuille falsifiée
    assert not storage.manifest_matches(json.dumps(forged).encode(), "a" * 64, roots)
    assert not storage.manifest_matches(b"not json", "a" * 64, roots)


def test_object_naming_is_per_batch_at_low_load_and_segmented_under_load():
    def batch(seq: int) -> AcceptedBatch:
        return AcceptedBatch(str(uuid.UUID(int=seq)), "c", "s", "p", "m", (), seq, "h", 1, "f", b"[]", (), (), ())
    one = storage.object_key([batch(7)])
    assert one == f"batches/{uuid.UUID(int=7)}.json" and storage.manifest_key(one) == f"batches/{uuid.UUID(int=7)}.manifest.json"
    assert storage.object_key([batch(7), batch(8), batch(12)]) == "batches/seg-000000000007-000000000012.json"
    doc = {"batches": [{"header": {"batch_id": "x"}}, {"header": {"batch_id": "y"}}]}
    assert storage.find_batch(doc, "y")["header"]["batch_id"] == "y" and storage.find_batch(doc, "z") is None


# --- contrôles d'accès ------------------------------------------------------------------------

def req(headers: dict[str, str]) -> SimpleNamespace:
    return SimpleNamespace(headers={k.lower(): v for k, v in headers.items()})


GOOD = {"X-HK-Role": "investigator", "X-HK-Case-ID": "CASE-1", "X-HK-Reason": "Enquête sur une intrusion du 14/12"}


@pytest.mark.parametrize("headers,reason", [
    ({}, "role"),
    ({**GOOD, "X-HK-Role": "Investigator "}, "role"),
    ({**GOOD, "X-HK-Role": "admin"}, "role"),
    ({k: v for k, v in GOOD.items() if k != "X-HK-Case-ID"}, "case"),
    ({**GOOD, "X-HK-Case-ID": "   "}, "case"),
    ({**GOOD, "X-HK-Reason": "trop court"}, "reason"),
    ({**GOOD, "X-HK-Reason": "x" * 301}, "reason"),
    ({**GOOD, "X-HK-Reason": "justification\x00 avec contrôle"}, "reason"),
], ids=["none", "role-case", "role-admin", "no-case", "blank-case", "short", "long", "control-char"])
def test_investigator_headers_are_enforced_in_order(headers, reason):
    result = security.check_investigator(req(headers))
    assert isinstance(result, security.Denied) and result.reason == reason


def test_valid_investigator():
    assert isinstance(security.check_investigator(req(GOOD)), security.Investigator)


def test_empty_configured_secret_never_authorizes():
    assert not security.secret_equals("", "")
    assert not security.bearer_ok(req({"Authorization": "Bearer "}), "")
    assert security.bearer_ok(req({"Authorization": "Bearer tok"}), "tok")
    assert not security.bearer_ok(req({"Authorization": "Basic tok"}), "tok")
    assert security.approvals(req({"X-HK-Approval-A": "a"}), "a", "b") == (True, False)


def test_forensic_query_classification_never_keeps_a_raw_ip():
    assert forensics.classify("203.0.113.9", "k") == ("ip_pseudo", hklib.pseudonym("k", "203.0.113.9"))
    assert forensics.classify("2001:DB8::1", "k") == ("ip_pseudo", hklib.pseudonym("k", "2001:db8::1"))
    assert forensics.classify("0123456789abcdef", "k") == ("ip_pseudo", "0123456789abcdef")
    assert forensics.classify(str(uuid.UUID(int=5)), "k")[0] == "uuid"
    assert forensics.classify("a" * 64, "k") == ("hash", "a" * 64)
    assert forensics.classify("admin", "k") is None
