"""Tests unitaires de la réception des lots : sans base, sans MinIO, sans réseau.

Les lots sont signés avec une clé P-256 tirée au hasard à chaque lancement.
"""

import asyncio
import base64
import hashlib
import json
import os
import pickle
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.requests import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("HK_HMAC_KEY", "cle-hmac-factice")
from app import batch_task, db, envelope, hklib, ingest_routes, metrics, rejections  # noqa: E402
from app.models import HTTP_CODES, Accepted, BatchContext, Prepared, Rejected, Replay, SubjectKey  # noqa: E402
from app.pow_window import PowWindow  # noqa: E402
from app.pseudonyms import pseudo  # noqa: E402

KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())


# --- fabrication de lots --------------------------------------------------------

def public_key_b64(key) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


TRUSTED = hklib.key_fingerprint(public_key_b64(KEY))


def make_event(**changes) -> dict:
    return {
        "log_id": str(uuid.uuid4()), "timestamp": "2026-01-01T12:00:00.000Z", "source_type": "http",
        "source_node": "node-01", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1", "subject_id": "subject-001",
        "actor": "user-001", "action": "read", "status": 200, "free_text": "Échec réseau", "event_type": "normal",
        **changes,
    }


def solve(batch: dict, bits: int) -> None:
    nonce = 0
    while not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], nonce, bits):
        nonce += 1
    batch["pow_nonce"] = nonce


def make_batch(events: int = 3, key=KEY, bits: int = 6, created_at: datetime | None = None) -> dict:
    logs = [make_event() for _ in range(events)]
    signature = key.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))
    batch = {
        "batch_id": str(uuid.uuid4()), "created_at": (created_at or datetime.now(timezone.utc)).isoformat(),
        "source_module": "unit-test", "public_key": public_key_b64(key), "payload_hash": hklib.payload_hash(logs),
        "signature": base64.b64encode(signature).decode(), "pow_challenge": "unit-challenge",
        "pow_nonce": 0, "pow_difficulty": bits, "logs": logs,
    }
    solve(batch, bits)
    return batch


def to_bytes(batch) -> bytes:
    return json.dumps(batch, ensure_ascii=False).encode("utf-8")


# --- contrôle 1 : structure -----------------------------------------------------

def test_valid_batch_gives_its_envelope():
    batch = make_batch(events=500)
    lot = envelope.parse_and_check(to_bytes(batch))
    assert (lot.batch_id_raw, lot.event_count, lot.payload_hash) == (batch["batch_id"], 500, batch["payload_hash"])


@pytest.mark.parametrize("value", ["2026-01-01T12:00:00Z", "2026-01-01T12:00:00.123456789+05:30", "2026-01-01t12:00:00z"])
def test_valid_dates(value):
    batch = make_batch()
    batch["created_at"] = batch["logs"][0]["timestamp"] = value
    envelope.parse_and_check(to_bytes(batch))


BAD_ENVELOPE = {
    "batch_id": ["", "pas-un-uuid", "0" * 32, None, 12, str(uuid.uuid4()) + "\n"],
    "created_at": ["2026-01-01", "2026-01-01T12:00:00", "2026-02-30T12:00:00Z", "2026-01-01 12:00:00Z", "hier", 0],
    "source_module": ["", "x" * 65, "a\0b", None, 3],
    "public_key": ["A" * 79, "A" * 1025, "A" * 80 + "===", "é" * 90, "A" * 90 + "\n", None],
    "payload_hash": ["A" * 64, "a" * 63, "a" * 65, None],
    "signature": ["A" * 79, "A" * 257, "-" * 90, []],
    "pow_challenge": ["court", "x" * 129, None],
    "pow_nonce": [-1, True, 1.0, "1", None, 2**63],
    "pow_difficulty": [7, 0, 16, True, "6", 6.0],
    "logs": [[], {}, None, "x", [1], [None], [[]]],
}
BAD_EVENT = {
    "log_id": ["x", None], "timestamp": ["2026-01-01", 5], "source_type": ["ftp", [], None], "event_type": ["", {}],
    "source_node": ["", "x" * 65], "src_ip": ["1", "x" * 46], "dst_ip": [None], "subject_id": ["", "x" * 129],
    "actor": ["", 1], "action": ["", "x" * 513], "free_text": ["x" * 4097, None], "status": [-1, 600, True, 200.0, "200"],
}


@pytest.mark.parametrize("field, value", [(f, v) for f, values in BAD_ENVELOPE.items() for v in values])
def test_bad_envelope_field(field, value):
    batch = make_batch()
    batch[field] = value
    with pytest.raises(envelope.EnvelopeError):
        envelope.parse_and_check(to_bytes(batch))


@pytest.mark.parametrize("field, value", [(f, v) for f, values in BAD_EVENT.items() for v in values])
def test_bad_event_field(field, value):
    batch = make_batch()
    batch["logs"][-1][field] = value
    with pytest.raises(envelope.EnvelopeError):
        envelope.parse_and_check(to_bytes(batch))


def test_missing_and_extra_fields():
    for field in make_batch():
        batch = make_batch(events=1)
        del batch[field]
        with pytest.raises(envelope.EnvelopeError):
            envelope.parse_and_check(to_bytes(batch))
    for target in (lambda b: b, lambda b: b["logs"][0]):
        batch = make_batch(events=1)
        target(batch)["extra"] = 1
        with pytest.raises(envelope.EnvelopeError):
            envelope.parse_and_check(to_bytes(batch))


def test_501_events_are_refused():
    with pytest.raises(envelope.EnvelopeError) as error:
        envelope.parse_and_check(to_bytes(make_batch(events=501)))
    assert error.value.events == 500


def with_text(text: str) -> bytes:
    """Un lot valide dont le texte libre est remplacé par `text`, écrit tel quel dans le JSON."""
    return to_bytes(make_batch(events=1)).replace("Échec réseau".encode(), text.encode("latin-1"))


@pytest.mark.parametrize("body", [
    b"", b"{", b"null", b"[]", b"12", b'"x"', b"\xff\xfe", b"[" * 200_000, b'{"a":' * 100_000,
    b'{"pow_nonce": ' + b"9" * 10_000 + b"}", b'{"logs": NaN}', b'{"logs": -Infinity}', b'{"logs": 1e999}',
    b"\xef\xbb\xbf{}", '{"logs": []}'.encode("utf-16"),
    with_text("\xff"), with_text(r"\ud800"), with_text(r"\uDFFF"), with_text("\xed\xa0\x80"),
])
def test_hostile_bodies_are_refused_without_crash(body):
    with pytest.raises(envelope.EnvelopeError):
        envelope.parse_and_check(body)


def test_escaped_pair_and_null_character_are_accepted_in_event_text():
    for text in (r"\ud83d\ude00", r"\u0000"):
        envelope.parse_and_check(with_text(text))


def test_error_keeps_only_safe_facts():
    batch = make_batch(events=2)
    batch["extra"] = 1
    with pytest.raises(envelope.EnvelopeError) as error:
        envelope.parse_and_check(to_bytes(batch))
    assert (error.value.batch_id, error.value.source_module, error.value.events) == (uuid.UUID(batch["batch_id"]), "unit-test", 2)
    # Les gros corps sont contrôlés dans un autre processus : l'erreur doit survivre au voyage.
    assert pickle.loads(pickle.dumps(error.value)).__dict__ == error.value.__dict__

    batch.update(batch_id="password=hunter2", source_module=["x"], logs="x")
    with pytest.raises(envelope.EnvelopeError) as error:
        envelope.parse_and_check(to_bytes(batch))
    assert (error.value.batch_id, error.value.source_module, error.value.events) == (None, "", 0)


# --- contrôle 2 : fenêtre de la preuve de travail -------------------------------

def test_window_counts_current_batch_before_choosing():
    window = PowWindow()
    for _ in range(40):
        assert window.add(500, 10.0)[1] == 6
    assert window.refresh(10.0) == (20_000, 6)  # exactement 20 000 : encore 6 bits
    assert window.add(1, 10.5) == (20_001, 8)
    assert window.refresh(10.999) == (20_001, 8)
    assert window.refresh(11.0) == (1, 6)       # 1 000 ms révolues : redescend sans trafic
    assert window.refresh(11.5) == (0, 6)


# --- contrôles 3 à 6 ------------------------------------------------------------

def new_keys(pseudos) -> dict[str, SubjectKey]:
    return {name: SubjectKey(name, uuid.uuid4(), os.urandom(32)) for name in pseudos}


def run_task(batch: dict, received_at: datetime | None = None):
    body = to_bytes(batch)
    lot = envelope.parse_and_check(body)
    ctx = BatchContext(received_at or datetime.now(timezone.utc), TRUSTED, new_keys(map(pseudo, lot.subject_ids)))
    return batch_task.process(body, lot, ctx, 6)


@pytest.mark.parametrize("events", [1, 2, 3, 500])
def test_good_batch_matches_reference_library(events):
    batch = make_batch(events=events)
    prepared = run_task(batch)
    assert isinstance(prepared, Prepared)
    assert prepared.merkle_root == hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
    assert prepared.key_fingerprint == TRUSTED
    assert hashlib.sha256(prepared.public_key).hexdigest() == TRUSTED


def test_prepared_batch_carries_no_event_content():
    batch = make_batch()
    batch["logs"][0]["free_text"] = "password=hunter2"
    batch["payload_hash"] = hklib.payload_hash(batch["logs"])
    batch["signature"] = base64.b64encode(KEY.sign(hklib.canonical_json(batch["logs"]), ec.ECDSA(hashes.SHA256()))).decode()
    travelling = pickle.dumps(run_task(batch))
    # log_id, date et nœud restent en clair dans la base chaude, d'après la conception.
    for field in ("src_ip", "dst_ip", "subject_id", "actor"):
        assert batch["logs"][0][field].encode() not in travelling
    assert b"hunter2" not in travelling


def test_causes_follow_the_order_of_the_controls():
    """Un lot qui a tous les défauts ; on les corrige un par un, la cause avance d'un contrôle à chaque fois."""
    old = datetime.now(timezone.utc) - timedelta(minutes=5)
    good = make_batch(created_at=old)
    batch = {**good, "payload_hash": "0" * 64, "public_key": public_key_b64(OTHER_KEY), "signature": "A" * 96}
    assert run_task(batch) == Rejected("hash")
    batch["payload_hash"] = good["payload_hash"]
    assert run_task(batch) == Rejected("key")
    batch["public_key"] = good["public_key"]
    assert run_task(batch) == Rejected("signature")
    batch["signature"] = good["signature"]
    assert run_task(batch) == Rejected("clock")
    batch["created_at"] = datetime.now(timezone.utc).isoformat()
    assert isinstance(run_task(batch), Prepared)


@pytest.mark.parametrize("public_key", ["A" * 81, "A" * 120, base64.b64encode(b"x" * 91).decode()])
def test_unreadable_key_is_a_key_error(public_key):
    assert run_task({**make_batch(), "public_key": public_key}) == Rejected("key")


def test_batch_fully_signed_with_another_key():
    assert run_task(make_batch(key=OTHER_KEY)) == Rejected("key")


@pytest.mark.parametrize("seconds, accepted", [(-121, False), (-119, True), (119, True), (121, False)])
def test_clock_limits(seconds, accepted):
    now = datetime.now(timezone.utc)
    result = run_task(make_batch(created_at=now + timedelta(seconds=seconds)), received_at=now)
    assert isinstance(result, Prepared) if accepted else result == Rejected("clock")


# --- la route complète, avec de fausses dépendances -----------------------------

class FakeCpu:
    async def run(self, fn, *args):
        return fn(*args)


class FakeChain:
    def __init__(self):
        self.seen = set()

    async def submit(self, prepared, keys):
        if prepared.envelope.batch_id in self.seen:
            return Replay()
        self.seen.add(prepared.envelope.batch_id)
        return Accepted(len(self.seen), "0" * 64)


class FakeKeys:
    async def for_subjects(self, pseudos):
        return new_keys(pseudos)


class FakeRejections:
    def __init__(self):
        self.rows = []

    async def record(self, rejected, batch_id, sender_pseudo, events):
        self.rows.append((rejected.cause, batch_id, sender_pseudo, events))


def make_state(ready=True) -> SimpleNamespace:
    state = SimpleNamespace(
        settings=SimpleNamespace(hmac_key="cle-de-test", generator_key_fingerprint=TRUSTED.upper()),
        pow_window=PowWindow(), cpu=FakeCpu(), chain=FakeChain(), keys=FakeKeys(), rejections=FakeRejections(),
        memory=ingest_routes.MemoryGuard(), ready=asyncio.Event())
    if ready:
        state.ready.set()
    return state


def post(state, body: bytes, headers: bool = True, disconnect: bool = False):
    messages = [{"type": "http.request", "body": body[i:i + 65536], "more_body": True}
                for i in range(0, len(body), 65536)]
    messages.append({"type": "http.disconnect"} if disconnect else {"type": "http.request", "body": b""})

    async def receive():
        return messages.pop(0)

    scope = {"type": "http", "method": "POST", "path": "/ingest/batch", "client": ("192.0.2.7", 1234),
             "headers": [(b"content-length", str(len(body)).encode())] if headers else [],
             "app": SimpleNamespace(state=state)}
    response = asyncio.run(ingest_routes.ingest_batch(Request(scope, receive)))
    return response.status_code, json.loads(response.body)


def test_route_accepts_then_refuses_replay():
    state, batch = make_state(), make_batch()
    assert post(state, to_bytes(batch))[0] == 202
    batch["batch_id"] = batch["batch_id"].upper()  # même identifiant, écrit autrement
    assert post(state, to_bytes(batch)) == (409, {"status": "rejected", "cause": "replay"})
    sender = hklib.pseudonym("cle-de-test", "unit-test|192.0.2.7")
    assert state.rejections.rows == [("replay", uuid.UUID(batch["batch_id"]), sender, 3)]


def test_route_server_chooses_the_difficulty():
    state = make_state()
    state.pow_window.add(20_000, time.monotonic())
    batch = make_batch(bits=6)
    while hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], 8):
        batch = make_batch(bits=6)
    assert post(state, to_bytes(batch))[0] == 429
    solve(batch, 8)  # pow_difficulty annonce toujours 6 : ce champ ne compte pas
    assert post(state, to_bytes(batch))[0] == 202


def test_route_pow_comes_before_hash_and_after_structure():
    batch = make_batch()
    batch["payload_hash"] = "0" * 64
    batch["pow_nonce"] = next(n for n in range(1000) if not hklib.pow_ok(batch["pow_challenge"], "0" * 64, n, 6))
    assert post(make_state(), to_bytes(batch))[1]["cause"] == "pow"
    batch["extra"] = 1
    assert post(make_state(), to_bytes(batch))[1]["cause"] == "structure"


@pytest.mark.parametrize("headers", [True, False])
def test_route_refuses_a_body_over_the_limit(headers):
    state = make_state()
    assert post(state, b" " * (envelope.MAX_BODY_BYTES + 1), headers)[0] == 422
    assert [row[0] for row in state.rejections.rows] == ["structure"]


def test_route_big_valid_body_is_accepted():
    body = to_bytes(make_batch()).replace(b"{", b"{" + b" " * 2 * 1024 * 1024, 1)
    assert post(make_state(), body)[0] == 202


def test_interrupted_upload_leaves_no_trace():
    state = make_state()
    assert post(state, to_bytes(make_batch())[:100], disconnect=True)[0] == 400
    assert state.rejections.rows == []


def test_route_answers_503_until_the_database_is_ready():
    assert post(make_state(ready=False), to_bytes(make_batch()))[0] == 503


# --- écriture des refus et reprise des compteurs --------------------------------

class FakeConnection:
    """Assez de psycopg pour les refus : garde les lignes, échoue `failures` fois d'abord."""

    def __init__(self, failures=0):
        self.failures, self.rows, self.commits = failures, [], 0

    def connection(self, timeout):
        return self

    async def __aenter__(self):
        if self.failures:
            self.failures -= 1
            raise db.OperationalError("coupure simulée")
        return self

    async def __aexit__(self, kind, *_):
        self.commits += kind is None

    def cursor(self):
        return self

    async def executemany(self, _sql, rows):
        self.rows += rows


def record_many(pool, count):
    async def scenario():
        writer = rejections.RejectionWriter(pool)
        task = asyncio.create_task(writer.run())
        try:
            return await asyncio.gather(
                *(writer.record(Rejected("pow"), None, "0" * 16, 5) for _ in range(count)), return_exceptions=True)
        finally:
            task.cancel()
    return asyncio.run(scenario())


def test_rejections_are_grouped_and_survive_a_short_outage():
    pool = FakeConnection(failures=2)
    before = metrics.rejections.labels(cause="pow")._value.get()
    assert record_many(pool, 250) == [None] * 250
    assert (len(pool.rows), pool.commits) == (250, 2)
    assert metrics.rejections.labels(cause="pow")._value.get() - before == 250


def test_rejection_not_saved_is_not_counted(monkeypatch):
    monkeypatch.setattr(db, "RETRY_SECONDS", 0)
    before = metrics.rejections.labels(cause="pow")._value.get()
    errors = record_many(FakeConnection(failures=100), 1)
    assert isinstance(errors[0], db.DatabaseUnavailable)
    assert metrics.rejections.labels(cause="pow")._value.get() == before


def test_counters_restart_from_database_totals():
    def read():
        return (metrics.logs_received._value.get(), metrics.logs_accepted._value.get(),
                metrics.pow_validations.labels(result="accepted")._value.get(),
                metrics.pow_validations.labels(result="rejected")._value.get())
    before = read()
    metrics.restore_totals(2, 1000, {"pow": (3, 30), "structure": (1, 5), "hash": (4, 40)})
    assert [after - start for after, start in zip(read(), before)] == [1075, 1000, 6, 3]


def test_every_cause_has_the_code_of_the_subject():
    assert HTTP_CODES == {"structure": 422, "pow": 429, "hash": 422, "key": 403, "signature": 403, "clock": 422, "replay": 409}
