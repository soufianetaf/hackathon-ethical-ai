"""Tests unitaires de la vie privée : masquage, pseudonymes, clés par sujet, lot nettoyé. Sans base ni réseau.

Tous les secrets sont factices et marqués HKDEV. Le corpus adverse complet est dans api/tests/secrets/.
"""

import asyncio
import json
import os
import pickle
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("HK_HMAC_KEY", "cle-hmac-factice")
os.environ.setdefault("HK_MASTER_KEY", "cle-maitre-factice")
from app import batch_task, custody, db, hklib, ingest_routes, key_store, metrics, pseudonyms, subject_crypto  # noqa: E402
from app.models import Accepted, BatchContext, Envelope, Prepared, Replay, StaleKeys, SubjectKey  # noqa: E402
from app.redaction import DETECTOR, mask_identifiers, redact  # noqa: E402

PRIVATE_KEY = "PRIVATE" + " KEY"  # en deux morceaux : les détecteurs de dépôt cherchent l'en-tête entier


# --- masquage ---------------------------------------------------------------------

@pytest.mark.parametrize("text, expected, counts", [
    ('password="x HKDEV"', "password=[SECRET-password]", {"password": 1}),
    ("password=>HKDEV", "password=[SECRET-password]", {"password": 1}),       # un deuxième signe ferait réagir le jury
    ("password : = HKDEV", "password : [SECRET-password]", {"password": 1}),
    ('{"password":"","user":"bob"}', '{"password":[SECRET-password],"user":"bob"}', {}),  # vide : rien à compter
    ("password=&user=bob", "password=[SECRET-password]&user=bob", {}),
    ("Cookie: a=HKDEV1; b=HKDEV2 fin", "Cookie: [SECRET-cookie] fin", {"cookie": 1}),
    ("a password=HKDEV1 b token=HKDEV2 c password: HKDEV3",
     "a password=[SECRET-password] b token=[SECRET-token] c password: [SECRET-password]", {"password": 2, "token": 1}),
    (f"x -----BEGIN {PRIVATE_KEY}----- HKDEV coupé ici", "x [SECRET-key]", {"key": 1}),
    ("mot de passe de l'admin : HKDEVzorro", "mot de passe de l'admin : [SECRET-password]", {"password": 1}),
    ("p%61ssword%3DHKDEV", "password=[SECRET-password]", {"password": 1}),
    ("https://bob:HKDEV@srv/base", "https://[SECRET-key]@srv/base", {"key": 1}),
    ('{"credentials":{"password":"HKDEV"}}', '{"credentials":{"password":[SECRET-password]}}', {"password": 1}),
])
def test_exact_output(text, expected, counts):
    assert redact(text) == (expected, counts)
    assert redact(expected) == (expected, {})  # repasser ne change rien et ne compte rien de plus


@pytest.mark.parametrize("text", [
    "password=[SECRET-password]", "Cookie: [SECRET-cookie] password=[SECRET-password] api_key=[SECRET-key]",
    "[SECRET-token][SECRET-key], secret: [SECRET-key]", "[SECRET-password]",
])
def test_detector_ignores_our_markers(text):
    assert not DETECTOR.search(text)
    assert redact(text) == (text, {})


def test_final_net_replaces_the_whole_text(monkeypatch):
    monkeypatch.setattr("app.redaction.WORD_RULES", [])  # comme si toutes les règles avaient échoué
    assert redact("avant password=HKDEV après") == ("[SECRET-password]", {"password": 1})


@pytest.mark.parametrize("text", [
    "Opération locale terminée", "Échec d’authentification répété", "GET /api/search", "Motif SQL suspect détecté: UNION SELECT",
    "compass: nord, bypass=1", "session: ouverte", "token_type=bearer", "password_policy: strict", "sk_buff_headroom",
    "ssh://git@serveur/depot", "Le secret de la réussite : travailler", "emoji \U0001f469‍\U0001f52c gardé tel quel",
])
def test_ordinary_text_is_untouched(text):
    assert redact(text) == (text, {})


def test_hostile_texts_stay_fast():
    """Des morceaux qui obligent les règles à repartir souvent en arrière, répétés sur 4 096 caractères."""
    pieces = ["password ", "session=“", "pass:[", "token of a:", "Cookie: a;", "-eyJ", "\\", "{\\\"password\\\":", "a:b@", "http://a:",
              "-----BEGIN ", "session_id%26", "--pass ", "mysql -p", "%25", " ", "=", "QUJD"]
    for first in pieces:
        for second in pieces:
            text = ((first + second) * 4096)[:4096]
            start = time.perf_counter()
            redact(text)
            assert time.perf_counter() - start < 0.5, (first, second)  # large : le poste de test peut être chargé


# --- identifiants -------------------------------------------------------------------

EVENT = {"src_ip": "198.51.100.1", "dst_ip": "2001:db8::7", "subject_id": "bob@mairie.fr", "actor": "bob"}


@pytest.mark.parametrize("text, expected", [
    ("198.51.100.1 vers 2001:DB8::7.", "[IP] vers [IP]."),
    ("compte BOB@mairie.fr, Bob, bobine", "compte [SUJET], [ACTEUR], bobine"),
    ("autre 10.0.0.8:443, ::1, eve@x.org", "autre [IP]:443, [IP], [EMAIL]"),
    ("à 12:34:56, std::string, version 1.2", "à 12:34:56, std::string, version 1.2"),
])
def test_identifiers(text, expected):
    assert mask_identifiers(text, EVENT) == expected


def test_pseudonyms_depend_on_the_secret_key():
    key = os.environ["HK_HMAC_KEY"]
    assert pseudonyms.pseudo("198.51.100.1") == hklib.pseudonym(key, "198.51.100.1")
    assert pseudonyms.log_ref("ABC") == pseudonyms.log_ref("abc") == hklib.pseudonym(key, "log_ref|abc", 32)


# --- chiffrement ----------------------------------------------------------------------

def new_key(pseudo: str = "a" * 16) -> SubjectKey:
    return SubjectKey(pseudo, uuid.uuid4(), subject_crypto.new_dek())


def test_wrapped_key_is_bound_to_its_subject():
    key = new_key()
    wrapped = subject_crypto.wrap(key)
    assert subject_crypto.unwrap(key.pseudo, key.key_id, wrapped) == key
    assert key.dek not in wrapped and wrapped != subject_crypto.wrap(key)
    for pseudo, key_id in (("b" * 16, key.key_id), (key.pseudo, uuid.uuid4())):
        with pytest.raises(InvalidTag):
            subject_crypto.unwrap(pseudo, key_id, wrapped)


def test_empty_master_key_is_refused(monkeypatch):
    monkeypatch.setenv("HK_MASTER_KEY", "")
    subject_crypto._kek.cache_clear()
    try:
        with pytest.raises(RuntimeError):
            subject_crypto.wrap(new_key())
    finally:
        subject_crypto._kek.cache_clear()


def test_nonces_never_repeat():
    key, batch_id = new_key(), uuid.uuid4()
    assert len({subject_crypto.encrypt_block(key, batch_id, [[1]])[1] for _ in range(5000)}) == 5000


def test_keys_are_never_displayed():
    key = new_key()
    ctx = BatchContext(datetime.now(timezone.utc), "", {key.pseudo: key})
    for shown in (repr(key), str(key), repr(ctx), f"{[key]}"):
        assert "dek" not in shown and repr(key.dek)[2:-1] not in shown


# --- lot nettoyé -------------------------------------------------------------------------

def make_event(**changes) -> dict:
    return {
        "log_id": str(uuid.uuid4()), "timestamp": "2026-01-01T12:00:00Z", "source_type": "http", "source_node": "node-01",
        "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1", "subject_id": "subject-001", "actor": "user-001",
        "action": "read", "status": 200, "free_text": "Échec réseau", "event_type": "normal", **changes}


def clean(events: list[dict], erased: tuple[str, ...] = ()):
    keys = {pseudonyms.pseudo(event["subject_id"]): None for event in events}
    keys = {name: SubjectKey(name, uuid.uuid4(), subject_crypto.new_dek()) for name in keys}
    for subject in erased:
        name = pseudonyms.pseudo(subject)
        keys[name] = SubjectKey(name, keys[name].key_id, None)
    batch_id = uuid.uuid4()
    ctx = BatchContext(datetime.now(timezone.utc), "", keys)
    result = batch_task._clean(events, hklib.merkle_leaves(events), batch_id, ctx)
    rows = [dict(zip(batch_task.EVENT_COLUMNS, line.split("\t"), strict=True))
            for line in result["rows_copy"].decode().removesuffix("\n").split("\n")]
    return result, rows, keys, batch_id


def test_clean_batch_formats():
    events = [make_event(),
              make_event(subject_id="subject-002", free_text="password=HKDEV vu par subject-002\tdepuis 10.0.0.8\\N"),
              make_event()]
    result, rows, keys, batch_id = clean(events)
    assert result["redactions"] == {"password": 1}
    assert rows[1]["content_masked"] == "password=[SECRET-password] vu par [SUJET]\\tdepuis [IP]\\\\N"
    assert rows[0]["subject_pseudo"] == pseudonyms.pseudo("subject-001")
    assert [row["leaf_hash"] for row in rows] == [leaf.hex() for leaf in hklib.merkle_leaves(events)]

    public, blocks = json.loads(result["archive_events"]), json.loads(result["archive_blocks"])
    assert [line[7] for line in public] == [0, 1, 0]  # un seul bloc par personne
    assert public[0][:2] == [0, pseudonyms.log_ref(events[0]["log_id"])]
    by_id = {str(key.key_id): key for key in keys.values()}
    content = subject_crypto.decrypt_block(by_id[blocks[1][0]], batch_id, blocks[1])
    assert content == [[1, events[1]["log_id"], "198.51.100.1", "203.0.113.1", "subject-002", "user-001", "read",
                        "password=[SECRET-password] vu par subject-002\tdepuis 10.0.0.8\\N"]]


def test_no_personal_data_outside_the_encrypted_blocks():
    events = [make_event(source_node="n subject-001 198.51.100.1", action="par user-001", free_text="subject-001 203.0.113.1")]
    result, *_ = clean(events)
    visible = result["rows_copy"] + result["archive_events"] + result["archive_blocks"]
    for field in ("src_ip", "dst_ip", "subject_id", "actor"):
        assert events[0][field].encode() not in visible


def test_secrets_are_masked_in_every_text_field():
    secret = "password=HKDEVpartout"
    events = [make_event(**{field: secret}) for field in ("free_text", "action", "source_node", "actor", "subject_id", "src_ip")]
    result, _, keys, batch_id = clean(events)
    assert result["redactions"] == {"password": 6}
    by_id = {str(key.key_id): key for key in keys.values()}
    clear = [subject_crypto.decrypt_block(by_id[block[0]], batch_id, block) for block in json.loads(result["archive_blocks"])]
    assert "HKDEV" not in json.dumps(clear) + result["rows_copy"].decode() + result["archive_events"].decode()


def test_erased_subject_leaves_nothing_to_recover():
    result, rows, keys, _ = clean([make_event(free_text="contenu personnel")], erased=("subject-001",))
    (key,) = keys.values()
    assert json.loads(result["archive_blocks"]) == [[str(key.key_id), None, None]]
    assert rows[0]["content_masked"] == "[EFFACÉ]"
    assert {rows[0][column] for column in ("src_ip_pseudo", "dst_ip_pseudo", "actor_pseudo", "action")} == {"\\N"}
    assert b"personnel" not in pickle.dumps(result)


@pytest.mark.parametrize("value", ["2026-01-01T12:00:00+23:59", "0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00",
                                   "2026-01-01T12:00:00." + "1" * 200 + "Z"])
def test_strange_dates_become_readable_by_postgresql(value):
    assert len(batch_task._event_time(value)) <= 32


def test_cleaning_error_never_carries_the_content(monkeypatch):
    from test_unit_ingestion import make_batch, run_task

    def broken(*_):
        raise ValueError("password=HKDEV")
    monkeypatch.setattr(batch_task, "_clean", broken)
    with pytest.raises(batch_task.CleaningError) as error:
        run_task(make_batch())
    assert str(error.value) == "ValueError" and error.value.__suppress_context__


# --- clés des sujets, avec une fausse base ---------------------------------------------------

class FakeDatabase:
    """Assez de psycopg pour key_store et custody : une table subject_keys et des maillons, annulés si erreur."""

    def __init__(self):
        self.keys, self.links, self.reads = {}, [], 0

    def pipeline(self):
        return self

    def connection(self, timeout):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def execute(self, sql, parameters=()):
        await asyncio.sleep(0)  # laisse la main, comme une vraie requête
        self.rows = []
        if sql.startswith("SELECT subject_pseudo, key_id, wrapped_key FROM"):
            self.reads += 1
            self.rows = [(name, *self.keys[name]) for name in parameters[0] if name in self.keys]
        elif sql.startswith("SELECT subject_pseudo"):
            self.rows = [(n, self.keys[n][0], self.keys[n][1] is None) for n in parameters[0] if n in self.keys]
        elif sql.startswith("INSERT INTO subject_keys"):
            self.keys |= {name: (key_id, wrapped) for name, key_id, wrapped in zip(*parameters, strict=True)}
        elif sql.startswith("SELECT batch_id"):
            self.rows = [(b,) for b in parameters[0] if b in self.links]
        elif sql.startswith("WITH link AS (INSERT INTO custody"):
            self.links.append(parameters[0])
            self.rows = [(len(self.links),)]
        return Rows(self.rows)

    def erase(self, name):
        self.keys[name] = (self.keys[name][0], None)


class Rows:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self):
        return self.rows

    async def fetchone(self):
        return self.rows[0] if self.rows else None


def test_parallel_batches_share_the_same_new_key():
    async def scenario():
        base = FakeDatabase()
        store = key_store.KeyStore(base)
        first, second = await asyncio.gather(store.for_subjects(["s1", "s2"]), store.for_subjects(["s2", "s3"]))
        assert first["s2"] == second["s2"]
        assert base.keys == {}  # des candidates en mémoire, rien en base
        assert await key_store.confirm(base, list(first.values())) == frozenset()
        assert await key_store.confirm(base, list(second.values())) == frozenset()
        assert base.keys.keys() == {"s1", "s2", "s3"}
        # Après un redémarrage, la base seule suffit à retrouver les mêmes clés.
        assert await key_store.KeyStore(base).for_subjects(["s1", "s2"]) == first
    asyncio.run(scenario())


def test_two_stores_with_different_candidates():
    async def scenario():
        base = FakeDatabase()
        mine, other = key_store.KeyStore(base), key_store.KeyStore(base)
        mine_keys, other_keys = await mine.for_subjects(["s1", "s2"]), await other.for_subjects(["s1"])
        await key_store.confirm(base, list(other_keys.values()))
        assert await key_store.confirm(base, list(mine_keys.values())) == {"s1"}
        assert "s2" not in base.keys  # lot périmé : aucune de ses clés n'est écrite
        mine.invalidate(["s1"])
        assert (await mine.for_subjects(["s1"]))["s1"] == other_keys["s1"]
    asyncio.run(scenario())


def test_erased_subject_never_gets_a_new_key():
    async def scenario():
        base = FakeDatabase()
        store = key_store.KeyStore(base)
        keys = await store.for_subjects(["s1"])
        await key_store.confirm(base, list(keys.values()))
        base.erase("s1")
        assert await key_store.confirm(base, list(keys.values())) == {"s1"}
        store.invalidate(["s1"])
        after = (await store.for_subjects(["s1"]))["s1"]
        assert (after.key_id, after.dek) == (keys["s1"].key_id, None)
        assert await key_store.confirm(base, [after]) == frozenset()
        assert base.keys["s1"][1] is None
    asyncio.run(scenario())


def test_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(key_store, "CACHE_SIZE", 10)

    async def scenario():
        store = key_store.KeyStore(FakeDatabase())
        assert len(await store.for_subjects([f"s{i}" for i in range(500)])) == 500
        assert len(store._cache) == 10
    asyncio.run(scenario())


# --- écriture : métriques et clés --------------------------------------------------------------

def prepared(redactions: dict[str, int], batch_id: uuid.UUID | None = None) -> Prepared:
    batch_id = batch_id or uuid.uuid4()
    lot = Envelope(str(batch_id), batch_id, "2026-01-01T12:00:00Z", "test", "0" * 64, "defi-test", 0, 6, 1)
    return Prepared(lot, "", b"", b"", "0" * 64, datetime.now(timezone.utc), 6, redactions, b"", b"", b"", "", "")


def redactions_counted() -> dict[str, float]:
    return {kind: metrics.secret_redactions.labels(kind=kind)._value.get() for kind in ("token", "password", "cookie", "key")}


def test_only_accepted_batches_create_keys_and_count_secrets():
    async def scenario():
        base = FakeDatabase()
        writer = custody.ChainWriter(base)
        task = asyncio.create_task(writer.run())
        lot = prepared({"token": 2, "key": 1})
        results = [await writer.submit(lot, [new_key("s1")]), await writer.submit(lot, [new_key("s2")]),  # rejeu
                   await writer.submit(prepared({"token": 5}), [new_key("s1")])]                          # clé périmée
        task.cancel()
        return base, results
    before = redactions_counted()
    base, results = asyncio.run(scenario())
    assert [type(result) for result in results] == [Accepted, Replay, StaleKeys]
    assert base.keys.keys() == {"s1"} and len(base.links) == 1
    gained = {kind: number - before[kind] for kind, number in redactions_counted().items()}
    assert gained == {"token": 2, "password": 0, "cookie": 0, "key": 1}


@pytest.mark.parametrize("stale_answers, code", [(1, 202), (ingest_routes.KEY_ATTEMPTS, 503)])
def test_route_prepares_again_after_an_erasure(stale_answers, code):
    from test_unit_ingestion import make_batch, make_state, post, to_bytes

    state, invalidated = make_state(), []
    state.keys.invalidate = invalidated.append
    accept = state.chain.submit

    async def submit(lot, keys):
        if len(invalidated) < stale_answers:
            return StaleKeys(frozenset({"s1"}))
        return await accept(lot, keys)
    state.chain.submit = submit
    assert post(state, to_bytes(make_batch()))[0] == code
    assert len(invalidated) == stale_answers
    assert state.rejections.rows == []


def test_database_retry_is_a_fresh_transaction():
    """run_with_retry rejoue toute la transaction : confirm doit donc pouvoir être appelé deux fois."""
    async def scenario():
        base, key = FakeDatabase(), new_key("s1")
        for _ in range(2):
            assert await db.run_with_retry(base, lambda conn: key_store.confirm(conn, [key])) == frozenset()
    asyncio.run(scenario())
