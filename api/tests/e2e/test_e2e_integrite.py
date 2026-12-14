"""Contrôle d'un lot fictif créé par le test, jamais d'un objet préexistant."""

import json
import time

import fabrique as f
from pile import attendre, litteral

CHANGE = """
import io, json, time
from app.settings import Settings, BUCKET
from app.main import create_minio
from app.integrity import read_bytes
from app.hklib import sha256_hex
client = create_minio(Settings(), "n1")
key = @KEY@
data = read_bytes(client, key)
assert sha256_hex(data) == @HASH@
altered = data[:-1] + bytes([data[-1]^1])
result = client.put_object(BUCKET, key, io.BytesIO(altered), len(altered), content_type="application/json")
print(json.dumps(result.version_id))
"""

READ = """
import json
from app.settings import Settings
from app.main import create_minio
from app.integrity import read_bytes
from app.hklib import sha256_hex
settings = Settings()
one = read_bytes(create_minio(settings, "n1"), @KEY@)
two = read_bytes(create_minio(settings, "n2"), @KEY@, @VERSION@)
print(json.dumps([one==two, sha256_hex(one)]))
"""

TRIGGER = """
import os, json, urllib.request
req = urllib.request.Request("http://localhost:8080/integrity/verify", method="POST",
                             headers={"Authorization": "Bearer " + os.environ["HK_JURY_TOKEN"]})
with urllib.request.urlopen(req, timeout=60) as r:
    print(r.read().decode())
"""


def test_verification_autorisee(pile):
    assert pile.requete("POST", "/integrity/verify").code == 403
    result = pile.python_api(TRIGGER)
    assert result["chain_valid"] is True and result["errors"] == 0
    assert result["last_verification"]


def test_restauration_automatique(pile):
    lot = f.fabriquer(nombre=5)
    bid = lot["batch_id"]
    pile.exiger_accepte(lot)
    get = lambda: pile.maillon(bid)  # noqa: E731
    before = attendre(get, lambda b: len(b["storage"]) == 3)
    receipt = before["storage"]["n1"]
    key = receipt["key"]
    assert key == f"batches/{bid}.json"
    start = time.monotonic()
    version = pile.python_api(CHANGE.replace("@KEY@", repr(key)).replace("@HASH@", repr(before["archive_sha256"])))
    row = attendre(get, lambda b: b["integrity_status"] == "restored", delai=15)
    duration = time.monotonic() - start
    print(f"Restauration observée après {duration:.2f} s")
    assert duration < 15 and row["integrity_status"] == "restored"
    assert row["storage"]["n1"]["version_id"] not in {receipt["version_id"], version}
    assert row["storage"]["n2"] == before["storage"]["n2"]
    read = READ.replace("@KEY@", repr(key)).replace("@VERSION@", repr(before["storage"]["n2"]["version_id"]))
    assert pile.python_api(read) == [True, before["archive_sha256"]]
    incident = pile.sql_json("SELECT row_to_json(i) FROM integrity_incidents i WHERE batch_id=" + litteral(bid))
    assert incident["status"] == "restored" and incident["resolved_at"]
    actions = pile.sql_json("SELECT json_agg(action ORDER BY seq) FROM audit_log"
                            f" WHERE details->>'incident' = '{int(incident['id'])}'")
    assert actions == ["integrity_incident", "restore"]
    assert json.loads(pile.requete("GET", "/integrity/status").corps)["restorations"] >= 1


CHAIN = """
import asyncio, json
import psycopg
from app import db, integrity
from app.settings import Settings

async def main():
    pool = db.create_pool(Settings())
    await pool.open()
    seen = []
    async with pool.connection() as conn:
        seen.append(await integrity.verify_chain(conn))
        for change in ("pow_nonce = pow_nonce + 1", "source_module = source_module || 'x'", "merkle_root = repeat('0', 64)",
                       "previous_hash = repeat('1', 64)", "current_hash = repeat('2', 64)"):
            try:
                async with conn.transaction():  # toujours annulée : la vraie chaîne ne change pas
                    await conn.execute("UPDATE custody SET " + change + " WHERE batch_id = %s", (@BATCH@,))
                    seen.append(await integrity.verify_chain(conn))
                    raise psycopg.Rollback
            except psycopg.Rollback:
                pass
        seen.append(await integrity.verify_chain(conn))
    await pool.close()
    print(json.dumps(seen))

asyncio.run(main())
"""


def test_chaine_modifiee_detectee(pile):
    """Chaque champ modifié dans la base casse la chaîne recalculée, puis l'annulation la rend intacte."""
    lot = f.fabriquer(nombre=1)
    pile.exiger_accepte(lot)
    assert pile.python_api(CHAIN.replace("@BATCH@", repr(lot["batch_id"]))) == [True, *[False] * 5, True]
