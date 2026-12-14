"""Tests de stockage sur une pile Docker de développement avec la clé DEV."""

import json
import time
from datetime import datetime

import fabrique as f
import pytest
from pile import attendre, litteral

pytestmark = pytest.mark.partie3

# Seules des empreintes et les champs de preuve reviennent de la pile.
VERIFY = """
import json
from app import hklib
from app.main import create_minio
from app.settings import BUCKET, Settings
receipts = json.loads(@RECEIPTS@)
proofs = {}
for node, receipt in receipts.items():
    client = create_minio(Settings(), node)
    def read(prefix):
        r = client.get_object(BUCKET, receipt[prefix+"key"], version_id=receipt[prefix+"version_id"])
        try:
            return r.read()
        finally:
            r.close()
            r.release_conn()
    body, manifest = read(""), read("manifest_")
    archive, proof = json.loads(body), json.loads(manifest)
    assert body == hklib.canonical_json(archive)
    assert manifest == hklib.canonical_json(proof)
    assert len(body) == proof["object_size"] == receipt["size"]
    assert len(archive["events"]) == len(proof["leaves"]) == 500
    assert proof["object_key"] == receipt["key"]
    assert hklib.sha256_hex(body) == proof["object_sha256"] == receipt["sha256"]
    assert hklib.sha256_hex(manifest) == receipt["manifest_sha256"]
    assert hklib.merkle_root([bytes.fromhex(h) for h in proof["leaves"]]) == proof["merkle_root"]
    proofs[node] = [proof["object_sha256"], receipt["manifest_sha256"], proof["merkle_root"], proof["payload_hash"]]
print(json.dumps(proofs))
"""


def test_archivage_500(pile):
    lot = f.fabriquer(nombre=500)
    ident = lot["batch_id"]
    start = time.monotonic()
    assert pile.envoyer(lot).code == 202
    row = attendre(lambda: pile.maillon(ident), lambda r: r and len(r["storage"]) == 3)
    elapsed = time.monotonic() - start
    assert row and set(row["storage"]) == {"n1", "n2", "n3"}
    print(f"Trois copies confirmées en {elapsed:.3f} s (lecture SQL comprise)")
    assert elapsed < 5
    assert pile.nombre_evenements(ident) == 500
    assert pile.envoyer(lot).code == 409
    proofs = pile.python_api(VERIFY.replace("@RECEIPTS@", repr(json.dumps(row["storage"]))))
    expected = [row["archive_sha256"], row["manifest_sha256"], f.hklib.merkle_root(f.hklib.merkle_leaves(lot["logs"])),
                lot["payload_hash"]]
    assert all(values == expected for values in proofs.values())
    count = f"SELECT count(*) FROM batch_outbox WHERE batch_id={litteral(ident)}::uuid"
    assert attendre(lambda: pile.sql(count), lambda n: n == "0") == "0"
    assert pile.nombre_evenements(ident) == 500


def test_etat_stockage(pile):
    response = pile.requete("GET", "/storage/status")
    assert response.code == 200
    data = json.loads(response.corps)
    assert datetime.fromisoformat(data["timestamp"]).tzinfo is not None
    assert set(data["nodes"]) == {"n1", "n2", "n3"}
    for node, entry in data["nodes"].items():
        assert entry["healthy"] is True
        for key in ("object_count", "size_bytes"):
            assert type(entry[key]) is int and entry[key] >= 0
        assert entry["replication_lag_seconds"] >= 0
        assert entry["object_lock_mode"] == (None if node == "n1" else "COMPLIANCE")
