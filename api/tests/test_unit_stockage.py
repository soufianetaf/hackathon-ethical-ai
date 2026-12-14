"""Réessai après une copie partielle, sans service externe."""

import io
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from minio.error import S3Error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.hklib import sha256_hex  # noqa: E402
from app.object_store import replicate  # noqa: E402
from app.outbox import Job  # noqa: E402


class Client:
    def __init__(self):
        self.files = {}
        self.writes = 0

    def put_object(self, bucket, name, stream, size, content_type):
        self.writes += 1
        if self.writes == 2:
            raise TimeoutError
        self.files[name] = stream.read()
        return self.stat_object(bucket, name)

    def stat_object(self, bucket, name):
        if name not in self.files:
            raise S3Error("NoSuchKey", "missing", name, "", "", None)
        return SimpleNamespace(version_id="1", size=len(self.files[name]), etag="etag")

    def get_object(self, bucket, name, version_id):
        result = io.BytesIO(self.files[name])
        result.release_conn = lambda: None
        return result


def job():
    return Job(1, 1, uuid4(), b"{}", b"[]", sha256_hex(b"{}"), sha256_hex(b"[]"))


def test_reprise_apres_echec_du_manifeste():
    client, item = Client(), job()
    with pytest.raises(TimeoutError):
        replicate(client, "n3", item)
    receipt = replicate(client, "n3", replace(item, attempt=2))
    assert client.writes == 3
    assert client.files == {receipt["key"]: item.body, receipt["manifest_key"]: item.manifest}
    assert replicate(client, "n3", replace(item, attempt=3)) == receipt
    assert client.writes == 3


def test_octets_incoherents_non_envoyes():
    client = Client()
    with pytest.raises(ValueError):
        replicate(client, "n2", replace(job(), body=b"[]"))
    assert client.writes == 0
