"""Copies versionnées et reprise après perte d'un accusé d'écriture."""

from __future__ import annotations

import io

from minio.error import S3Error

from . import metrics
from .hklib import sha256_hex
from .outbox import Job
from .settings import BUCKET


def _existing(client, name: str, data: bytes):
    try:
        info = client.stat_object(BUCKET, name)
    except S3Error as error:
        if error.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
            return None
        raise
    if info.size != len(data) or not info.version_id:
        return None
    response = client.get_object(BUCKET, name, version_id=info.version_id)
    try:
        return info if response.read() == data else None
    finally:
        response.close()
        response.release_conn()


def _write(client, node: str, name: str, data: bytes, retry: bool):
    if retry:
        previous = _existing(client, name, data)
        if previous:
            return previous
    try:
        result = client.put_object(BUCKET, name, io.BytesIO(data), len(data), content_type="application/json")
        if not result.version_id or result.version_id == "null":
            raise ValueError("Version MinIO absente")
    except Exception:
        metrics.replication_writes.labels(node=node, result="failed").inc()
        raise
    metrics.replication_writes.labels(node=node, result="ok").inc()
    return result


def replicate(client, node: str, job: Job) -> dict:
    if sha256_hex(job.body) != job.digest or sha256_hex(job.manifest) != job.manifest_digest:
        raise ValueError("Empreinte de la file incorrecte")
    key = f"batches/{job.batch_id}.json"
    manifest_key = f"manifests/{job.batch_id}.json"
    obj = _write(client, node, key, job.body, job.attempt > 1)
    proof = _write(client, node, manifest_key, job.manifest, job.attempt > 1)
    return {"key": key, "version_id": obj.version_id, "etag": obj.etag, "size": len(job.body), "sha256": job.digest,
            "manifest_key": manifest_key, "manifest_version_id": proof.version_id, "manifest_etag": proof.etag,
            "manifest_sha256": job.manifest_digest, "manifest_size": len(job.manifest)}
