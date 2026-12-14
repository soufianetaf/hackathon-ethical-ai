"""Copies versionnées et reprise après perte d'un accusé d'écriture."""

from __future__ import annotations

import io
import time
from concurrent.futures import ThreadPoolExecutor
from functools import cache

import urllib3
from minio import Minio
from minio.error import S3Error

from .cpu_pool import quiet_gc
from .hklib import sha256_hex
from .outbox import Job
from .settings import BUCKET, MINIO_HOSTS, Settings


def create_minio(settings: Settings, node: str) -> Minio:
    # Par défaut la bibliothèque attend 5 minutes et réessaie 5 fois : une archive éteinte bloquerait un fil.
    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=1, read=5), retries=False, maxsize=10)
    return Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                 secure=False, http_client=http)


def _existing(client, name: str, data: bytes):
    try:
        info = client.stat_object(BUCKET, name)
    except S3Error as error:
        if error.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
            return None
        raise
    if info.size != len(data) or not info.version_id or info.version_id == "null":
        return None
    response = client.get_object(BUCKET, name, version_id=info.version_id)
    try:
        return info if response.read() == data else None
    finally:
        response.close()
        response.release_conn()


def _write(client, name: str, data: bytes, retry: bool):
    if retry:
        previous = _existing(client, name, data)
        if previous:
            return previous
    result = client.put_object(BUCKET, name, io.BytesIO(data), len(data), content_type="application/json")
    if not result.version_id or result.version_id == "null":
        raise ValueError("Version MinIO absente")
    return result


def replicate(client, node: str, job: Job) -> dict:
    if sha256_hex(job.body) != job.digest or sha256_hex(job.manifest) != job.manifest_digest:
        raise ValueError("Empreinte de la file incorrecte")
    key = f"batches/{job.batch_id}.json"
    manifest_key = f"manifests/{job.batch_id}.json"
    obj = _write(client, key, job.body, job.attempt > 1)
    proof = _write(client, manifest_key, job.manifest, job.attempt > 1)
    if node == "n2" and (job.attempt > 1 or job.delayed):
        for name, result, digest in ((key, obj, job.digest), (manifest_key, proof, job.manifest_digest)):
            response = client.get_object(BUCKET, name, version_id=result.version_id)
            try:
                if sha256_hex(response.read()) != digest:
                    raise ValueError("Copie de rattrapage non conforme")
            finally:
                response.close()
                response.release_conn()
    return {"key": key, "version_id": obj.version_id, "etag": obj.etag, "size": len(job.body), "sha256": job.digest,
            "manifest_key": manifest_key, "manifest_version_id": proof.version_id, "manifest_etag": proof.etag,
            "manifest_sha256": job.manifest_digest, "manifest_size": len(job.manifest)}


def read_bytes(client, key, version=None):
    response = client.get_object(BUCKET, key, version_id=version)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def checksum(client, key):
    try:
        return sha256_hex(read_bytes(client, key))
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
            return None
        raise


# --- dans les processus de copie ------------------------------------------------
# Signer et envoyer 180 objets par seconde occupe Python : fait dans le récepteur, cela retarderait les lots.

@cache
def _tools(node: str) -> tuple[Minio, ThreadPoolExecutor]:
    return create_minio(Settings(), node), ThreadPoolExecutor(6)


def warm_up(node: str) -> None:
    """Démarre ce processus et charge ses bibliothèques avant l'arrivée des lots. L'attente l'occupe."""
    _tools(node)
    quiet_gc()
    time.sleep(1.0)


def replicate_group(node: str, jobs: list[Job]) -> list[tuple[dict | None, str]]:
    """Copie un groupe de lots vers un nœud. Rend, pour chacun, son reçu ou le type de l'erreur."""
    client, threads = _tools(node)

    def one(job: Job) -> tuple[dict | None, str]:
        try:
            return replicate(client, node, job), ""
        except Exception as error:  # noqa: BLE001  un nœud en panne : la file garde le lot et on réessaie
            return None, type(error).__name__

    return list(threads.map(one, jobs))


def inventory(node: str, pause: float = 0.0) -> tuple[list[str], list[str], list[int]]:
    """Noms, étiquettes et tailles des objets courants. `pause` étale le travail : le quota de CPU est partagé."""
    objects = []
    for found in _tools(node)[0].list_objects(BUCKET, recursive=True):
        objects.append(found)
        if pause and len(objects) % 1000 == 0:  # MinIO répond par pages de 1 000 objets
            time.sleep(pause)
    return [o.object_name for o in objects], [o.etag for o in objects], [o.size for o in objects]


def digests(node: str, names: list[str], pause: float = 0.0) -> dict[str, tuple[str | None, str]]:
    """SHA-256 de chaque objet (None s'il a disparu), ou le type de l'erreur si le nœud ne répond pas."""
    client, threads = _tools(node)

    def one(name: str) -> tuple[str | None, str]:
        try:
            return checksum(client, name), ""
        except Exception as error:  # noqa: BLE001  un nœud injoignable n'est pas une corruption
            return None, type(error).__name__

    if not pause:
        return dict(zip(names, threads.map(one, names), strict=True))
    found = {}
    for name in names:
        found[name] = one(name)
        time.sleep(pause)
    return found
