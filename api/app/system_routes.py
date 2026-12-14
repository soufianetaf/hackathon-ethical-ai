"""/health et /metrics, et les tâches qui observent la base et les trois MinIO.

/health ne contacte personne : il lit le dernier état relevé, toutes les 2 s environ. Une archive
muette ne peut donc pas le bloquer.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg_pool import AsyncConnectionPool

from . import metrics
from .settings import BUCKET, NODES

router = APIRouter()

CHECK_SECONDS = 2
CHECK_TIMEOUT = 2
STALE_SECONDS = 6
COUNTS_SECONDS = 10


class HealthState:
    """Dernier état connu de chaque dépendance, avec l'instant du relevé."""

    def __init__(self) -> None:
        self._checks: dict[str, tuple[float, dict]] = {}

    def record(self, name: str, result: dict) -> None:
        self._checks[name] = (time.monotonic(), result)

    def read(self, name: str) -> dict:
        if name not in self._checks:
            return {"status": "unhealthy", "detail": "premier contrôle en cours"}
        when, result = self._checks[name]
        if time.monotonic() - when > STALE_SECONDS:  # ne jamais répondre « healthy » avec un vieux relevé
            return {"status": "unhealthy", "detail": "état trop ancien"}
        return result


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


async def watch_hot(health: HealthState, pool: AsyncConnectionPool) -> None:
    while True:
        start = time.perf_counter()
        try:
            async with asyncio.timeout(CHECK_TIMEOUT), pool.connection() as conn:
                await conn.execute("SELECT 1")
            health.record("hot", {"status": "healthy", "latency_ms": _elapsed_ms(start)})
        except Exception as exc:  # noqa: BLE001 - on donne le type de l'erreur, jamais son message
            health.record("hot", {"status": "unhealthy", "detail": type(exc).__name__})
        await asyncio.sleep(CHECK_SECONDS)


async def watch_node(health: HealthState, node: str, client: Minio) -> None:
    def record(result: dict) -> None:
        health.record(node, result)
        metrics.storage_healthy.labels(node=node).set(1 if result["status"] == "healthy" else 0)

    while True:
        start = time.perf_counter()
        check = asyncio.create_task(asyncio.to_thread(client.bucket_exists, BUCKET))
        done, _ = await asyncio.wait({check}, timeout=CHECK_TIMEOUT)
        if not done:
            record({"status": "unhealthy", "detail": "TimeoutError"})
        try:
            # On attend toujours la fin de l'essai : sinon chaque tour laisserait un fil bloqué de plus.
            exists = await check
            record({"status": "healthy" if exists else "degraded", "latency_ms": _elapsed_ms(start)})
        except Exception as exc:  # noqa: BLE001
            record({"status": "unhealthy", "detail": type(exc).__name__})
        await asyncio.sleep(CHECK_SECONDS)


async def watch_counts(pool: AsyncConnectionPool) -> None:
    """Toutes les 10 s : compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with pool.connection(timeout=2) as conn:
                cursor = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cursor.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie au tour suivant
            pass
        await asyncio.sleep(COUNTS_SECONDS)


@router.get("/health")
async def health(request: Request) -> JSONResponse:
    dependencies = {name: request.app.state.health.read(name) for name in ("hot", *NODES)}
    if dependencies["hot"]["status"] != "healthy":
        status = "unhealthy"  # sans la base, aucun lot ne peut être accepté
    elif all(item["status"] == "healthy" for item in dependencies.values()):
        status = "healthy"
    else:
        status = "degraded"  # une archive manque : l'ingestion continue
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@router.get("/metrics")
async def prometheus_metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
