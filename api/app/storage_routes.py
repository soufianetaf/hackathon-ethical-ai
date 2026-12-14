"""Projection en base, copies indépendantes et état réel des trois stockages."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from . import metrics, object_store, outbox
from .settings import BUCKET, NODES

router = APIRouter()
log = logging.getLogger("uvicorn.error")

BUSY_EVENTS = 5000      # événements reçus en une seconde à partir desquels la réception passe avant l'archivage
MAX_LAG_SECONDS = 120   # au-delà de ce retard, l'archivage reprend même en pleine charge


def is_busy(state) -> bool:
    return state.pow_window.refresh(time.monotonic())[0] >= BUSY_EVENTS


async def _replicate(state, node: str) -> bool:
    if state.health.read(node)["status"] != "healthy":
        await asyncio.sleep(0.5)
        return False
    jobs = await outbox.claim(state.db, node, state.chain.recent)
    if not jobs:
        return False
    results = await state.copiers.run(object_store.replicate_group, node, jobs)
    receipts = []
    for job, (receipt, error) in zip(jobs, results, strict=True):
        if receipt is None:
            log.warning("Réplication %s à reprendre (%s)", node, error)
            metrics.replication_writes.labels(node=node, result="failed").inc()
        else:
            metrics.replication_writes.labels(node=node, result="ok").inc(2)  # l'objet et son manifeste
        receipts.append((job, receipt))
    await outbox.finish(state.db, node, receipts)
    return True


async def _worker(state, task: str) -> None:
    await state.ready.wait()
    while True:
        try:
            # Un lot accepté est déjà durable dans la base : sous forte charge, sa copie peut attendre.
            while task != "maintenance" and state.busy() and max(state.replication_lag.values()) < MAX_LAG_SECONDS:
                await asyncio.sleep(0.1)
            if task == "maintenance":
                pending = await outbox.maintain(state.db, state.chain.recent)
                for node in NODES:
                    count, age = pending.get(node, (0, 0.))
                    state.replication_lag[node] = age
                    metrics.replication_pending.labels(node=node).set(count)
                    metrics.replication_lag.labels(node=node).set(age)
                await asyncio.sleep(0.5)
            else:
                busy = await outbox.project(state.db) if task == "events" else await _replicate(state, task)
                if not busy:
                    await asyncio.sleep(0.05)
        except Exception as error:
            log.error("Stockage %s à reprendre (%s)", task, type(error).__name__)
            await asyncio.sleep(1)


def start(state) -> list[asyncio.Task]:
    state.replication_lag = dict.fromkeys(NODES, 0.)
    return [asyncio.create_task(_worker(state, task)) for task in ("events", "maintenance", *NODES)]


def _inventory(client, node: str) -> dict:
    mode = client.get_object_lock_config(BUCKET).mode if node != "n1" else None
    count = size = 0
    for obj in client.list_objects(BUCKET, recursive=True):
        count += 1
        size += obj.size
    return {"healthy": True, "object_count": count, "size_bytes": size, "object_lock_mode": mode}


@router.get("/storage/status")
async def status(request: Request) -> dict:
    state = request.app.state

    async def read(node: str) -> dict:
        try:
            result = await asyncio.wait_for(asyncio.to_thread(_inventory, state.minio[node], node), timeout=4)
        except Exception:
            result = {"healthy": False, "object_count": 0, "size_bytes": 0, "object_lock_mode": None}
        result["replication_lag_seconds"] = state.replication_lag[node]
        return result

    nodes = await asyncio.gather(*(read(node) for node in NODES))
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "nodes": dict(zip(NODES, nodes, strict=True))}
