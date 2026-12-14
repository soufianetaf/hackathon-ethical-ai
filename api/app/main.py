"""Point d'entrée de l'API : crée les services, lance les tâches de fond et branche les routes."""

from __future__ import annotations

import asyncio
import logging
import time
import traceback
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from . import batch_task, db, ingest_routes, integrity, metrics, object_store, privacy, storage_routes, system_routes
from .cpu_pool import CpuPool, quiet_gc
from .custody import ChainWriter
from .key_store import KeyStore
from .object_store import create_minio
from .pow_window import PowWindow
from .rejections import RejectionWriter
from .settings import NODES, Settings

log = logging.getLogger("uvicorn.error")  # journal déjà configuré par uvicorn

KNOWN_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = app.state
    state.settings = Settings()
    metrics.init_label_sets(state.settings.team_slug)
    state.db = db.create_pool(state.settings)
    await state.db.open(wait=False)
    state.minio = {node: create_minio(state.settings, node) for node in NODES}
    state.health = system_routes.HealthState()
    state.memory = ingest_routes.MemoryGuard()
    state.pow_window = PowWindow()
    state.busy = lambda: storage_routes.is_busy(state)
    state.rejections = RejectionWriter(state.db)
    state.keys = KeyStore(state.db)
    state.chain = ChainWriter(state.db)
    state.cpu = CpuPool()
    state.copiers = CpuPool(len(NODES))  # une archive lente ne retarde pas les deux autres
    # Les deux processus démarrent et chargent batch_task maintenant, pas pendant le premier lot.
    await asyncio.gather(state.cpu.run(batch_task.warm_up), state.cpu.run(batch_task.warm_up),
                         *(state.copiers.run(object_store.warm_up, node) for node in NODES))

    state.ready = asyncio.Event()
    preparation = asyncio.create_task(db.prepare(state.db, state.settings, state.ready))
    state.verifier = integrity.Verifier(state)
    tasks = [
        asyncio.create_task(state.verifier.background()),
        preparation,
        *storage_routes.start(state),
        asyncio.create_task(state.rejections.run()),
        asyncio.create_task(state.chain.run()),
        asyncio.create_task(ingest_routes.refresh_pow_window(state.pow_window)),
        asyncio.create_task(system_routes.watch_hot(state.health, state.db)),
        asyncio.create_task(system_routes.watch_counts(state.db)),
        *(asyncio.create_task(system_routes.watch_node(state.health, node, state.minio[node])) for node in NODES),
    ]
    # Les compteurs doivent être repris de la base avant la première lecture de Prometheus. Si la base
    # est absente, on démarre quand même : /health le dit et l'ingestion répond 503 en attendant.
    await asyncio.wait({preparation}, timeout=30)
    quiet_gc()
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    state.cpu.close()
    state.copiers.close()
    await state.db.close()


class HttpMetrics:
    """Middleware ASGI : compte chaque requête par route (gabarit, pas l'URL brute), méthode et code.

    Il attrape aussi toute erreur imprévue : le message d'une exception peut contenir un morceau de
    lot, on ne journalise donc que son type et l'endroit.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start, code = time.perf_counter(), 0  # 0 : aucune réponse encore envoyée

        async def send_and_note(message) -> None:
            nonlocal code
            if message["type"] == "http.response.start":
                code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_and_note)
        except Exception as exc:  # noqa: BLE001
            place = traceback.extract_tb(exc.__traceback__)[-1]
            log.error("erreur imprévue : %s dans %s ligne %s", type(exc).__name__, Path(place.filename).name, place.lineno)
            if code == 0:
                await JSONResponse({"detail": "erreur interne"}, status_code=500)(scope, receive, send_and_note)
        finally:
            route = getattr(scope.get("route"), "path", "autre")
            method = scope["method"] if scope["method"] in KNOWN_METHODS else "autre"
            metrics.http_requests.labels(route=route, method=method, code=str(code or 500)).inc()
            metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)
app.add_middleware(HttpMetrics)
app.include_router(system_routes.router)
app.include_router(ingest_routes.router)
app.include_router(storage_routes.router)
app.include_router(integrity.router)
app.include_router(privacy.router)
