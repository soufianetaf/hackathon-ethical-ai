"""Point d'entrée de l'API : crée les services, lance les tâches de fond et branche les routes."""

from __future__ import annotations

import asyncio
import logging
import time
import traceback
from contextlib import asynccontextmanager
from pathlib import Path

import urllib3
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from minio import Minio

from . import batch_task, db, ingest_routes, metrics, storage_routes, system_routes
from .cpu_pool import CpuPool
from .custody import ChainWriter
from .key_store import KeyStore
from .pow_window import PowWindow
from .rejections import RejectionWriter
from .settings import MINIO_HOSTS, NODES, Settings

log = logging.getLogger("uvicorn.error")  # journal déjà configuré par uvicorn

KNOWN_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def create_minio(settings: Settings, node: str) -> Minio:
    # Par défaut la bibliothèque attend 5 minutes et réessaie 5 fois : une archive éteinte bloquerait un fil.
    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=1, read=5), retries=False, maxsize=10)
    return Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                 secure=False, http_client=http)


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
    state.rejections = RejectionWriter(state.db)
    state.keys = KeyStore(state.db)
    state.chain = ChainWriter(state.db)
    state.cpu = CpuPool()
    # Les deux processus démarrent et chargent batch_task maintenant, pas pendant le premier lot.
    await asyncio.gather(state.cpu.run(batch_task.warm_up), state.cpu.run(batch_task.warm_up))

    state.ready = asyncio.Event()
    preparation = asyncio.create_task(db.prepare(state.db, state.settings, state.ready))
    tasks = [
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
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    state.cpu.close()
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


# --- routes des parties suivantes ---------------------------------------------
# Chaque responsable retire ses lignes d'ici et branche son propre `router` au-dessus.

async def not_available() -> JSONResponse:
    return JSONResponse({"detail": "route pas encore disponible"}, status_code=501)


for http_method, path in (
    ("GET", "/integrity/status"),
    ("POST", "/integrity/verify"),
    ("GET", "/forensics/search"),
    ("POST", "/privacy/erase/{subject_id}"),
    ("GET", "/privacy/status/{subject_id}"),
    ("GET", "/audit/access"),
):
    app.add_api_route(path, not_available, methods=[http_method])
