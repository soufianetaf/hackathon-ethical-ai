"""POST /ingest/batch : enchaîne les 7 contrôles, dans l'ordre du sujet, et répond."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from . import batch_task, metrics
from .db import DatabaseUnavailable
from .envelope import EnvelopeError, parse_and_check, read_body
from .hklib import pow_ok, pseudonym
from .models import BatchContext, Rejected, Replay, StaleKeys
from .pow_window import PowWindow
from .pseudonyms import pseudo

router = APIRouter()

BIG_BODY_BYTES = 1024 * 1024
POW_REFRESH_SECONDS = 0.2
KEY_ATTEMPTS = 3


class MemoryGuard:
    """Protège la mémoire : un corps de 16 Mio, une fois décodé, peut en occuper plusieurs centaines.

    Les lots de taille courante (moins de 1 Mio) ne passent jamais par ces files d'attente.
    """

    def __init__(self) -> None:
        self.reading = asyncio.Semaphore(8)
        self.computing = asyncio.Semaphore(1)


# --- fenêtre glissante ----------------------------------------------------------

def _publish_window(total: int, bits: int) -> int:
    metrics.pow_window_events.set(total)
    metrics.pow_difficulty.set(bits)
    return bits


def _count_events(window: PowWindow, events: int) -> int:
    """Compte un lot reçu, quel que soit son sort, et renvoie la difficulté exigée à cet instant."""
    metrics.logs_received.inc(events)
    return _publish_window(*window.add(events, time.monotonic()))


async def refresh_pow_window(window: PowWindow) -> None:
    """Sans trafic, personne n'appelle `add` : cette tâche fait redescendre la difficulté affichée."""
    while True:
        _publish_window(*window.refresh(time.monotonic()))
        await asyncio.sleep(POW_REFRESH_SECONDS)


# --- route ----------------------------------------------------------------------

async def _reject(request: Request, cause: str, batch_id: UUID | None, source_module: str, events: int) -> JSONResponse:
    """Trace minimale, durable AVANT la réponse. La réponse ne reprend rien du lot."""
    state, rejected = request.app.state, Rejected(cause)
    sender = pseudonym(state.settings.hmac_key, f"{source_module}|{request.client.host}")
    await state.rejections.record(rejected, batch_id, sender, events)
    return JSONResponse({"status": "rejected", "cause": cause}, status_code=rejected.http_code)


async def _compute(state, body: bytes, fn, *args):
    """Lance un calcul sur le corps dans un autre processus ; les gros corps passent un par un."""
    if len(body) <= BIG_BODY_BYTES:
        return await state.cpu.run(fn, body, *args)
    async with state.memory.computing:
        return await state.cpu.run(fn, body, *args)


@router.post("/ingest/batch")
async def ingest_batch(request: Request) -> JSONResponse:
    try:
        declared = request.headers.get("content-length", "")
        if declared.isdecimal() and int(declared) <= BIG_BODY_BYTES:
            return await _ingest(request)
        async with request.app.state.memory.reading:
            return await _ingest(request)
    except ClientDisconnect:
        # Envoi interrompu : ce n'est pas un lot, et plus personne n'attend la réponse.
        return JSONResponse({"status": "interrupted"}, status_code=400)
    except DatabaseUnavailable:
        return JSONResponse({"status": "unavailable", "detail": "base indisponible, renvoyez le lot"}, status_code=503)


async def _ingest(request: Request) -> JSONResponse:
    state = request.app.state

    # Contrôle 1 : structure.
    try:
        body = await read_body(request)
        received_at, start = datetime.now(timezone.utc), time.perf_counter()
        if not state.ready.is_set():  # la base n'a pas encore répondu depuis le démarrage
            raise DatabaseUnavailable
        if len(body) > BIG_BODY_BYTES:  # trop long à décoder ici : /health attendrait
            lot = await _compute(state, body, parse_and_check)
        else:
            lot = parse_and_check(body)
    except EnvelopeError as error:
        _count_events(state.pow_window, error.events)
        return await _reject(request, "structure", error.batch_id, error.source_module, error.events)

    async def reject(cause: str) -> JSONResponse:
        return await _reject(request, cause, lot.batch_id, lot.source_module, lot.event_count)

    # Contrôle 2 : preuve de travail, sur le hash ANNONCÉ et avec la difficulté du SERVEUR.
    required_bits = _count_events(state.pow_window, lot.event_count)
    pow_valid = pow_ok(lot.pow_challenge, lot.payload_hash, lot.pow_nonce, required_bits)
    metrics.pow_validations.labels(result="accepted" if pow_valid else "rejected").inc()
    if not pow_valid:
        return await reject("pow")

    parsed = time.perf_counter()
    subjects = {pseudo(subject_id) for subject_id in lot.subject_ids}
    for _ in range(KEY_ATTEMPTS):
        keys = await state.keys.for_subjects(subjects)
        # Contrôles 3 à 6 (hash, clé, signature, fraîcheur) puis nettoyage, dans un processus de calcul.
        ctx = BatchContext(received_at, state.settings.generator_key_fingerprint.lower(), keys)
        keyed = time.perf_counter()
        prepared = await _compute(state, body, batch_task.process, lot, ctx, required_bits)
        if isinstance(prepared, Rejected):
            return await reject(prepared.cause)

        # Contrôle 7 : rejeu, dans la transaction qui écrit le maillon de garde.
        computed = time.perf_counter()
        result = await state.chain.submit(prepared, list(keys.values()))
        if isinstance(result, Replay):
            return await reject("replay")
        if not isinstance(result, StaleKeys):
            break
        # Une personne a été effacée pendant la préparation : on relit ses clés et on refait le lot.
        state.keys.invalidate(result.pseudos)
    else:
        raise DatabaseUnavailable

    committed = time.perf_counter()
    metrics.ingestion_seconds.observe(committed - start)
    metrics.stage_seconds.labels("parse").observe(parsed - start)
    metrics.stage_seconds.labels("keys").observe(keyed - parsed)
    metrics.stage_seconds.labels("compute").observe(computed - keyed)
    metrics.stage_seconds.labels("commit").observe(committed - computed)
    return JSONResponse(
        {"status": "accepted", "batch_id": str(lot.batch_id), "events": lot.event_count,
         "custody": {"seq": result.seq, "current_hash": result.current_hash}},
        status_code=202)
