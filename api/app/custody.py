"""Chaîne de garde : un maillon par lot accepté, écrit par une seule tâche, donc jamais de branche."""

from __future__ import annotations

import asyncio

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from . import metrics
from .db import lock_chain, run_with_retry
from .hklib import GENESIS_HASH, custody_hash
from .models import Accepted, Prepared, Replay

GROUP_SIZE = 16


async def append_links(conn: AsyncConnection, group: list[Prepared]) -> list[Accepted | Replay]:
    """Contrôle 7 (rejeu) puis ajout des maillons. Tout se passe dans la transaction de l'appelant."""
    await lock_chain(conn)  # un seul écrivain à la fois, même si deux API tournaient
    cursor = await conn.execute("SELECT batch_id FROM custody WHERE batch_id = ANY(%s)",
                                ([item.envelope.batch_id for item in group],))
    known = {batch_id for (batch_id,) in await cursor.fetchall()}
    cursor = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
    head = await cursor.fetchone()
    previous_hash = head[0] if head else GENESIS_HASH

    results: list[Accepted | Replay] = []
    for item in group:
        envelope = item.envelope
        if envelope.batch_id in known:
            results.append(Replay())
            continue
        known.add(envelope.batch_id)  # le même lot peut être deux fois dans ce groupe
        # Textes EXACTS de l'enveloppe : le jury refait ce calcul à partir de son propre corpus.
        current_hash = custody_hash(previous_hash, envelope.batch_id_raw, envelope.payload_hash, item.merkle_root,
                                    envelope.created_at, envelope.source_module, envelope.pow_nonce, envelope.pow_difficulty)
        cursor = await conn.execute(
            "INSERT INTO custody (batch_id, batch_id_raw, source_module, key_fingerprint, public_key, signature,"
            " created_at, received_at, event_count, payload_hash, merkle_root, previous_hash, current_hash,"
            " signature_valid, pow_nonce, pow_difficulty, pow_required)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s) RETURNING seq",
            (envelope.batch_id, envelope.batch_id_raw, envelope.source_module, item.key_fingerprint, item.public_key,
             item.signature, envelope.created_at, item.received_at, envelope.event_count, envelope.payload_hash,
             item.merkle_root, previous_hash, current_hash, envelope.pow_nonce, envelope.pow_difficulty, item.pow_required))
        (seq,) = await cursor.fetchone()
        # POINT D'EXTENSION, partie 3b : enregistrer ici le travail restant du lot nettoyé
        # (outbox.insert(conn, item, seq)). Même transaction : le maillon et ce travail existent
        # ensemble ou pas du tout. Partie 3a : les clés de sujets se confirment juste après lock_chain.
        # Aujourd'hui le maillon est seul : rien n'est archivé et custody.storage reste vide.
        results.append(Accepted(seq, current_hash))
        previous_hash = current_hash
    return results


class ChainWriter:
    """Reçoit les lots prêts et les enregistre par groupes, dans l'ordre d'arrivée."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._queue: asyncio.Queue[tuple[Prepared, asyncio.Future[Accepted | Replay]]] = asyncio.Queue()

    async def submit(self, prepared: Prepared) -> Accepted | Replay:
        """Rend la main APRÈS le COMMIT. Lève DatabaseUnavailable si la base ne répond pas."""
        result: asyncio.Future[Accepted | Replay] = asyncio.get_running_loop().create_future()
        self._queue.put_nowait((prepared, result))
        return await result

    async def run(self) -> None:
        """Tâche unique, lancée au démarrage de l'API."""
        while True:
            group = [await self._queue.get()]
            # Pas d'attente volontaire : on prend seulement ce qui s'est accumulé pendant le COMMIT précédent.
            while len(group) < GROUP_SIZE and not self._queue.empty():
                group.append(self._queue.get_nowait())
            await self._save(group)

    async def _save(self, group: list[tuple[Prepared, asyncio.Future[Accepted | Replay]]]) -> None:
        items = [prepared for prepared, _ in group]
        try:
            results = await run_with_retry(self._pool, lambda conn: append_links(conn, items))
        except Exception as error:  # noqa: BLE001 - la tâche doit survivre : chaque requête reçoit l'erreur
            for _, future in group:
                if not future.done():
                    future.set_exception(error)
            return
        for (prepared, future), result in zip(group, results, strict=True):
            if isinstance(result, Accepted):
                # Compté ici, juste après le COMMIT : le compteur suit la base même si la requête a été annulée.
                metrics.batches.labels(result="accepted").inc()
                metrics.logs_accepted.inc(prepared.envelope.event_count)
            if not future.done():
                future.set_result(result)
