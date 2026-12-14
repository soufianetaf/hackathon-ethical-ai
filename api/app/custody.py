"""Chaîne de garde : un maillon par lot accepté, écrit par une seule tâche, donc jamais de branche."""

from __future__ import annotations

import asyncio

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from . import key_store, metrics, outbox
from .db import lock_chain, lock_erase, run_with_retry
from .hklib import GENESIS_HASH, custody_hash
from .models import Accepted, Prepared, Replay, StaleKeys, SubjectKey
from .settings import NODES

GROUP_SIZE = 16
Result = Accepted | Replay | StaleKeys
Item = tuple[Prepared, list[SubjectKey]]  # un lot prêt, et les clés qui ont servi à le chiffrer


async def append_links(conn: AsyncConnection, group: list[Item]) -> list[Result]:
    """Contrôle 7 (rejeu), clés des sujets, puis maillons. Tout se passe dans la transaction de l'appelant."""
    # Le pipeline conserve l'ordre des commandes et le verrouillage transactionnel.
    # Les trois lectures commencent après les verrous et partagent un seul aller-retour.
    pseudos = list({key.pseudo for _, keys in group for key in keys})
    async with conn.pipeline():
        await lock_chain(conn)
        await lock_erase(conn, shared=True)
        replay = await conn.execute("SELECT batch_id FROM custody WHERE batch_id = ANY(%s)",
                                    ([item.envelope.batch_id for item, _ in group],))
        latest = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
        checked = await key_store.read_versions(conn, pseudos)
    known = {batch_id for (batch_id,) in await replay.fetchall()}
    head = await latest.fetchone()
    previous_hash = head[0] if head else GENESIS_HASH
    stored = {pseudo: (key_id, erased) for pseudo, key_id, erased in await checked.fetchall()}

    results: list[Result] = []
    pending = []
    async with conn.pipeline():
        for item, keys in group:
            envelope = item.envelope
            if envelope.batch_id in known:
                results.append(Replay())
                continue
            # Après le contrôle du rejeu : un lot refusé ne doit créer aucune clé.
            stale = await key_store.confirm(conn, keys, stored)
            if stale:
                results.append(StaleKeys(stale))
                continue
            known.add(envelope.batch_id)  # le même lot peut être deux fois dans ce groupe
            # Textes EXACTS de l'enveloppe : le jury refait ce calcul à partir de son propre corpus.
            current_hash = custody_hash(previous_hash, envelope.batch_id_raw, envelope.payload_hash, item.merkle_root,
                                        envelope.created_at, envelope.source_module, envelope.pow_nonce, envelope.pow_difficulty)
            cursor = await conn.execute(
                "WITH link AS (INSERT INTO custody (batch_id, batch_id_raw, source_module, key_fingerprint, public_key,"
                " signature, created_at, received_at, event_count, payload_hash, merkle_root, previous_hash, current_hash,"
                " signature_valid, pow_nonce, pow_difficulty, pow_required, archive_sha256, manifest_sha256)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s, %s, %s) RETURNING seq,batch_id),"
                " pending AS (INSERT INTO batch_outbox(seq,batch_id,subjects,rows_copy,object,manifest)"
                " SELECT seq,batch_id,%s,%s,%s,%s FROM link RETURNING seq),"
                " jobs AS (INSERT INTO replica_jobs(seq,node) SELECT seq,unnest(%s::text[]) FROM pending)"
                " SELECT seq FROM link",
                (envelope.batch_id, envelope.batch_id_raw, envelope.source_module, item.key_fingerprint, item.public_key,
                 item.signature, envelope.created_at, item.received_at, envelope.event_count, envelope.payload_hash,
                 item.merkle_root, previous_hash, current_hash, envelope.pow_nonce, envelope.pow_difficulty, item.pow_required,
                 item.object_sha256, item.manifest_sha256, [key.pseudo for key in keys], item.rows_copy,
                 item.object_bytes, item.manifest_bytes, list(NODES)))
            pending.append((len(results), cursor, current_hash))
            results.append(Accepted(0, current_hash))  # le numéro réel est disponible après synchronisation
            previous_hash = current_hash
    for index, cursor, current_hash in pending:
        (seq,) = await cursor.fetchone()
        results[index] = Accepted(seq, current_hash)
    return results


class ChainWriter:
    """Reçoit les lots prêts et les enregistre par groupes, dans l'ordre d'arrivée."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self.recent = outbox.RecentArchives()
        self._queue: asyncio.Queue[tuple[Item, asyncio.Future[Result]]] = asyncio.Queue()

    async def submit(self, prepared: Prepared, keys: list[SubjectKey]) -> Result:
        """Rend la main APRÈS le COMMIT. Lève DatabaseUnavailable si la base ne répond pas."""
        result: asyncio.Future[Result] = asyncio.get_running_loop().create_future()
        self._queue.put_nowait(((prepared, keys), result))
        return await result

    async def run(self) -> None:
        """Tâche unique, lancée au démarrage de l'API."""
        while True:
            group = [await self._queue.get()]
            # Pas d'attente volontaire : on prend seulement ce qui s'est accumulé pendant le COMMIT précédent.
            while len(group) < GROUP_SIZE and not self._queue.empty():
                group.append(self._queue.get_nowait())
            await self._save(group)

    async def _save(self, group: list[tuple[Item, asyncio.Future[Result]]]) -> None:
        items = [item for item, _ in group]
        try:
            results = await run_with_retry(self._pool, lambda conn: append_links(conn, items))
        except Exception as error:  # noqa: BLE001 - la tâche doit survivre : chaque requête reçoit l'erreur
            for _, future in group:
                if not future.done():
                    future.set_exception(error)
            return
        for ((prepared, _), future), result in zip(group, results, strict=True):
            if isinstance(result, Accepted):
                self.recent.remember(result.seq, prepared.object_bytes, prepared.manifest_bytes)
                # Compté ici, juste après le COMMIT : le compteur suit la base même si la requête a été annulée.
                metrics.batches.labels(result="accepted").inc()
                metrics.logs_accepted.inc(prepared.envelope.event_count)
                for kind, number in prepared.redactions.items():
                    metrics.secret_redactions.labels(kind=kind).inc(number)
            if not future.done():
                future.set_result(result)
