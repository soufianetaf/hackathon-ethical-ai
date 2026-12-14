"""Preuve minimale des lots refusés : une ligne par refus, jamais le contenu du lot."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from . import metrics
from .db import run_with_retry
from .models import Rejected

GROUP_SECONDS = 0.05
GROUP_SIZE = 200


@dataclass(frozen=True, slots=True)
class Row:
    at: datetime
    batch_id: UUID | None  # None si l'identifiant reçu n'est pas un UUID : il pourrait contenir un secret
    sender_pseudo: str
    rejected: Rejected
    events: int


async def _insert(conn: AsyncConnection, rows: list[Row]) -> None:
    await conn.cursor().executemany(
        "INSERT INTO rejections (at, batch_id, sender_pseudo, cause, http_code, event_count) VALUES (%s, %s, %s, %s, %s, %s)",
        [(row.at, str(row.batch_id) if row.batch_id else None, row.sender_pseudo,
          row.rejected.cause, row.rejected.http_code, row.events) for row in rows])


class RejectionWriter:
    """Groupe les refus (50 ms ou 200 lignes) : pendant une inondation, un COMMIT par refus épuiserait la base."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._queue: asyncio.Queue[tuple[Row, asyncio.Future[None]]] = asyncio.Queue()

    async def record(self, rejected: Rejected, batch_id: UUID | None, sender_pseudo: str, events: int) -> None:
        """Rend la main quand la ligne est durable. Lève DatabaseUnavailable si la base ne répond pas."""
        saved: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        row = Row(datetime.now(timezone.utc), batch_id, sender_pseudo, rejected, events)
        self._queue.put_nowait((row, saved))
        await saved

    async def run(self) -> None:
        """Tâche unique, lancée au démarrage de l'API."""
        while True:
            group = [await self._queue.get()]
            await asyncio.sleep(GROUP_SECONDS)  # d'autres refus arrivent pendant ce temps
            while len(group) < GROUP_SIZE and not self._queue.empty():
                group.append(self._queue.get_nowait())
            await self._save(group)

    async def _save(self, group: list[tuple[Row, asyncio.Future[None]]]) -> None:
        rows = [row for row, _ in group]
        try:
            await run_with_retry(self._pool, lambda conn: _insert(conn, rows))
        except Exception as error:  # noqa: BLE001 - la tâche doit survivre : chaque requête reçoit l'erreur
            for _, saved in group:
                if not saved.done():
                    saved.set_exception(error)
            return
        for row, saved in group:
            metrics.rejections.labels(cause=row.rejected.cause).inc()
            metrics.batches.labels(result="rejected").inc()
            if not saved.done():  # déjà terminée si la requête a été annulée entre-temps
                saved.set_result(None)
