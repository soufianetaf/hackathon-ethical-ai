"""Accès à TimescaleDB : connexions, verrous, reprise après une coupure, préparation au démarrage."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

from psycopg import AsyncConnection, OperationalError
from psycopg.conninfo import make_conninfo
from psycopg_pool import AsyncConnectionPool

from . import metrics
from .settings import Settings

T = TypeVar("T")

RETRY_SECONDS = 5


class DatabaseUnavailable(Exception):
    """La base ne répond pas depuis RETRY_SECONDS : on répond 503 plutôt que de mentir avec un 202."""


def create_pool(settings: Settings) -> AsyncConnectionPool:
    # make_conninfo protège les valeurs : le mot de passe du jury peut contenir une espace ou une apostrophe.
    conninfo = make_conninfo(
        host="hot", dbname=settings.db_name, user=settings.db_user, password=settings.db_password,
        connect_timeout=3,
        options="-c synchronous_commit=on",  # un COMMIT ne rend la main qu'une fois écrit sur le disque
    )
    # reconnect_timeout court : après un redémarrage de la base, on retente vite au lieu d'espacer les essais.
    return AsyncConnectionPool(conninfo, min_size=2, max_size=10, reconnect_timeout=5, open=False)


async def run_with_retry(pool: AsyncConnectionPool, work: Callable[[AsyncConnection], Awaitable[T]]) -> T:
    """Exécute `work(conn)` dans une transaction. Le résultat n'est rendu qu'APRÈS le COMMIT."""
    deadline = time.monotonic() + RETRY_SECONDS
    while True:
        try:
            async with pool.connection(timeout=1) as conn:  # COMMIT à la sortie, ROLLBACK si erreur
                return await work(conn)
        except OperationalError:
            if time.monotonic() >= deadline:
                raise DatabaseUnavailable from None
            await asyncio.sleep(0.2)


# --- verrous consultatifs -----------------------------------------------------
# Toujours dans cet ordre : chain -> erase -> audit (on peut en sauter, jamais les inverser), sinon
# deux transactions peuvent s'attendre mutuellement. PostgreSQL les libère à la fin de la transaction.

async def lock_chain(conn: AsyncConnection) -> None:
    await conn.execute("SELECT pg_advisory_xact_lock(2026, 1)")


async def lock_erase(conn: AsyncConnection, shared: bool) -> None:
    if shared:
        await conn.execute("SELECT pg_advisory_xact_lock_shared(2026, 2)")
    else:
        await conn.execute("SELECT pg_advisory_xact_lock(2026, 2)")


async def lock_audit(conn: AsyncConnection) -> None:
    await conn.execute("SELECT pg_advisory_xact_lock(2026, 3)")


# --- démarrage ----------------------------------------------------------------

async def apply_hot_retention(conn: AsyncConnection, hours: int) -> None:
    """La migration 001 fige 24 h ; le jury peut choisir une autre valeur avec HK_HOT_RETENTION_HOURS."""
    await conn.execute(
        "SELECT alter_job(job_id, config => jsonb_set(config, '{drop_after}', to_jsonb(make_interval(hours => %(hours)s))))"
        " FROM timescaledb_information.jobs"
        " WHERE hypertable_name = 'events' AND proc_name = 'policy_retention'"
        " AND (config->>'drop_after')::interval <> make_interval(hours => %(hours)s)",
        {"hours": hours})


async def restore_counters(conn: AsyncConnection) -> None:
    """Un compteur Prometheus vit en mémoire : sans cela, il mentirait après un redémarrage de l'API."""
    cursor = await conn.execute("SELECT count(*), coalesce(sum(event_count), 0) FROM custody")
    accepted_batches, accepted_events = await cursor.fetchone()
    cursor = await conn.execute("SELECT cause, count(*), sum(event_count) FROM rejections GROUP BY cause")
    rejected = {cause: (lots, events) for cause, lots, events in await cursor.fetchall()}
    metrics.restore_totals(accepted_batches, accepted_events, rejected)


async def prepare(pool: AsyncConnectionPool, settings: Settings, ready: asyncio.Event) -> None:
    """Attend la base aussi longtemps qu'il faut, puis autorise l'ingestion avec `ready`."""

    async def set_retention(conn: AsyncConnection) -> None:
        await apply_hot_retention(conn, settings.hot_retention_hours)

    while not ready.is_set():
        try:
            await run_with_retry(pool, set_retention)
            await run_with_retry(pool, restore_counters)
            ready.set()
        except DatabaseUnavailable:
            continue
