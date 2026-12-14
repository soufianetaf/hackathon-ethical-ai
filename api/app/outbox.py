"""File transactionnelle du stockage. Aucun appel réseau MinIO sous verrou SQL."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from uuid import UUID

from psycopg.types.json import Jsonb

from . import db
from .batch_task import ERASED_TEXT, EVENT_COLUMNS

COPY = "COPY events (" + ", ".join(EVENT_COLUMNS) + ") FROM STDIN"


class RecentArchives:
    """Octets déjà durables en base, partagés par les trois lecteurs. Aucune clé de sujet."""

    def __init__(self, budget=128 * 1024 * 1024):
        self.budget = budget
        self.used = 0
        self.items = OrderedDict()

    def remember(self, seq, body, manifest):
        size = len(body) + len(manifest)
        if size > self.budget:
            return
        self.forget(seq)
        while self.used + size > self.budget or len(self.items) >= 2000:
            self.forget(next(iter(self.items)))
        self.items[seq] = (body, manifest)
        self.used += size

    def forget(self, seq):
        old = self.items.pop(seq, None)
        if old:
            self.used -= len(old[0]) + len(old[1])


async def project(pool) -> bool:
    # COPY et retrait des lignes partagent le même COMMIT, même en cas de redémarrage.
    async with pool.connection() as conn:
        await db.lock_erase(conn, shared=True)
        cursor = await conn.execute("SELECT seq,rows_copy,batch_id,subjects FROM batch_outbox"
                                    " WHERE rows_copy IS NOT NULL AND accepted_at < now()-interval '0.5 seconds'"
                                    " ORDER BY seq LIMIT 8 FOR UPDATE SKIP LOCKED", binary=True)
        rows = await cursor.fetchall()
        if not rows:
            return False
        async with conn.cursor() as writer, writer.copy(COPY) as stream:
            for _, data, _, _ in rows:
                await stream.write(data)
        # La clé d'un sujet peut avoir été détruite entre l'acceptation et la projection.
        subjects = list({subject for _, _, _, group in rows for subject in group})
        erased = await conn.execute("SELECT subject_pseudo FROM subject_keys"
                                    " WHERE wrapped_key IS NULL AND subject_pseudo=ANY(%s)", (subjects,))
        missing = [subject for subject, in await erased.fetchall()]
        if missing:
            await conn.execute("UPDATE events SET content_masked=%s,action=NULL,actor_pseudo=NULL,"
                               " src_ip_pseudo=NULL,dst_ip_pseudo=NULL WHERE batch_id=ANY(%s) AND subject_pseudo=ANY(%s)",
                               (ERASED_TEXT, [row[2] for row in rows], missing))
        await conn.execute("UPDATE batch_outbox SET rows_copy=NULL,subjects='{}' WHERE seq=ANY(%s)",
                           ([row[0] for row in rows],))
        return True


@dataclass(frozen=True, slots=True, repr=False)
class Job:
    seq: int
    attempt: int
    batch_id: UUID
    body: bytes
    manifest: bytes
    digest: str
    manifest_digest: str
    delayed: bool = False


async def claim(pool, node: str, cache: RecentArchives) -> list[Job]:
    async with pool.connection() as conn:
        cursor = await conn.execute(
            "WITH due AS (SELECT seq FROM replica_jobs WHERE node=%s AND due_at<=now()"
            " ORDER BY due_at,seq LIMIT 6 FOR UPDATE SKIP LOCKED),"
            " leased AS (UPDATE replica_jobs j SET attempts=attempts+1,due_at=now()+interval '20 seconds'"
            " FROM due WHERE j.seq=due.seq AND j.node=%s RETURNING j.seq,attempts)"
            " SELECT seq,attempts,b.batch_id,c.archive_sha256,c.manifest_sha256,"
            " b.accepted_at < now()-interval '5 seconds'"
            " FROM leased JOIN batch_outbox b USING(seq) JOIN custody c USING(seq)", (node, node), binary=True)
        rows = await cursor.fetchall()
        payloads = {seq: cache.items[seq] for seq, *_ in rows if seq in cache.items}
        missing = [seq for seq, *_ in rows if seq not in payloads]
        if missing:
            cursor = await conn.execute("SELECT seq,object,manifest FROM batch_outbox WHERE seq=ANY(%s)",
                                        (missing,), binary=True)
            for seq, body, manifest in await cursor.fetchall():
                payloads[seq] = (body, manifest)
                cache.remember(seq, body, manifest)
        return [Job(seq, attempt, batch_id, *payloads[seq], *tail) for seq, attempt, batch_id, *tail in rows]


async def finish(pool, node: str, results: list[tuple[Job, dict | None]]) -> None:
    async with pool.connection() as conn:
        # Un aller-retour pour le groupe entier. Le bail protège les écritures tardives.
        values = [{"seq": job.seq, "attempt": job.attempt, "receipt": receipt} for job, receipt in results]
        await conn.execute(
            "WITH input AS (SELECT * FROM jsonb_to_recordset(%s) AS v(seq bigint,attempt int,receipt jsonb)),"
            " retry AS (UPDATE replica_jobs j SET due_at=now()+interval '1 second' FROM input i"
            " WHERE j.node=%s AND j.seq=i.seq AND j.attempts=i.attempt AND i.receipt IS NULL),"
            " done AS (DELETE FROM replica_jobs j USING input i WHERE j.node=%s AND j.seq=i.seq"
            " AND j.attempts=i.attempt AND i.receipt IS NOT NULL RETURNING j.seq,i.receipt),"
            " ordered AS MATERIALIZED (SELECT c.seq,d.receipt FROM custody c JOIN done d USING(seq)"
            " ORDER BY c.seq FOR UPDATE OF c)"
            " UPDATE custody c SET storage=c.storage || jsonb_build_object(%s::text,d.receipt)"
            " FROM ordered d WHERE c.seq=d.seq", (Jsonb(values), node, node, node))


async def maintain(pool, cache: RecentArchives) -> dict:
    async with pool.connection() as conn:
        deleted = await conn.execute("DELETE FROM batch_outbox b WHERE rows_copy IS NULL"
                           " AND NOT EXISTS (SELECT 1 FROM replica_jobs j WHERE j.seq=b.seq) RETURNING b.seq")
        for seq, in await deleted.fetchall():
            cache.forget(seq)
        cursor = await conn.execute(
            "SELECT node,count(*),extract(epoch FROM now()-min(accepted_at)) FROM replica_jobs"
            " JOIN batch_outbox USING(seq) GROUP BY node")
        return {node: (2 * count, max(0., float(age))) for node, count, age in await cursor.fetchall()}
