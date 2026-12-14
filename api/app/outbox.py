"""File transactionnelle du stockage. Aucun appel réseau MinIO sous verrou SQL."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from psycopg.types.json import Jsonb

from . import db
from .batch_task import ERASED_TEXT, EVENT_COLUMNS
from .models import Prepared
from .settings import NODES

COPY = "COPY events (" + ", ".join(EVENT_COLUMNS) + ") FROM STDIN"


async def insert(conn, item: Prepared, seq: int, subjects: list[str]) -> None:
    await conn.execute(
        "WITH added AS (INSERT INTO batch_outbox(seq,batch_id,subjects,rows_copy,object,manifest)"
        " VALUES (%s,%s,%s,%s,%s,%s) RETURNING seq)"
        " INSERT INTO replica_jobs(seq,node) SELECT seq,unnest(%s::text[]) FROM added",
        (seq, item.envelope.batch_id, subjects, item.rows_copy, item.object_bytes, item.manifest_bytes, list(NODES)))


async def project(pool) -> bool:
    # COPY et retrait des lignes partagent le même COMMIT, même en cas de redémarrage.
    async with pool.connection() as conn:
        await db.lock_erase(conn, shared=True)
        cursor = await conn.execute("SELECT seq,rows_copy,batch_id,subjects FROM batch_outbox"
                                    " WHERE rows_copy IS NOT NULL"
                                    " ORDER BY seq LIMIT 8 FOR UPDATE SKIP LOCKED")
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


async def claim(pool, node: str) -> list[Job]:
    async with pool.connection() as conn:
        cursor = await conn.execute(
            "WITH due AS (SELECT seq FROM replica_jobs WHERE node=%s AND due_at<=now()"
            " ORDER BY due_at,seq LIMIT 6 FOR UPDATE SKIP LOCKED),"
            " leased AS (UPDATE replica_jobs j SET attempts=attempts+1,due_at=now()+interval '20 seconds'"
            " FROM due WHERE j.seq=due.seq AND j.node=%s RETURNING j.seq,attempts)"
            " SELECT seq,attempts,b.batch_id,b.object,b.manifest,c.archive_sha256,c.manifest_sha256"
            " FROM leased JOIN batch_outbox b USING(seq) JOIN custody c USING(seq)", (node, node))
        return [Job(*row) for row in await cursor.fetchall()]


async def finish(pool, node: str, results: list[tuple[Job, dict | None]]) -> None:
    async with pool.connection() as conn:
        # Ordre commun aux trois nœuds pour éviter un interblocage sur custody.
        for job, receipt in sorted(results, key=lambda pair: pair[0].seq):
            params = (job.seq, node, job.attempt)
            if receipt is None:
                await conn.execute("UPDATE replica_jobs SET due_at=now()+interval '1 second'"
                                   " WHERE seq=%s AND node=%s AND attempts=%s", params)
            else:
                await conn.execute(
                    "WITH done AS (DELETE FROM replica_jobs WHERE seq=%s AND node=%s AND attempts=%s RETURNING seq)"
                    " UPDATE custody SET storage=storage || %s FROM done WHERE custody.seq=done.seq",
                    (*params, Jsonb({node: receipt})))


async def maintain(pool) -> dict:
    async with pool.connection() as conn:
        await conn.execute("DELETE FROM batch_outbox b WHERE rows_copy IS NULL"
                           " AND NOT EXISTS (SELECT 1 FROM replica_jobs j WHERE j.seq=b.seq)")
        cursor = await conn.execute(
            "SELECT node,count(*),extract(epoch FROM now()-min(accepted_at)) FROM replica_jobs"
            " JOIN batch_outbox USING(seq) GROUP BY node")
        return {node: (2 * count, max(0., float(age))) for node, count, age in await cursor.fetchall()}
