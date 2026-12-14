"""Contrôler la version courante N1 avec les empreintes de garde et la version protégée N2."""

import asyncio
import hmac
import io
import logging
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from psycopg.types.json import Jsonb

from . import audit, hklib, metrics
from .object_store import checksum, digests, inventory, read_bytes
from .settings import BUCKET

router = APIRouter()
log = logging.getLogger("uvicorn.error")


# Même calcul que hklib.custody_hash, fait par PostgreSQL : relire toute la chaîne en Python bloquerait
# la réception des lots. Un maillon est faux si son parent ou son empreinte n'est pas celui attendu.
BROKEN_LINKS = (
    "SELECT count(*) FROM (SELECT previous_hash, current_hash, lag(current_hash, 1, %s::text) OVER (ORDER BY seq) AS parent,"
    " encode(sha256(convert_to(concat_ws(':', previous_hash, batch_id_raw, payload_hash, merkle_root, created_at,"
    " source_module, pow_nonce, pow_difficulty), 'UTF8')), 'hex') AS computed FROM custody) links"
    " WHERE previous_hash <> parent OR current_hash <> computed")


async def verify_chain(conn):
    cursor = await conn.execute(BROKEN_LINKS, (hklib.GENESIS_HASH,))
    broken, = await cursor.fetchone()
    return broken == 0


def restore(clients, name, version, expected):
    if not version or version == "null":
        raise ValueError("Version protégée absente")
    data = read_bytes(clients["n2"], name, version)
    if hklib.sha256_hex(data) != expected:
        raise ValueError("Source invalide")
    target = clients["n1"]
    info = target.put_object(BUCKET, name, io.BytesIO(data), len(data), content_type="application/json")
    if not info.version_id or info.version_id == "null" or checksum(target, name) != expected:
        raise ValueError("Restauration non confirmée")
    return info.version_id, info.etag


async def incident(pool, batch, key, expected, found):
    async with pool.connection() as conn:
        await conn.execute("SELECT seq FROM custody WHERE batch_id=%s FOR UPDATE", (batch,))
        cursor = await conn.execute(
            "SELECT id FROM integrity_incidents WHERE batch_id=%s AND object_key=%s AND node='n1' AND status='open'",
            (batch, key))
        existing = await cursor.fetchone()
        if existing:
            return existing[0]
        cursor = await conn.execute(
            "INSERT INTO integrity_incidents(batch_id,node,object_key,expected_sha256,found_sha256)"
            " VALUES (%s,'n1',%s,%s,%s) RETURNING id", (batch, key, expected, found))
        number, = await cursor.fetchone()
        await conn.execute("UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s", (batch,))
        await audit.append(conn, "integrity_incident", "success", {"incident": number, "node": "n1"})
    metrics.integrity_incidents.inc()
    metrics.audit_entries.labels(action="integrity_incident", result="success").inc()
    return number


async def close_incident(pool, batch, number, prefix, version, etag):
    update = {prefix + "version_id": version, prefix + "etag": etag}
    async with pool.connection() as conn:
        await conn.execute(
            "UPDATE custody SET storage=jsonb_set(storage,'{n1}',(storage->'n1') || %s)"
            " WHERE batch_id=%s", (Jsonb(update), batch))
        cursor = await conn.execute(
            "UPDATE integrity_incidents SET status='restored',resolved_at=clock_timestamp()"
            " WHERE id=%s AND status='open' RETURNING id", (number,))
        if not await cursor.fetchone():
            return
        await audit.append(conn, "restore", "success", {"incident": number, "source": "n2", "target": "n1"})
    metrics.restorations.labels(source="n2", target="n1").inc()
    metrics.audit_entries.labels(action="restore", result="success").inc()


# Choix des lots à relire : ceux dont l'objet N1 ne correspond plus au reçu, les plus récents et ceux vérifiés il y a
# le plus longtemps. Le tri est fait par PostgreSQL, à partir de l'inventaire de N1.
TO_CHECK = """
WITH seen AS (SELECT * FROM unnest(%(names)s::text[], %(etags)s::text[], %(sizes)s::bigint[]) AS s(name, etag, size)),
copied AS MATERIALIZED (SELECT seq, storage->'n1' AS n1, integrity_status, last_verified_at
           FROM custody WHERE storage ? 'n1' AND archive_sha256 IS NOT NULL),
picked AS (
    (SELECT seq FROM copied ORDER BY seq DESC LIMIT %(slice)s)
    UNION (SELECT seq FROM copied ORDER BY last_verified_at NULLS FIRST, seq LIMIT %(slice)s)
    UNION (SELECT c.seq FROM copied c
           LEFT JOIN seen o ON o.name = c.n1->>'key' AND o.etag = c.n1->>'etag' AND o.size = (c.n1->>'size')::bigint
           LEFT JOIN seen m ON m.name = c.n1->>'manifest_key' AND m.etag = c.n1->>'manifest_etag'
                AND m.size = (c.n1->>'manifest_size')::bigint
           WHERE c.integrity_status = 'corrupt' OR (c.seq <= %(last)s AND (o.name IS NULL OR m.name IS NULL))))
SELECT batch_id, archive_sha256, manifest_sha256, storage, integrity_status
FROM custody JOIN picked USING (seq) ORDER BY seq DESC
"""
EVERYTHING = ("SELECT batch_id, archive_sha256, manifest_sha256, storage, integrity_status"
              " FROM custody WHERE storage ? 'n1' AND archive_sha256 IS NOT NULL ORDER BY seq DESC")


class Verifier:
    def __init__(self, state):
        self.state = state
        self.lock = asyncio.Lock()
        self.last = None
        self.valid = None
        self.checked = 0
        self.errors = 0

    async def check_batch(self, row, digest_of):
        batch, body_hash, proof_hash, storage, status = row
        was_corrupt = status == "corrupt"
        for prefix, expected in (("", body_hash), ("manifest_", proof_hash)):
            key = storage["n1"][prefix + "key"]
            found, error = digest_of[key]
            if error:
                raise RuntimeError(error)
            metrics.integrity_objects_verified.inc()
            self.checked += 1
            if found == expected and not was_corrupt:
                continue
            if found == expected:
                # Arrêt possible après le PUT et avant la clôture de l'incident.
                async with self.state.db.connection() as conn:
                    cursor = await conn.execute(
                        "SELECT id FROM integrity_incidents WHERE batch_id=%s AND object_key=%s AND status='open'",
                        (batch, key))
                    if not await cursor.fetchone():
                        continue
            number = await incident(self.state.db, batch, key, expected, found)
            version = storage.get("n2", {}).get(prefix + "version_id")
            vid, etag = await asyncio.to_thread(restore, self.state.minio, key, version, expected)
            await close_incident(self.state.db, batch, number, prefix, vid, etag)
            status = "restored"
        return batch, status

    async def run(self, full=False):
        async with self.lock:
            started = time.monotonic()
            self.checked = self.errors = 0
            async with self.state.db.connection() as conn:
                metrics.chain_valid.labels(chain="audit").set(int(await audit.verify(conn)))
                self.valid = await verify_chain(conn)
                metrics.chain_valid.labels(chain="custody").set(int(self.valid))
                cursor = await conn.execute("SELECT coalesce(max(seq), 0) FROM custody WHERE storage ? 'n1'")
                last, = await cursor.fetchone()
            pause = 0.04 if self.state.busy() and not full else 0.0
            # Lister et relire N1 occupe Python : c'est fait dans un processus de copie, pas dans le récepteur.
            if full:
                query, values = EVERYTHING, None
            else:
                names, etags, sizes = await self.state.copiers.run(inventory, "n1", 5 * pause)
                query = TO_CHECK
                values = {"names": names, "etags": etags, "sizes": sizes, "last": last, "slice": 8 if pause else 32}
            async with self.state.db.connection() as conn:
                cursor = await conn.execute(query, values)
                rows = await cursor.fetchall()
            completed = []
            for i in range(0, len(rows), 6):
                group = rows[i:i+6]
                keys = [r[3]["n1"][prefix + "key"] for r in group for prefix in ("", "manifest_")]
                digest_of = await self.state.copiers.run(digests, "n1", keys, pause)
                results = await asyncio.gather(*(self.check_batch(r, digest_of) for r in group), return_exceptions=True)
                for result in results:
                    if isinstance(result, BaseException):
                        self.errors += 1
                        log.warning("Contrôle N1 incomplet (%s)", type(result).__name__)
                    else:
                        completed.append(result)
            async with self.state.db.connection() as conn:
                for label in ("valid", "restored"):
                    ids = [batch for batch, status in completed if (status == "restored") == (label == "restored")]
                    if ids:
                        await conn.execute(
                            "UPDATE custody SET last_verified_at=clock_timestamp(),integrity_status=%s"
                            " WHERE batch_id=ANY(%s) AND NOT EXISTS (SELECT 1 FROM integrity_incidents i"
                            " WHERE i.batch_id=custody.batch_id AND i.status='open')", (label, ids))
            if not self.errors:
                self.last = datetime.now(timezone.utc)
                metrics.integrity_last_verification.set(self.last.timestamp())
            metrics.integrity_verification_seconds.observe(time.monotonic() - started)

    async def background(self):
        await self.state.ready.wait()
        interval = max(1, min(8, self.state.settings.integrity_interval_s))
        while True:
            start = time.monotonic()
            try:
                await self.run()
            except Exception as exc:
                self.errors += 1
                log.error("Cycle d'intégrité interrompu (%s)", type(exc).__name__)
            await asyncio.sleep(max(0.5, interval - (time.monotonic() - start)))


@router.get("/integrity/status")
async def status(request: Request):
    state = request.app.state
    scanner = state.verifier
    async with state.db.connection() as conn:
        cursor = await conn.execute("SELECT count(*), count(*) FILTER (WHERE status='open'),"
                                    " count(*) FILTER (WHERE status='restored') FROM integrity_incidents")
        total, opened, restored = await cursor.fetchone()
    return {"last_verification": scanner.last, "chain_valid": scanner.valid, "incidents": total, "open_incidents": opened,
            "restorations": restored, "objects_verified": scanner.checked, "errors": scanner.errors,
            "running": scanner.lock.locked()}


@router.post("/integrity/verify")
async def verify(request: Request):
    state = request.app.state
    token = state.settings.jury_token
    if not token or not hmac.compare_digest(request.headers.get("authorization", "").encode(), ("Bearer " + token).encode()):
        raise HTTPException(403, "Accès refusé")
    await state.verifier.run(full=True)
    return await status(request)
