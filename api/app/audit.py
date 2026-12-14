"""Journal chaîné commun aux contrôles d'intégrité et aux accès."""

import asyncio
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import db, hklib


def digest(previous, at, action, role, case_id, reason, result, details):
    content = {
        "at": at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "action": action, "role": role, "case_id": case_id, "reason": reason, "result": result, "details": details,
    }
    return hklib.sha256_hex(previous.encode("ascii") + hklib.canonical_json(content))


async def append(conn, action, result, details, *, role=None, case_id=None, reason=None):
    await db.lock_audit(conn)
    cursor = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    head = await cursor.fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    at = datetime.now(timezone.utc)
    current = digest(previous, at, action, role, case_id, reason, result, details)
    await conn.execute(
        "INSERT INTO audit_log(at,action,role,case_id,reason,result,details,previous_hash,current_hash)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current))
    return current


def valid(rows):
    previous = hklib.GENESIS_HASH
    for parent, current, *content in rows:
        if parent != previous or digest(parent, *content) != current:
            return False
        previous = current
    return True


async def verify(conn):
    rows = await conn.execute("SELECT previous_hash,current_hash,at,action,role,case_id,reason,result,details"
                              " FROM audit_log ORDER BY seq")
    return await asyncio.to_thread(valid, await rows.fetchall())  # ne bloque pas la réception
