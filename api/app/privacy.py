"""Accès contrôlé aux traces, preuves et effacement des clés."""

import asyncio
import hmac
import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

from . import audit, db, hklib, integrity, key_store, metrics, subject_crypto
from .batch_task import ERASED_TEXT
from .pseudonyms import log_ref, pseudo

router = APIRouter()
INVESTIGATOR = "investigator"
EXPIRE = {"Cache-Control": "no-store"}


def equal(actual, expected):
    return bool(expected) and hmac.compare_digest(actual.encode(), expected.encode())


def approved(request):
    cfg = request.app.state.settings
    return (equal(request.headers.get("x-hk-approval-a", ""), cfg.approval_a)
            and equal(request.headers.get("x-hk-approval-b", ""), cfg.approval_b))


def check_request(request, case, reason, clear, page, limit):
    if request.headers.get("x-hk-role") != INVESTIGATOR:
        return "role"
    if not case or len(case) > 256:
        return "case"
    if not 20 <= len(reason) <= 300:
        return "reason"
    if clear and not approved(request):
        return "approval"
    if page < 1 or not 1 <= limit <= (10 if clear else 100) or page * limit > 1000:
        return "export"
    return None


async def log_access(conn, request, action, result, details):
    headers = request.headers
    case = headers.get("x-hk-case-id", "").strip()
    reason = headers.get("x-hk-reason", "").strip()
    return await audit.append(conn, action, result, details,
                              role=INVESTIGATOR if headers.get("x-hk-role") == INVESTIGATOR else None,
                              case_id=pseudo(case) if case else None, reason=pseudo(reason) if reason else None)


async def deny(request, reason, action="forensic_denied", code=403):
    async with request.app.state.db.connection() as conn:
        await log_access(conn, request, action, "denied", {"cause": reason})
    metrics.audit_entries.labels(action=action, result="denied").inc()
    if action == "erase":
        metrics.privacy_erasure.labels(result="failed").inc()
    else:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason=reason).inc()
    return JSONResponse({"detail": "Accès refusé"}, status_code=code, headers=EXPIRE)


@router.post("/privacy/erase/{subject_id:path}")
async def erase(request: Request, subject_id: str):
    state = request.app.state
    token = state.settings.jury_token
    if not token or not equal(request.headers.get("authorization", ""), "Bearer " + token) or not approved(request):
        return await deny(request, "approval", "erase")
    subject = pseudo(subject_id)
    async with state.db.connection() as conn:
        await db.lock_erase(conn, shared=False)
        row = await conn.execute("SELECT key_id,destroyed_at FROM subject_keys WHERE subject_pseudo=%s FOR UPDATE",
                                 (subject,))
        existing = await row.fetchone()
        proof = {"subject_pseudo": subject}
        if existing:
            key_id, destroyed = existing
            if destroyed is None:
                cursor = await conn.execute(
                    "UPDATE subject_keys SET wrapped_key=NULL,destroyed_at=clock_timestamp()"
                    " WHERE subject_pseudo=%s RETURNING destroyed_at", (subject,))
                destroyed, = await cursor.fetchone()
                await conn.execute("UPDATE events SET content_masked=%s,src_ip_pseudo=NULL,dst_ip_pseudo=NULL,"
                                   " actor_pseudo=NULL,action=NULL WHERE subject_pseudo=%s", (ERASED_TEXT, subject))
            proof.update(key_id=str(key_id), destroyed_at=destroyed.isoformat())
        outcome = "success" if existing else "failed"
        receipt = await log_access(conn, request, "erase", outcome, proof)
    state.keys.invalidate([subject])
    metrics.privacy_erasure.labels(result=outcome).inc()
    metrics.audit_entries.labels(action="erase", result=outcome).inc()
    if not existing:
        return JSONResponse({"detail": "Sujet inconnu"}, status_code=404, headers=EXPIRE)
    return JSONResponse({"erased": True, "proof": proof, "audit_hash": receipt}, headers=EXPIRE)


@router.get("/privacy/status/{subject_id:path}")
async def privacy_status(request: Request, subject_id: str):
    async with request.app.state.db.connection() as conn:
        row = await conn.execute("SELECT EXISTS(SELECT 1 FROM subject_keys WHERE subject_pseudo=%s"
                                 " AND destroyed_at IS NOT NULL)", (pseudo(subject_id),))
        erased, = await row.fetchone()
    return JSONResponse({"erased": erased}, headers=EXPIRE)


@router.get("/audit/access")
async def access(request: Request, action: str = "", case_id: str = "", result: str = "", page: int = 1, limit: int = 50):
    if request.headers.get("x-hk-role") != INVESTIGATOR:
        return await deny(request, "role")
    if page < 1 or page > 100000 or not 1 <= limit <= 100:
        return await deny(request, "export")
    async with request.app.state.db.connection() as conn:
        async with conn.cursor(row_factory=dict_row) as cursor:
            await cursor.execute(
                "SELECT * FROM audit_log WHERE (%s::text='' OR action=%s) AND (%s::text='' OR case_id=%s)"
                " AND (%s::text='' OR result=%s) ORDER BY seq DESC LIMIT %s OFFSET %s",
                (action, action, case_id, pseudo(case_id.strip()), result, result, limit, (page-1)*limit))
            rows = await cursor.fetchall()
        valid = await audit.verify(conn)
    metrics.chain_valid.labels(chain="audit").set(int(valid))
    return {"entries": rows, "page": page, "limit": limit, "chain_valid": valid}


def signature_valid(row):
    try:
        key = serialization.load_der_public_key(bytes(row["public_key"]))
        key.verify(bytes(row["signature"]), bytes.fromhex(row["payload_hash"]), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return hklib.sha256_hex(bytes(row["public_key"])) == row["key_fingerprint"]
    except Exception:
        return False


def archive(state, row, prefix):
    expected = row["manifest_sha256" if prefix else "archive_sha256"]
    for node in ("n2", "n3", "n1"):
        ref = row["storage"].get(node)
        if not ref or state.health.read(node)["status"] != "healthy":
            continue
        try:
            data = integrity.read_bytes(state.minio[node], ref[prefix + "key"], ref[prefix + "version_id"])
            if hklib.sha256_hex(data) == expected:
                return json.loads(data)
        except Exception:
            continue
    raise ValueError("Archive non vérifiable")


async def find(conn, q, offset, limit):
    if re.fullmatch("[0-9a-fA-F]{16}", q):
        where = "e.src_ip_pseudo=%s OR e.dst_ip_pseudo=%s"
        args = [q.lower()]*2
    elif re.fullmatch("[0-9a-fA-F]{64}", q):
        where = ("e.leaf_hash=%s OR e.batch_id IN (SELECT batch_id FROM custody WHERE payload_hash=%s"
                 " OR merkle_root=%s OR current_hash=%s OR archive_sha256=%s)")
        args = [q.lower()]*5
    else:
        try:
            uid = UUID(q)
        except ValueError:
            return []
        where = "e.log_id=%s OR e.batch_id=%s"
        args = [uid, uid]
    async with conn.cursor(row_factory=dict_row) as cursor:
        await cursor.execute(
            "SELECT e.batch_id,e.leaf_index,e.leaf_hash,e.log_id,e.subject_pseudo,e.content_masked,e.action,"
            " e.event_ts,e.status,e.source_type,e.event_type FROM events e WHERE "
            + where + " ORDER BY e.received_at DESC,e.batch_id,e.leaf_index LIMIT %s OFFSET %s", (*args, limit, offset))
        return await cursor.fetchall()


async def archived_rows(state, conn, q, hint, offset, limit):
    """Après expiration de la base chaude, retrouver la preuve par lot ou empreinte de garde."""
    reference = None
    if re.fullmatch("[0-9a-fA-F]{64}", q):
        clause = "payload_hash=%s OR merkle_root=%s OR current_hash=%s OR archive_sha256=%s"
        params = [q.lower()] * 4
    else:
        try:
            uid = UUID(q)
            bid = UUID(hint) if hint else uid
        except ValueError:
            return []
        if uid != bid:
            reference = log_ref(str(uid))
        clause, params = "batch_id=%s", (bid,)
    async with conn.cursor(row_factory=dict_row) as cursor:
        await cursor.execute("SELECT * FROM custody WHERE archive_sha256 IS NOT NULL AND (" + clause
                             + ") ORDER BY seq DESC LIMIT 1", params)
        row = await cursor.fetchone()
    if not row:
        return []
    obj, manifest = await asyncio.gather(*(asyncio.to_thread(archive, state, row, p) for p in ("", "manifest_")))
    ids = [UUID(block[0]) for block in obj["blocks"]]
    cursor = await conn.execute("SELECT key_id,subject_pseudo FROM subject_keys WHERE key_id=ANY(%s)", (ids,))
    subjects = dict(await cursor.fetchall())
    leaves = [bytes.fromhex(value) for value in manifest["leaves"]]
    if hklib.merkle_root(leaves) != row["merkle_root"]:
        raise ValueError("Racine incorrecte")
    choices = [item for item in obj["events"] if not reference or item[1] == reference]
    # La référence est explicitement signalée comme pseudonyme, jamais comme identifiant d'origine.
    return [dict(batch_id=row["batch_id"], leaf_index=i, leaf_hash=leaves[i].hex(),
                 log_id=uid if reference else UUID(ref), subject_pseudo=subjects[ids[block]],
                 content_masked="[MASQUÉ]", event_ts=ts, status=status, source_type=source, event_type=kind,
                 archive_ref=ref, leaves=leaves, pseudonymous_id=not reference)
            for i, ref, ts, source, _, status, kind, block in choices[offset:offset+limit]]


async def proofs(state, conn, rows, clear, q):
    batches = list({r["batch_id"] for r in rows})
    async with conn.cursor(row_factory=dict_row) as cursor:
        await cursor.execute("SELECT * FROM custody WHERE batch_id=ANY(%s)", (batches,))
        custody = {r["batch_id"]: r for r in await cursor.fetchall()}
    subjects = list({r["subject_pseudo"] for r in rows})
    if clear:
        keys = await key_store._load(conn, subjects)
        erased = {p for p, k in keys.items() if k.dek is None}
    else:
        cursor = await conn.execute("SELECT subject_pseudo FROM subject_keys WHERE wrapped_key IS NULL"
                                    " AND subject_pseudo=ANY(%s)", (subjects,))
        erased = {p for p, in await cursor.fetchall()}
    cursor = await conn.execute("SELECT batch_id,leaf_hash FROM events WHERE batch_id=ANY(%s) ORDER BY batch_id,leaf_index",
                                (batches,))
    leaves = {bid: [] for bid in batches}
    for bid, digest in await cursor.fetchall():
        leaves[bid].append(bytes.fromhex(digest))
    for event in rows:
        if "leaves" in event:
            leaves[event["batch_id"]] = event["leaves"]
    valid = await integrity.verify_chain(conn)
    private = {}
    if clear:
        async def fetch(bid):
            private[bid] = await asyncio.to_thread(archive, state, custody[bid], "")
        await asyncio.gather(*(fetch(bid) for bid in batches))
    output = []
    for event in rows:
        bid, index, subject = event["batch_id"], event["leaf_index"], event["subject_pseudo"]
        row = custody[bid]
        deleted = subject in erased
        siblings = hklib.merkle_proof(leaves[bid], index)
        root, leaf = row["merkle_root"], event["leaf_hash"]
        verified = hklib.verify_merkle_proof(leaf, siblings, root)
        signature = signature_valid(row)
        content = ERASED_TEXT if deleted else event["content_masked"]
        if clear and not deleted:
            if not (valid and verified and signature):
                raise ValueError("Preuve non vérifiée")
            obj = private[bid]
            item = obj["events"][index]
            if item[1] != event.get("archive_ref", log_ref(str(event["log_id"]))):
                raise ValueError("Référence incohérente")
            block = obj["blocks"][item[-1]]
            decoded = subject_crypto.decrypt_block(keys[subject], bid, block)
            entry = next(x for x in decoded if x[0] == index)
            if log_ref(entry[1]) != item[1]:
                raise ValueError("Identifiant incohérent")
            event.update(log_id=entry[1], pseudonymous_id=False)
            content = json.dumps(dict(zip(("log_id", "src_ip", "dst_ip", "subject_id", "actor", "action", "free_text"),
                                          entry[1:], strict=True)), ensure_ascii=False)
        output.append({
            "query": q, "log": {"log_id": str(event["log_id"]), "content": content or "", "timestamp": event["event_ts"],
                                "pseudonymous_id": event.get("pseudonymous_id", False),
                                "status": event["status"], "source_type": event["source_type"],
                                "event_type": event["event_type"], "masked": deleted or not clear},
            "merkle_proof": {"leaf_hash": leaf, "siblings": siblings, "root": root, "valid": verified},
            "custody": {"batch_id": str(bid), "source_module": row["source_module"], "received_at": row["received_at"],
                        "storage_nodes": sorted(row["storage"]), "chain_valid": valid, "signature_valid": signature,
                        "integrity_status": "erased" if deleted else row["integrity_status"]}})
    return output


@router.get("/forensics/search")
async def search(request: Request, response: Response):
    response.headers.update(EXPIRE)
    params = request.query_params
    case = request.headers.get("x-hk-case-id", "").strip()
    reason = request.headers.get("x-hk-reason", "").strip()
    clear = any(name in request.headers for name in ("x-hk-approval-a", "x-hk-approval-b"))
    try:
        page = int(params.get("page", "1"))
        limit = int(params.get("limit", "10" if clear else "100"))
    except ValueError:
        page, limit = 0, 0
    failure = check_request(request, case, reason, clear, page, limit)
    if failure:
        return await deny(request, failure)
    q = params.get("q", "").strip()
    state = request.app.state
    action = "export" if params.get("export") else ("decrypt" if clear else "forensic_search")
    error = None
    data = []
    async with state.db.connection() as conn:
        await db.lock_erase(conn, shared=True)
        try:
            async with conn.transaction(), asyncio.timeout(1.75):
                offset = (page-1)*limit
                rows = await find(conn, q, offset, limit) if len(q) <= 64 else []
                if not rows and len(q) <= 64:
                    rows = await archived_rows(state, conn, q, params.get("batch_id"), offset, limit)
                if rows:
                    data = await proofs(state, conn, rows, clear, q)
                else:
                    error = 404
        except (ValueError, KeyError, IndexError, TimeoutError, InvalidTag):
            error = 503
        await db.lock_audit(conn)
        counts = await conn.execute(
            "SELECT coalesce(sum((details->>'count')::int),0),"
            " coalesce(sum((details->>'count')::int) FILTER (WHERE case_id=%s),0)"
            " FROM audit_log WHERE at>=now()-interval '10 minutes' AND result='allowed'", (pseudo(case),))
        total, dossier = await counts.fetchone()
        if total + len(data) > 3000 or dossier + len(data) > 1000:
            error, data = 429, []
        result = "denied" if error in (429, 503) else "allowed"
        await log_access(conn, request, action, result, {"query": pseudo(q), "count": len(data), "clear": clear,
                                                        "status": error or 200})
    metrics.audit_entries.labels(action=action, result=result).inc()
    metrics.forensic_access.labels(result=result).inc()
    if error == 429:
        metrics.forensic_denials.labels(reason="export").inc()
    if error:
        return JSONResponse({"detail": "Aucun résultat" if error == 404 else "Accès indisponible"},
                            status_code=error, headers=EXPIRE)
    return {**data[0], "results": data, "page": page, "limit": limit}
