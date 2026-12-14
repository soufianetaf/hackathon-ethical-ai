"""Lecture du corps HTTP et contrôle 1 : la structure, selon batch.schema.json et event.schema.json.

Règle de ce module : quelle que soit l'entrée, on rend une Envelope ou on lève EnvelopeError (422).
Le contrôle est écrit à la main, sans bibliothèque : il est rapide et chaque ligne se lit dans le schéma.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime
from typing import Any
from uuid import UUID

from starlette.requests import Request

from .hklib import canonical_json
from .models import Envelope

MAX_BODY_BYTES = 16 * 1024 * 1024
READ_TIMEOUT_SECONDS = 10
MAX_EVENTS = 500
MAX_NONCE = 2**63 - 1  # la colonne pow_nonce est un bigint

_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_DATE_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})")
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_HASH = re.compile(r"[0-9a-f]{64}")

# Textes sans format particulier : champ -> (longueur minimale, longueur maximale).
_EVENT_TEXTS = {
    "source_node": (1, 64), "src_ip": (2, 45), "dst_ip": (2, 45), "subject_id": (1, 128),
    "actor": (1, 128), "action": (1, 512), "free_text": (0, 4096),
}
_SOURCE_TYPES = {"http", "ssh", "db"}
_EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}
_EVENT_FIELDS = {"log_id", "timestamp", "source_type", "status", "event_type", *_EVENT_TEXTS}
EVENT_ORDER = tuple(sorted(_EVENT_FIELDS))
_BATCH_FIELDS = {
    "batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
    "pow_challenge", "pow_nonce", "pow_difficulty", "logs",
}


class EnvelopeError(Exception):
    """Lot mal formé. Ne transporte que les trois faits permis dans `rejections`, jamais le contenu."""

    def __init__(self, batch_id: UUID | None = None, source_module: str = "", events: int = 0) -> None:
        super().__init__()
        self.batch_id = batch_id
        self.source_module = source_module
        self.events = events


# --- corps HTTP ---------------------------------------------------------------

async def read_body(request: Request, limit: int = MAX_BODY_BYTES) -> bytes:
    """Lit tout le corps. Au-delà de `limit`, continue de lire sans rien garder.

    Répondre avant la fin de l'envoi couperait la connexion : le client ne verrait pas notre 422.
    """
    chunks: list[bytes] = []
    size = 0
    try:
        async with asyncio.timeout(READ_TIMEOUT_SECONDS):
            async for chunk in request.stream():
                size += len(chunk)
                if size <= limit:
                    chunks.append(chunk)
                else:
                    chunks.clear()
    except TimeoutError:
        raise EnvelopeError() from None
    if size > limit:
        raise EnvelopeError()
    return b"".join(chunks)


# --- JSON ---------------------------------------------------------------------

def _refuse_constant(name: str) -> None:
    raise ValueError("NaN et Infinity ne sont pas du JSON")


def load_json(body: bytes) -> Any:
    """Décode en UTF-8 strict. Lève ValueError ou RecursionError si le texte n'est pas du JSON sûr."""
    # json.loads(bytes) accepterait aussi l'UTF-16 et les surrogates : on décode donc nous-mêmes.
    data = json.loads(body.decode("utf-8"), parse_constant=_refuse_constant)
    if b"\\ud" in body or b"\\uD" in body:
        # Un surrogate isolé passe dans json.loads mais n'existe pas en UTF-8 : essayer d'encoder le révèle.
        canonical_json(data)
    return data


# --- contrôle des champs ------------------------------------------------------

def _is_text(value: Any, shortest: int, longest: int) -> bool:
    return type(value) is str and shortest <= len(value) <= longest


def _is_integer(value: Any, lowest: int, highest: int) -> bool:
    # `type(...) is int` et pas isinstance : en Python, True est aussi un int.
    return type(value) is int and lowest <= value <= highest


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def parse_date(value: str) -> datetime:
    """Date RFC 3339 -> datetime avec fuseau. Lève ValueError si elle n'existe pas (30 février)."""
    return datetime.fromisoformat(value.upper())


def _is_date_time(value: Any) -> bool:
    if not _matches(_DATE_TIME, value):
        return False
    try:
        parse_date(value)
        return True
    except ValueError:
        return False


def _is_event(event: Any) -> bool:
    return (
        type(event) is dict
        and event.keys() == _EVENT_FIELDS  # ni champ manquant, ni champ en trop
        and _matches(_UUID, event["log_id"])
        and _is_date_time(event["timestamp"])
        and type(event["source_type"]) is str and event["source_type"] in _SOURCE_TYPES
        and type(event["event_type"]) is str and event["event_type"] in _EVENT_TYPES
        and _is_integer(event["status"], 0, 599)
        and _is_text(event["source_node"], 1, 64)
        and _is_text(event["src_ip"], 2, 45) and _is_text(event["dst_ip"], 2, 45)
        and _is_text(event["subject_id"], 1, 128) and _is_text(event["actor"], 1, 128)
        and _is_text(event["action"], 1, 512) and _is_text(event["free_text"], 0, 4096)
    )


def _is_source_module(value: Any) -> bool:
    # PostgreSQL refuse le caractère nul dans un texte, et ce champ est stocké tel quel.
    return _is_text(value, 1, 64) and "\0" not in value


def _is_batch(data: Any) -> bool:
    return (
        type(data) is dict
        and data.keys() == _BATCH_FIELDS
        and _matches(_UUID, data["batch_id"])
        and _is_date_time(data["created_at"])
        and _is_source_module(data["source_module"])
        and _is_text(data["public_key"], 80, 1024) and _matches(_BASE64, data["public_key"])
        and _matches(_HASH, data["payload_hash"])
        and _is_text(data["signature"], 80, 256) and _matches(_BASE64, data["signature"])
        and _is_text(data["pow_challenge"], 8, 128)
        and _is_integer(data["pow_nonce"], 0, MAX_NONCE)
        and _is_integer(data["pow_difficulty"], 6, 8) and data["pow_difficulty"] != 7
        and type(data["logs"]) is list and 1 <= len(data["logs"]) <= MAX_EVENTS
        and all(map(_is_event, data["logs"]))
    )


def _describe(data: Any) -> EnvelopeError:
    """Relève dans un lot mal formé ce qui est sûr : un vrai UUID, un nom de module valide, un nombre."""
    if type(data) is not dict:
        return EnvelopeError()
    batch_id, module, logs = data.get("batch_id"), data.get("source_module"), data.get("logs")
    return EnvelopeError(
        batch_id=UUID(batch_id) if _matches(_UUID, batch_id) else None,
        source_module=module if _is_source_module(module) else "",
        events=min(len(logs), MAX_EVENTS) if type(logs) is list else 0,
    )


def parse_and_check(body: bytes) -> Envelope:
    """Contrôle 1 : rend l'enveloppe d'un lot bien formé, ou lève EnvelopeError."""
    try:
        data = load_json(body)
    except (ValueError, RecursionError):
        # `from None` : l'exception d'origine contient le corps reçu, elle ne doit jamais être affichée.
        raise EnvelopeError() from None
    if not _is_batch(data):
        raise _describe(data)
    return Envelope(
        batch_id_raw=data["batch_id"], batch_id=UUID(data["batch_id"]), created_at=data["created_at"],
        source_module=data["source_module"], payload_hash=data["payload_hash"],
        pow_challenge=data["pow_challenge"], pow_nonce=data["pow_nonce"], pow_difficulty=data["pow_difficulty"],
        event_count=len(data["logs"]), subject_ids=frozenset(event["subject_id"] for event in data["logs"]),
    )
