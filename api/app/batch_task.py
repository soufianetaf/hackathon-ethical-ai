"""Contrôles 3 à 6 d'un lot puis nettoyage, dans un processus de calcul : ni base, ni réseau, ni journal.

Le corps est relu ici plutôt que transmis déjà décodé : la conception préfère une deuxième lecture
du JSON à la copie de 500 dictionnaires d'un processus à l'autre.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import NamedTuple
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic_core import to_json

from . import archive_format, hklib
from .cpu_pool import quiet_gc
from .envelope import EVENT_ORDER, load_json, parse_date
from .models import BatchContext, Envelope, Prepared, Rejected, SubjectKey
from .pseudonyms import log_ref, pseudo
from .redaction import mask_addresses, mask_identifiers, mentions_identifier, redact
from .subject_crypto import encrypt_block, new_dek

MAX_CLOCK_SKEW = timedelta(seconds=120)

# Ordre des colonnes de Prepared.rows_copy : COPY events (...) FROM STDIN.
EVENT_COLUMNS = ("received_at", "batch_id", "log_id", "event_ts", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
                 "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content_masked", "leaf_index", "leaf_hash")
ERASED_TEXT = "[EFFACÉ]"
NULL = "\\N"  # écriture de NULL dans le format texte de COPY

_IP_CHARACTERS = re.compile(r"[0-9a-fA-F.:]+")
_COPY_ESCAPES = str.maketrans({"\\": "\\\\", "\t": "\\t", "\n": "\\n", "\r": "\\r", "\0": "\ufffd"})  # PostgreSQL refuse \0


class CleaningError(Exception):
    """Ne porte que le TYPE de l'erreur : le message d'origine peut contenir un morceau du lot."""


class CleanText(NamedTuple):
    archive: str              # secrets masqués
    hot: str                  # idem, sans IP ni e-mail
    copy: str                 # `hot`, échappé pour COPY
    secrets: dict[str, int]


def _event_time(text: str) -> str:
    """PostgreSQL refuse certaines dates RFC 3339 valides (fuseau de +23:59) : on les écrit en UTC."""
    if text[-1] == "Z" and len(text) <= 30:
        return text
    value = parse_date(text)
    try:
        return value.astimezone(timezone.utc).isoformat()
    except OverflowError:  # an 1 ou an 9999, hors du calendrier une fois converti
        return value.replace(tzinfo=timezone.utc).isoformat()


def _clean(events: list[dict], leaves: list[bytes], batch_id: UUID, ctx: BatchContext) -> dict:
    """Le lot nettoyé, en trois morceaux sérialisés, prêts à être rangés par la partie 3b.

    rows_copy      : une ligne par événement, colonnes EVENT_COLUMNS, format texte de COPY (UTF-8).
    archive_events : JSON [[i, log_ref, timestamp, source_type, source_node, status, event_type, n° de bloc], ...]
    archive_blocks : JSON [[key_id, nonce, texte chiffré], ...] ; une fois déchiffré, un bloc contient
                     [[i, log_id, src_ip, dst_ip, subject_id, actor, action, free_text], ...], secrets masqués.
    """
    redactions: dict[str, int] = {}
    already_seen: dict[str, CleanText] = {}  # les mêmes textes reviennent souvent : chacun n'est analysé qu'une fois

    def clean(text: str) -> CleanText:
        result = already_seen.get(text)
        if result is None:
            masked, secrets = redact(text)
            hot = mask_addresses(masked)
            result = already_seen[text] = CleanText(masked, hot, hot.translate(_COPY_ESCAPES), secrets)
        if result.secrets:  # mais ses secrets comptent à chaque apparition
            for kind, number in result.secrets.items():
                redactions[kind] = redactions.get(kind, 0) + number
        return result

    def clean_ip(text: str) -> str:
        return text if _IP_CHARACTERS.fullmatch(text) else clean(text).archive  # le schéma accepte tout texte

    prefix = f"{ctx.received_at.isoformat()}\t{batch_id}\t"
    rows, archive_events = [], []
    blocks: dict[str, list[list]] = {}      # pseudonyme du sujet -> ses événements
    block_numbers: dict[str, int] = {}
    for index, (event, leaf) in enumerate(zip(events, leaves, strict=True)):
        subject = pseudo(event["subject_id"])
        if subject not in blocks:
            block_numbers[subject], blocks[subject] = len(blocks), []
        action, text, node = clean(event["action"]), clean(event["free_text"]), clean(event["source_node"])
        blocks[subject].append([index, event["log_id"], clean_ip(event["src_ip"]), clean_ip(event["dst_ip"]),
                                clean(event["subject_id"]).archive, clean(event["actor"]).archive, action.archive, text.archive])

        action_copy, text_copy, node_hot, node_copy = action.copy, text.copy, node.hot, node.copy
        if mentions_identifier(f"{action.hot}\n{text.hot}\n{node_hot}", event):  # rare : une personne citée dans son texte
            action_copy = mask_identifiers(action.hot, event).translate(_COPY_ESCAPES)
            text_copy = mask_identifiers(text.hot, event).translate(_COPY_ESCAPES)
            node_hot = mask_identifiers(node_hot, event)
            node_copy = node_hot.translate(_COPY_ESCAPES)
        if ctx.subject_keys[subject].dek is None:  # personne effacée : l'événement reste, sans donnée personnelle
            source = destination = actor = action_copy = NULL
            text_copy = ERASED_TEXT
        else:
            source, destination, actor = pseudo(event["src_ip"]), pseudo(event["dst_ip"]), pseudo(event["actor"])

        # source_node est en clair dans la base ET dans l'archive : ni secret, ni identifiant.
        archive_events.append([index, log_ref(event["log_id"]), event["timestamp"], event["source_type"], node_hot,
                               event["status"], event["event_type"], block_numbers[subject]])
        rows.append(f"{prefix}{event['log_id']}\t{_event_time(event['timestamp'])}\t{event['source_type']}\t{node_copy}"
                    f"\t{source}\t{destination}\t{subject}\t{actor}\t{action_copy}\t{event['status']}"
                    f"\t{event['event_type']}\t{text_copy}\t{index}\t{leaf.hex()}\n")

    encrypted = [encrypt_block(ctx.subject_keys[subject], batch_id, items) for subject, items in blocks.items()]
    return {"redactions": redactions, "rows_copy": "".join(rows).encode("utf-8"),
            "archive_events": to_json(archive_events), "archive_blocks": to_json(encrypted)}


def warm_up() -> None:
    """Charge ce module et nettoie quelques lots inventés : Python est plus lent lors des premiers passages.

    L'attente occupe ce processus, pour que le deuxième appel aille dans l'autre.
    """
    key = SubjectKey(pseudo("prechauffage"), uuid4(), new_dek())
    ctx = BatchContext(datetime.now(timezone.utc), "", {key.pseudo: key})
    for turn in range(10):
        events = [{"log_id": str(uuid4()), "timestamp": "2026-01-01T00:00:00Z", "source_type": "http", "source_node": "node",
                   "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "subject_id": "prechauffage", "actor": "acteur",
                   "action": f"GET /page/{index}", "status": 200, "event_type": "normal",
                   "free_text": f"requête {turn} {index}, password=exemple"} for index in range(200)]
        _clean(events, [hashlib.sha256(encode_event(event)).digest() for event in events], uuid4(), ctx)
    quiet_gc()
    time.sleep(0.5)


def encode_event(event: dict) -> bytes:
    """Après validation stricte, les champs sont fixes et les valeurs sont des textes ou des entiers."""
    return to_json({k: event[k] for k in EVENT_ORDER})


def process(body: bytes, envelope: Envelope, ctx: BatchContext, pow_required: int) -> Prepared | Rejected:
    """Le corps a déjà passé les contrôles 1 (structure) et 2 (preuve de travail) dans le récepteur."""
    batch = load_json(body)

    # 3. Hash. Le tableau canonique est la suite des événements canoniques séparés par des virgules :
    #    une seule sérialisation sert au hash du lot, à la signature et aux feuilles de Merkle.
    events = [encode_event(event) for event in batch["logs"]]
    signed_bytes = b"[" + b",".join(events) + b"]"
    if hklib.sha256_hex(signed_bytes) != envelope.payload_hash:
        return Rejected("hash")

    # 4. Clé. Celle de l'enveloppe n'a aucune autorité : seule compte l'empreinte configurée.
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
        if fingerprint != ctx.trusted_fingerprint:
            return Rejected("key")
        public_key = hklib.load_public_key(batch["public_key"])
    except (ValueError, UnsupportedAlgorithm):
        return Rejected("key")

    # 5. Signature, sur les octets canoniques du tableau `logs`.
    try:
        signature = base64.b64decode(batch["signature"], validate=True)
        public_key.verify(signature, signed_bytes, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return Rejected("signature")

    # 6. Fraîcheur, par rapport à la fin de la RÉCEPTION : notre propre attente ne pénalise pas le client.
    if abs(ctx.received_at - parse_date(envelope.created_at)) > MAX_CLOCK_SKEW:
        return Rejected("clock")

    # Le lot est authentique ; il reste le contrôle 7 (rejeu), fait dans la transaction de custody.
    # Les feuilles de Merkle portent sur le lot REÇU ; le nettoyage vient après et ne les change pas.
    leaves = [hashlib.sha256(event).digest() for event in events]
    try:
        cleaned = _clean(batch["logs"], leaves, envelope.batch_id, ctx)
    except Exception as error:  # noqa: BLE001
        raise CleaningError(type(error).__name__) from None
    root = hklib.merkle_root(leaves)
    archive = archive_format.build(envelope, ctx.received_at, cleaned, leaves, root, fingerprint,
                                   batch["public_key"], batch["signature"])
    return Prepared(
        envelope=replace(envelope, subject_ids=frozenset()),  # plus aucun identifiant en clair à partir d'ici
        key_fingerprint=fingerprint,
        public_key=base64.b64decode(batch["public_key"]),
        signature=signature,
        merkle_root=root,
        received_at=ctx.received_at,
        pow_required=pow_required,
        rows_copy=cleaned["rows_copy"],
        redactions=cleaned["redactions"],
        **archive,
    )
