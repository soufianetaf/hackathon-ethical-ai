"""Contrôles 3 à 6 d'un lot, exécutés dans un processus de calcul : ni base, ni réseau, ni journal.

Le corps est relu ici plutôt que transmis déjà décodé : la conception préfère une deuxième lecture
du JSON à la copie de 500 dictionnaires d'un processus à l'autre.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import timedelta

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import hklib
from .envelope import load_json, parse_date
from .models import BatchContext, Envelope, Prepared, Rejected

MAX_CLOCK_SKEW = timedelta(seconds=120)


def process(body: bytes, envelope: Envelope, ctx: BatchContext, pow_required: int) -> Prepared | Rejected:
    """Le corps a déjà passé les contrôles 1 (structure) et 2 (preuve de travail) dans le récepteur."""
    batch = load_json(body)

    # 3. Hash. Le tableau canonique est la suite des événements canoniques séparés par des virgules :
    #    une seule sérialisation sert au hash du lot, à la signature et aux feuilles de Merkle.
    events = [hklib.canonical_json(event) for event in batch["logs"]]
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
    #
    # POINT D'EXTENSION, parties 3a et 3b : ici, et pas avant, masquer les secrets de batch["logs"],
    # pseudonymiser, chiffrer par sujet, puis construire l'objet archivé, le manifeste et les lignes
    # `events`, et les ajouter à Prepared. Tant que ce nettoyage n'existe pas, le contenu du lot
    # s'arrête ici : il n'est ni renvoyé, ni stocké, ni journalisé.
    return Prepared(
        envelope=envelope,
        key_fingerprint=fingerprint,
        public_key=base64.b64decode(batch["public_key"]),
        signature=signature,
        merkle_root=hklib.merkle_root([hashlib.sha256(event).digest() for event in events]),
        received_at=ctx.received_at,
        pow_required=pow_required,
    )
