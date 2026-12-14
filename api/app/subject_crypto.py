"""Chiffrement par personne : chaque sujet a sa clé (DEK), elle-même chiffrée par la clé de protection (KEK).

Détruire la DEK d'un sujet rend illisibles tous ses blocs, y compris dans les archives verrouillées.
AES-256-GCM chiffre ET détecte toute modification. Les « données associées » ne sont pas secrètes : elles
attachent un texte chiffré à son contexte, donc un bloc ou une clé déplacés ailleurs ne se déchiffrent plus.
"""

from __future__ import annotations

import base64
import json
import os
from functools import cache
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .hklib import canonical_json
from .models import SubjectKey
from .settings import Settings

KEY_BYTES = 32
NONCE_BYTES = 12
VERSION = b"\x01"  # permettra de reconnaître les anciennes enveloppes si le format change


def new_dek() -> bytes:
    return os.urandom(KEY_BYTES)


@cache
def _kek() -> AESGCM:
    master_key = Settings().master_key
    if not master_key:  # une clé vide serait connue de tous
        raise RuntimeError("HK_MASTER_KEY est vide")
    derived = HKDF(algorithm=SHA256(), length=KEY_BYTES, salt=None, info=b"hk2026/kek/v1").derive(master_key.encode("utf-8"))
    return AESGCM(derived)


def wrap(key: SubjectKey) -> bytes:
    """Enveloppe de la clé du sujet, seule forme écrite en base : version (1) + nonce (12) + clé chiffrée (48)."""
    nonce = os.urandom(NONCE_BYTES)  # tiré à chaque appel : un nonce réutilisé casserait AES-GCM
    return VERSION + nonce + _kek().encrypt(nonce, key.dek, f"{key.pseudo}|{key.key_id}".encode())


def unwrap(pseudo: str, key_id: UUID, wrapped: bytes) -> SubjectKey:
    """Lève InvalidTag si l'enveloppe est abîmée, vient d'un autre sujet ou d'une autre HK_MASTER_KEY."""
    if wrapped[:1] != VERSION:
        raise ValueError("version d'enveloppe inconnue")
    nonce, encrypted = wrapped[1:1 + NONCE_BYTES], wrapped[1 + NONCE_BYTES:]
    return SubjectKey(pseudo, key_id, _kek().decrypt(nonce, encrypted, f"{pseudo}|{key_id}".encode()))


def encrypt_block(key: SubjectKey, batch_id: UUID, items: list) -> list:
    """Bloc d'un sujet dans un lot : [key_id, nonce, texte chiffré]. Sujet effacé : [key_id, None, None], rien à relire."""
    key_id = str(key.key_id)
    if key.dek is None:
        return [key_id, None, None]
    nonce = os.urandom(NONCE_BYTES)
    encrypted = AESGCM(key.dek).encrypt(nonce, canonical_json(items), f"{batch_id}|{key_id}".encode())
    return [key_id, base64.b64encode(nonce).decode(), base64.b64encode(encrypted).decode()]


def decrypt_block(key: SubjectKey, batch_id: UUID, block: list) -> list:
    """Inverse de encrypt_block. Lève ValueError si le sujet est effacé, InvalidTag si le bloc ne vient pas d'ici."""
    key_id, nonce, encrypted = block
    if key.dek is None or encrypted is None:
        raise ValueError("sujet effacé : contenu définitivement illisible")
    clear = AESGCM(key.dek).decrypt(base64.b64decode(nonce), base64.b64decode(encrypted), f"{batch_id}|{key_id}".encode())
    return json.loads(clear)
