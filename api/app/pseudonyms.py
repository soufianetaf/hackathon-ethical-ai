"""Pseudonymes : HMAC avec HK_HMAC_KEY. Sans cette clé, personne ne peut essayer toutes les IP pour les retrouver."""

from __future__ import annotations

import hmac
from functools import cache, lru_cache

from .hklib import pseudonym
from .settings import Settings

CACHE_SIZE = 20_000


@cache
def _hmac_key() -> str:
    key = Settings().hmac_key
    if not key:  # un HMAC avec une clé vide serait aussi devinable qu'un simple SHA-256
        raise RuntimeError("HK_HMAC_KEY est vide")
    return key


@lru_cache(CACHE_SIZE)
def pseudo(value: str) -> str:
    """16 hexadécimaux, sans préfixe : le jury refait ce calcul. Les mêmes IP et sujets reviennent à chaque lot,
    d'où la mémoire : elle est bornée, disparaît avec le processus et n'est jamais écrite."""
    return pseudonym(_hmac_key(), value)


def log_ref(log_id: str) -> str:
    """Référence d'un événement dans l'archive, où son log_id est chiffré. Un log_id est unique : pas de mémoire ici."""
    # Même calcul que hklib.pseudonym, par la fonction directe : 500 par lot, c'est ici que le temps se gagne.
    return hmac.digest(_hmac_key().encode("utf-8"), b"log_ref|" + log_id.lower().encode("utf-8"), "sha256").hex()[:32]
