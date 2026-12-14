"""Clés des sujets : mémoire bornée dans le récepteur, vérité dans la table subject_keys.

Un sujet inconnu reçoit une clé « candidate », en mémoire seulement. Elle n'est écrite que dans la transaction
qui accepte le lot (`confirm`) : un lot refusé ne laisse donc aucune ligne.
"""

from __future__ import annotations

from collections.abc import Iterable
from uuid import uuid4

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from .db import run_with_retry
from .models import SubjectKey
from .subject_crypto import new_dek, unwrap, wrap

CACHE_SIZE = 20_000


class KeyStore:
    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._cache: dict[str, SubjectKey] = {}  # un dict garde l'ordre d'insertion : le premier est le plus ancien
        self._invalidations = 0

    async def for_subjects(self, pseudos: Iterable[str]) -> dict[str, SubjectKey]:
        """Une clé par sujet : celle de la mémoire, sinon celle de la base, sinon une nouvelle candidate."""
        wanted = set(pseudos)
        keys = {pseudo: self._cache[pseudo] for pseudo in wanted if pseudo in self._cache}
        missing = list(wanted - keys.keys())
        if missing:
            before = self._invalidations
            stored = await run_with_retry(self._pool, lambda conn: _load(conn, missing))
            for pseudo in missing:
                # Un lot parallèle a pu créer la candidate pendant notre lecture : on prend la même que lui.
                keys[pseudo] = self._cache.get(pseudo) or stored.get(pseudo) or SubjectKey(pseudo, uuid4(), new_dek())
            if before != self._invalidations:
                return keys  # un effacement a eu lieu entre-temps : ne pas garder en mémoire une clé détruite
        for pseudo, key in keys.items():  # remis à la fin de la file : utilisé à l'instant
            self._cache.pop(pseudo, None)
            self._cache[pseudo] = key
        while len(self._cache) > CACHE_SIZE:
            del self._cache[next(iter(self._cache))]
        return keys

    def invalidate(self, pseudos: Iterable[str]) -> None:
        """À appeler après un effacement ou un StaleKeys : la prochaine lecture repartira de la base."""
        self._invalidations += 1
        for pseudo in pseudos:
            self._cache.pop(pseudo, None)


async def _load(conn: AsyncConnection, pseudos: list[str]) -> dict[str, SubjectKey]:
    cursor = await conn.execute(
        "SELECT subject_pseudo, key_id, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)", (pseudos,))
    return {pseudo: SubjectKey(pseudo, key_id, None) if wrapped is None else unwrap(pseudo, key_id, wrapped)
            for pseudo, key_id, wrapped in await cursor.fetchall()}


async def read_versions(conn: AsyncConnection, pseudos: list[str]):
    return await conn.execute(
        "SELECT subject_pseudo, key_id, wrapped_key IS NULL FROM subject_keys WHERE subject_pseudo = ANY(%s)",
        (pseudos,))


async def confirm(conn: AsyncConnection, keys: list[SubjectKey], stored: dict | None = None) -> frozenset[str]:
    """Vérifie que les clés utilisées par un lot sont encore celles de la base, et écrit les nouvelles.

    À appeler dans la transaction d'acceptation, sous les verrous `chain` puis `erase` partagé. Rend les sujets
    périmés (clé détruite, ou créée entre-temps par un autre) ; dans ce cas, rien n'est écrit.
    """
    if stored is None:
        cursor = await read_versions(conn, [key.pseudo for key in keys])
        stored = {pseudo: (key_id, erased) for pseudo, key_id, erased in await cursor.fetchall()}
    new = [key for key in keys if key.pseudo not in stored]
    stale = {key.pseudo for key in keys if key.pseudo in stored and stored[key.pseudo] != (key.key_id, key.dek is None)}
    stale |= {key.pseudo for key in new if key.dek is None}  # effacé mais absent de la base : incohérent, on relit
    if new and not stale:
        await conn.execute(
            "INSERT INTO subject_keys (subject_pseudo, key_id, wrapped_key)"
            " SELECT * FROM unnest(%s::text[], %s::uuid[], %s::bytea[])",
            ([key.pseudo for key in new], [key.key_id for key in new], [wrap(key) for key in new]))
        # La transaction verra les nouvelles clés lors du contrôle du lot suivant.
        stored.update({key.pseudo: (key.key_id, False) for key in new})
    return frozenset(stale)
