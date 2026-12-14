"""Processus de calcul : ils évitent qu'une signature bloque le récepteur (/health, refus, autres lots)."""

from __future__ import annotations

import asyncio
import gc
import multiprocessing
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from typing import TypeVar

T = TypeVar("T")


def quiet_gc() -> None:
    """Espace les passages du ramasse-miettes de Python : chacun suspend le processus, donc les lots en cours.

    Un lot crée des milliers de petits objets, libérés de toute façon dès que plus personne ne les utilise.
    """
    gc.collect()
    gc.freeze()  # ce qui est chargé au démarrage restera : inutile de le réexaminer
    gc.set_threshold(50_000, 20, 20)


class CpuPool:
    def __init__(self, workers: int = 2) -> None:
        self._workers = workers
        self._executor = self._new_executor()

    def _new_executor(self) -> ProcessPoolExecutor:
        # « spawn » : le processus démarre à neuf, sans copier les connexions ni les verrous du récepteur.
        return ProcessPoolExecutor(self._workers, mp_context=multiprocessing.get_context("spawn"))

    async def run(self, fn: Callable[..., T], *args) -> T:
        """Exécute `fn(*args)` dans un processus ; si l'un d'eux est mort, recrée le groupe et réessaie une fois."""
        loop = asyncio.get_running_loop()
        executor = self._executor
        try:
            return await loop.run_in_executor(executor, fn, *args)
        except BrokenProcessPool:
            # Plusieurs lots voient la même panne : seul le premier remplace le groupe cassé.
            if self._executor is executor:
                self._executor = self._new_executor()
                executor.shutdown(wait=False)
            return await loop.run_in_executor(self._executor, fn, *args)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
