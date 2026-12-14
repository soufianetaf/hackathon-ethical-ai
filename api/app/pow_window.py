"""Fenêtre glissante de 1 000 ms qui fixe la difficulté de la preuve de travail."""

from __future__ import annotations

from collections import deque

WINDOW_SECONDS = 1.0
THRESHOLD_EVENTS = 20_000
NORMAL_BITS = 6
PEAK_BITS = 8


class PowWindow:
    """File de couples (instant, événements) et leur somme. `now` vient d'une horloge monotone, en secondes."""

    def __init__(self) -> None:
        self._arrivals: deque[tuple[float, int]] = deque()
        self._total = 0

    def add(self, events: int, now: float) -> tuple[int, int]:
        """Compte le lot courant PUIS choisit la difficulté : le lot qui franchit le seuil doit déjà 8 bits."""
        self._arrivals.append((now, events))
        self._total += events
        return self.refresh(now)

    def refresh(self, now: float) -> tuple[int, int]:
        """Oublie les lots trop vieux et renvoie (événements dans la fenêtre, bits exigés)."""
        while self._arrivals and now - self._arrivals[0][0] >= WINDOW_SECONDS:
            self._total -= self._arrivals.popleft()[1]
        return self._total, NORMAL_BITS if self._total <= THRESHOLD_EVENTS else PEAK_BITS
