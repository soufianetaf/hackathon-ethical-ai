"""Tests boîte noire de POST /ingest/batch, contre la pile Docker démarrée.

    HK_E2E=1 python -B -m pytest api/tests/e2e                 tout, y compris la bascule de difficulté
    HK_E2E=1 python -B -m pytest api/tests/e2e -m "not lent"   sans le pic de charge

Ajouter « and not partie3 » tant que les lignes de la table events ne sont pas écrites.
Sans HK_E2E=1, seuls les tests hors ligne de la fabrique s'exécutent. Les comptages sont exacts :
aucun autre client ne doit envoyer de lots pendant l'exécution. Chaque exécution ajoute des lots valides
aux archives verrouillées ; `docker compose down -v` remet la pile à zéro.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytest.register_assert_rewrite("pile")

import fabrique  # noqa: E402
from pile import Pile, lire_env  # noqa: E402

ICI = Path(__file__).resolve().parent


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "hors_ligne: n'utilise ni l'API ni Docker, s'exécute toujours")
    config.addinivalue_line("markers", "lent: pic de charge de plusieurs secondes")
    config.addinivalue_line("markers", "partie3: exige le rangement des événements, demandé par la partie 3 du sujet")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("HK_E2E") == "1":
        return
    motif = pytest.mark.skip(reason="test de bout en bout : démarrer la pile puis définir HK_E2E=1")
    for item in items:
        if ICI in item.path.parents and item.get_closest_marker("hors_ligne") is None:
            item.add_marker(motif)


@pytest.fixture(scope="session")
def pile() -> Pile:
    dev = fabrique.hklib.key_fingerprint(fabrique.cle_publique_b64(fabrique.CLE_DEV))
    if lire_env("HK_GENERATOR_KEY_FINGERPRINT") != dev:
        pytest.exit("la pile n'est pas configurée avec la clé DEV du kit : impossible de signer un lot valide", 3)
    acces = Pile()
    fabrique.regler_horloge(acces.decalage_horloge())
    return acces


@pytest.fixture(scope="module")
def lot_accepte(pile: Pile) -> dict:
    lot = fabrique.fabriquer()
    pile.exiger_accepte(lot)
    return lot
