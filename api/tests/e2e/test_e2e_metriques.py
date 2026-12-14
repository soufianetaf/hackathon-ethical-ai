"""Variations exactes des métriques de la partie 2, lues sur /metrics."""

import time

import fabrique as f
import pytest
from pile import attendre

COMPTEURS = ("hk_logs_received_total", "hk_logs_accepted_total", "hk_batches_total", "hk_pow_validations_total",
             "hk_rejections_total", "hk_ingestion_seconds_count")


def somme(releve: dict, nom: str, **etiquettes: str) -> float:
    voulues = set(etiquettes.items())
    return sum(valeur for (serie, labels), valeur in releve.items() if serie == nom and voulues <= set(labels))


def variations(pile, lot, code: int | None = None) -> tuple[dict[str, float], dict[tuple, float]]:
    """Envoie le lot ; rend l'écart total de chaque compteur, et celui de chaque série qui a bougé."""
    avant = pile.metriques()
    reponse = pile.envoyer(lot)
    assert reponse.acceptee if code is None else reponse.code == code, f"HTTP {reponse.code}"
    apres = attendre(pile.metriques, lambda m: somme(m, "hk_batches_total") > somme(avant, "hk_batches_total"), 3)
    totaux = {nom: somme(apres, nom) - somme(avant, nom) for nom in COMPTEURS}
    series = {cle: valeur - avant.get(cle, 0) for cle, valeur in apres.items()
              if cle[0] in COMPTEURS and valeur != avant.get(cle, 0)}
    return totaux, series


def seule_serie(series: dict[tuple, float], nom: str) -> tuple:
    """Étiquettes de l'unique série de cette métrique qui a bougé, de 1 exactement."""
    bougees = {labels: ecart for (serie, labels), ecart in series.items() if serie == nom}
    assert list(bougees.values()) == [1], f"{nom} : {bougees}"
    return next(iter(bougees))


@pytest.mark.parametrize("nombre", [1, 37, 500])
def test_lot_accepte(pile, nombre):
    totaux, series = variations(pile, f.fabriquer(nombre=nombre))
    assert totaux == {"hk_logs_received_total": nombre, "hk_logs_accepted_total": nombre, "hk_batches_total": 1,
                      "hk_pow_validations_total": 1, "hk_rejections_total": 0, "hk_ingestion_seconds_count": 1}
    assert seule_serie(series, "hk_batches_total") == (("result", "accepted"),)


@pytest.mark.parametrize("cause", f.ORDRE)
def test_lot_refuse(pile, lot_accepte, cause):
    lot = f.fabriquer(defauts=[cause], nombre=11, batch_id=lot_accepte["batch_id"] if cause == "replay" else None)
    totaux, series = variations(pile, lot, f.CODES[cause])
    assert seule_serie(series, "hk_rejections_total") == (("cause", cause),)
    assert seule_serie(series, "hk_batches_total") == (("result", "rejected"),)
    assert totaux["hk_logs_accepted_total"] == 0
    if cause == "structure":
        # Non tranché par le sujet : un lot mal formé peut compter ou non comme événements reçus.
        assert 0 <= totaux["hk_logs_received_total"] <= 11
        assert totaux["hk_pow_validations_total"] == 0, "la preuve de travail est contrôlée après la structure"
    else:
        assert totaux["hk_logs_received_total"] == 11
        assert totaux["hk_pow_validations_total"] == 1
    # hk_ingestion_seconds va jusqu'à « l'écriture durable » ; le sujet ne dit rien des lots refusés.
    assert totaux["hk_ingestion_seconds_count"] in (0, 1)


def test_resultats_du_controle_de_travail_distincts(pile):
    """Les valeurs de l'étiquette `result` sont libres, mais réussite et échec doivent se distinguer."""
    nom = "hk_pow_validations_total"
    reussite = seule_serie(variations(pile, f.fabriquer())[1], nom)
    reussite_puis_refus = seule_serie(variations(pile, f.fabriquer(defauts=["hash"]), 422)[1], nom)
    echec = seule_serie(variations(pile, f.fabriquer(defauts=["pow"]), 429)[1], nom)
    assert reussite == reussite_puis_refus, "un travail suffisant reste valide même si le lot est refusé ensuite"
    assert reussite != echec


def test_difficulte_et_fenetre_au_calme(pile):
    time.sleep(1.2)  # la fenêtre ne doit plus contenir les lots des tests précédents
    for _ in range(3):
        assert pile.envoyer(f.fabriquer(nombre=500, defauts=["pow"])).code == 429
    releve = pile.metriques()
    assert somme(releve, "hk_pow_difficulty") == 6
    assert 0 <= somme(releve, "hk_pow_window_events") <= 1500


def test_histogramme_coherent(pile, lot_accepte):
    releve = pile.metriques()
    total = somme(releve, "hk_ingestion_seconds_count")
    assert total > 0 and somme(releve, "hk_ingestion_seconds_sum") > 0
    assert somme(releve, "hk_ingestion_seconds_bucket", le="+Inf") == total
