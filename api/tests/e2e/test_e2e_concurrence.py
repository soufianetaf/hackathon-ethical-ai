"""Rejeu simultané et chaîne de garde sous envois parallèles."""

import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import fabrique as f
from pile import attendre


def envoyer_ensemble(pile, corps: list[bytes]) -> list[int]:
    """Un fil par lot, tous relâchés au même instant."""
    depart = threading.Barrier(len(corps))

    def envoyer(octets: bytes) -> int:
        depart.wait(timeout=30)
        return pile.envoyer(octets).code

    with ThreadPoolExecutor(len(corps)) as fils:
        return list(fils.map(envoyer, corps))


def verifier_chaine(maillons: list[dict]) -> None:
    """Recalcule toute la chaîne depuis 64 zéros en suivant previous_hash : ni branche, ni trou, ni maillon orphelin."""
    suivants = {m["previous_hash"]: m for m in maillons}
    assert len(suivants) == len(maillons), "deux maillons ont le même parent : la chaîne a une branche"
    tete, parcourus = f.hklib.GENESIS_HASH, 0
    while tete in suivants and parcourus < len(maillons):
        maillon = suivants[tete]
        # Un batch_id reçu en majuscules peut légitimement entrer tel quel dans le calcul.
        recalcules = {
            f.hklib.custody_hash(tete, identifiant, maillon["payload_hash"], maillon["merkle_root"], maillon["created_at"],
                                 maillon["source_module"], maillon["pow_nonce"], maillon["pow_difficulty"])
            for identifiant in (maillon["batch_id"], maillon["batch_id"].upper())
        }
        assert maillon["current_hash"] in recalcules, f"maillon {maillon['seq']} : current_hash incorrect"
        tete, parcourus = maillon["current_hash"], parcourus + 1
    assert parcourus == len(maillons), f"{len(maillons) - parcourus} maillons ne descendent pas du premier"


def test_meme_lot_envoye_dix_fois_en_parallele(pile):
    lot, avant = f.fabriquer(), pile.etat()
    codes = Counter(envoyer_ensemble(pile, [f.octets(lot)] * 10))
    assert codes[200] + codes[202] == 1 and codes[409] == 9, f"codes reçus : {dict(codes)}"
    apres = attendre(lambda: pile.etat(avant.dernier_rejet), lambda e: e.rejections >= avant.rejections + 9)
    assert apres.custody == avant.custody + 1
    assert [r["cause"] for r in apres.nouveaux_rejets] == ["replay"] * 9
    assert pile.nombre_evenements(lot["batch_id"]) in (0, len(lot["logs"])), "événements enregistrés en double"


def test_meme_lot_sous_deux_ecritures_en_parallele(pile):
    """Minuscules et majuscules mêlées : un seul accepté, les autres en 409 (ou 422 si une écriture est imposée)."""
    lot, avant = f.fabriquer(), pile.etat()
    corps = [f.octets(lot), f.octets(lot | {"batch_id": lot["batch_id"].upper()})] * 5
    codes = Counter(envoyer_ensemble(pile, corps))
    assert codes[200] + codes[202] == 1 and set(codes) <= {200, 202, 409, 422}, f"codes reçus : {dict(codes)}"
    assert pile.etat().custody == avant.custody + 1
    assert pile.nombre_evenements(lot["batch_id"]) in (0, len(lot["logs"])), "événements enregistrés en double"


def test_cent_lots_valides_en_parallele(pile):
    lots = [f.fabriquer(nombre=1 + i % 7) for i in range(100)]
    avant = pile.etat()
    codes = envoyer_ensemble(pile, [f.octets(lot) for lot in lots])
    assert set(codes) <= {200, 202}, f"codes reçus : {dict(Counter(codes))}"
    total = sum(len(lot["logs"]) for lot in lots)
    apres = pile.etat()
    assert (apres.custody, apres.rejections) == (avant.custody + 100, avant.rejections)
    # 0 tant que la partie 3 n'écrit pas la table events ; ensuite, tous, une seule fois chacun.
    assert apres.events - avant.events in (0, total)

    maillons = pile.chaine()
    verifier_chaine(maillons)
    par_lot = {m["batch_id"]: m for m in maillons}
    for lot in lots:
        # Recalcul à partir du corpus envoyé, comme le jury, sans se fier aux colonnes de la base.
        maillon = par_lot[lot["batch_id"]]
        racine = f.hklib.merkle_root(f.hklib.merkle_leaves(lot["logs"]))
        assert maillon["current_hash"] == f.hklib.custody_hash(
            maillon["previous_hash"], lot["batch_id"], lot["payload_hash"], racine, lot["created_at"],
            lot["source_module"], lot["pow_nonce"], lot["pow_difficulty"])
        assert maillon["signature_valid"] is True
        assert maillon["key_fingerprint"] == f.hklib.key_fingerprint(lot["public_key"])


def test_maillon_recalculable_quand_la_difficulte_annoncee_est_8(pile):
    """Le générateur du kit annonce 8 par défaut en charge : le jury, qui part de son corpus, recalcule avec 8."""
    lot = f.fabriquer(difficulte=8)
    maillon = pile.exiger_accepte(lot)
    assert maillon["current_hash"] == f.hklib.custody_hash(
        maillon["previous_hash"], lot["batch_id"], lot["payload_hash"], maillon["merkle_root"], lot["created_at"],
        lot["source_module"], lot["pow_nonce"], 8)


def test_refus_et_acceptations_meles_en_parallele(pile):
    causes = f.ORDRE[:6]
    valides = [f.fabriquer() for _ in range(30)]
    fautifs = [f.fabriquer(defauts=[cause]) for cause in causes for _ in range(5)]
    avant = pile.etat()
    melange = [lot for paire in zip(valides, fautifs) for lot in paire]
    codes = envoyer_ensemble(pile, [f.octets(lot) for lot in melange])
    assert set(codes[::2]) <= {200, 202}, f"lots valides : {dict(Counter(codes[::2]))}"
    assert codes[1::2] == [f.CODES[cause] for cause in causes for _ in range(5)]
    apres = attendre(lambda: pile.etat(avant.dernier_rejet), lambda e: e.rejections >= avant.rejections + len(fautifs))
    assert Counter(r["cause"] for r in apres.nouveaux_rejets) == dict.fromkeys(causes, 5)
    assert apres.custody == avant.custody + len(valides)
    verifier_chaine(pile.chaine())
