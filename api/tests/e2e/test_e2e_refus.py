"""Les 7 contrôles : code, cause, ordre, absence de trace et de fuite."""

import json
import secrets
from datetime import timedelta, timezone
from itertools import combinations
from pathlib import Path

import fabrique as f
import pytest


def avec_defauts(defauts, deja_accepte, **options):
    return f.fabriquer(defauts=defauts, batch_id=deja_accepte["batch_id"] if "replay" in defauts else None, **options)


def exiger_aucune_fuite(pile, reponse, marqueur):
    assert marqueur.encode() not in reponse.corps, "la réponse HTTP répète le contenu du lot"
    # Journaux lus en premier : la recherche SQL contient elle-même le marqueur.
    assert marqueur not in pile.journaux(), "le contenu du lot apparaît dans docker compose logs"
    assert pile.tables_contenant(marqueur) == {}


@pytest.mark.parametrize("cause", f.ORDRE)
def test_refus_sans_trace_ni_fuite(pile, lot_accepte, cause):
    marqueur = f"HKE2E{secrets.token_hex(12)}"
    lot = avec_defauts([cause], lot_accepte, marqueur=marqueur)
    avant = pile.minio_stable()
    reponse = pile.exiger_refus(lot, cause)
    assert pile.minio_stable() == avant, "un objet ou une version est apparu dans MinIO après un refus"
    exiger_aucune_fuite(pile, reponse, marqueur)


@pytest.mark.parametrize("fuite", ["texte_trop_long", "mauvais_type", "champ_en_trop", "nom_de_champ", "json_tronque"])
def test_refus_de_structure_sans_fuite(pile, fuite):
    """Les messages d'erreur des validateurs recopient volontiers la valeur fautive : elle ne doit sortir nulle part."""
    marqueur = f"HKE2E{secrets.token_hex(12)}"
    logs = f.evenements(1, marqueur)
    if fuite == "texte_trop_long":
        logs[0]["free_text"] = marqueur.ljust(4097, "x")
    elif fuite == "mauvais_type":
        logs[0]["status"] = marqueur
    elif fuite == "champ_en_trop":
        logs[0]["mot_de_passe"] = marqueur
    elif fuite == "nom_de_champ":
        logs[0][marqueur] = 1
    corps = f.octets(f.fabriquer(logs=logs))
    if fuite == "json_tronque":
        corps = corps[:-2]
    exiger_aucune_fuite(pile, pile.exiger_refus(corps, "structure"), marqueur)


@pytest.fixture(scope="module")
def minio_intact(pile, lot_accepte):
    """Un seul relevé pour toute la matrice : aucun des lots refusés ne doit avoir créé d'objet."""
    avant = pile.minio_stable()

    def verifier():
        assert pile.minio_stable() == avant, "un des lots refusés de la matrice a créé un objet MinIO"

    return verifier


# Toutes les paires, puis chaque contrôle raté en même temps que tous les suivants.
MATRICE = [*combinations(f.ORDRE, 2), *(f.ORDRE[i:] for i in range(5))]


@pytest.mark.parametrize("defauts", MATRICE, ids="+".join)
def test_premier_controle_rate_l_emporte(pile, lot_accepte, minio_intact, defauts):
    pile.exiger_refus(avec_defauts(defauts, lot_accepte), defauts[0])
    if defauts == MATRICE[-1]:
        minio_intact()


# --- homme du milieu ------------------------------------------------------------------------------

def test_lot_modifie_sans_recalcul(pile):
    lot = f.fabriquer()
    lot["logs"][0]["status"] = 500
    pile.exiger_refus(lot, "hash")


def test_lot_modifie_avec_hash_et_travail_recalcules(pile):
    lot = f.fabriquer()
    lot["logs"][0]["status"] = 500
    pile.exiger_refus(f.resceller(lot), "signature")


def test_evenement_retire_ou_permute(pile):
    lot = f.fabriquer(nombre=4)
    pile.exiger_refus(f.resceller(lot | {"logs": lot["logs"][:-1]}), "signature")
    pile.exiger_refus(f.resceller(lot | {"logs": lot["logs"][::-1]}), "signature")


def test_signature_sur_le_hash_et_non_sur_les_logs(pile):
    lot = f.fabriquer()
    pile.exiger_refus(lot | {"signature": f.signer(f.CLE_DEV, lot["payload_hash"])}, "signature")


@pytest.mark.parametrize("remplacement, causes", [
    pytest.param("A" * 96, {"signature"}, id="base64_sans_der"),
    pytest.param("A" * 97, {"signature", "structure"}, id="base64_de_longueur_impossible"),
])
def test_signature_illisible(pile, remplacement, causes):
    """Conforme au motif du schéma mais indécodable : refus normal, jamais d'erreur serveur."""
    pile.exiger_refus(f.fabriquer() | {"signature": remplacement}, causes)


@pytest.mark.parametrize("remplacement, causes", [
    pytest.param("A" * 124, {"key"}, id="base64_sans_der"),
    pytest.param("A" * 125, {"key", "structure"}, id="base64_de_longueur_impossible"),
])
def test_cle_illisible(pile, remplacement, causes):
    pile.exiger_refus(f.fabriquer() | {"public_key": remplacement}, causes)


# --- preuve de travail ----------------------------------------------------------------------------

@pytest.mark.parametrize("bits", [0, 5])
def test_difficulte_annoncee_mensongere(pile, bits):
    pile.exiger_refus(f.fabriquer(difficulte=8, bits=(bits, bits)), "pow")


def test_six_bits_suffisent_quelle_que_soit_l_annonce(pile):
    """« Le champ pow_difficulty du client ne compte pas » : 6 ou 7 bits passent hors pic, même annoncés 8."""
    pile.exiger_accepte(f.fabriquer(difficulte=8, bits=(6, 7)))
    pile.exiger_accepte(f.fabriquer(difficulte=6, bits=(6, 6)))


def test_travail_d_un_autre_lot(pile):
    """Un nonce valable pour un autre défi ne vaut rien ici."""
    nonce = f.fabriquer()["pow_nonce"]
    while True:
        lot = f.fabriquer() | {"pow_nonce": nonce}
        if not f.hklib.pow_ok(lot["pow_challenge"], lot["payload_hash"], nonce, 6):
            break
    pile.exiger_refus(lot, "pow")


# --- fraîcheur ------------------------------------------------------------------------------------

@pytest.mark.parametrize("ecart", [-110, 110])
def test_lot_encore_frais(pile, ecart):
    pile.exiger_accepte(f.fabriquer(created_at=f.horodatage(ecart)))


@pytest.mark.parametrize("ecart", [-300, -130, 130, 300, -86400 * 365, 86400 * 365])
def test_lot_perime_ou_futur(pile, ecart):
    pile.exiger_refus(f.fabriquer(created_at=f.horodatage(ecart)), "clock")


def test_ecriture_explicite_de_l_utc_et_fractions(pile):
    """custody.created_at garde la valeur exacte de l'enveloppe : elle entre dans le calcul du maillon."""
    for date in (f.horodatage().replace("Z", "+00:00"), f.horodatage(precision="milliseconds"),
                 f.horodatage(precision="microseconds")):
        assert pile.exiger_accepte(f.fabriquer(created_at=date))["created_at"] == date


@pytest.mark.parametrize("heures", [2, -5, 5.5])
def test_autre_fuseau_meme_instant(pile, heures):
    """Le schéma admet tout date-time, le texte du sujet parle d'UTC : accepté, ou refusé par la structure, jamais « clock »."""
    lot = f.fabriquer(created_at=f.horodatage(zone=timezone(timedelta(hours=heures))))
    avant = pile.etat()
    reponse = pile.envoyer(lot)
    if reponse.acceptee:
        assert pile.maillon(lot["batch_id"])["created_at"] == lot["created_at"]
    else:
        assert reponse.code == 422, f"HTTP {reponse.code}"
        assert [r["cause"] for r in pile.etat(avant.dernier_rejet).nouveaux_rejets] == ["structure"]


@pytest.mark.parametrize("heures", [1, -1])
def test_fuseau_ignore_par_erreur(pile, heures):
    """Heure murale identique à l'UTC courant mais fuseau différent : l'instant réel est décalé d'une heure."""
    date = f.horodatage(-heures * 3600, zone=timezone(timedelta(hours=heures)))
    pile.exiger_refus(f.fabriquer(created_at=date), {"clock", "structure"})


@pytest.mark.parametrize("date", ["9999-12-31T23:59:59Z", "9999-12-31T23:59:59-14:00", "0001-01-01T00:00:00Z",
                                  "0001-01-01T00:00:00+14:00", "2016-12-31T23:59:60Z"])
def test_dates_extremes(pile, date):
    """Dates valides au sens du format mais aux limites des calculs de dates habituels."""
    pile.exiger_refus(f.fabriquer(created_at=date), {"clock", "structure"})


# --- rejeu ----------------------------------------------------------------------------------------

def test_rejeu_a_l_identique(pile):
    lot = f.fabriquer()
    maillon = pile.exiger_accepte(lot)
    pile.exiger_refus(lot, "replay")
    apres = pile.maillon(lot["batch_id"])
    assert all(apres[champ] == maillon[champ] for champ in ("seq", "received_at", "previous_hash", "current_hash"))


def test_rejeu_du_batch_id_avec_un_autre_contenu(pile, lot_accepte):
    pile.exiger_refus(f.fabriquer(nombre=7, batch_id=lot_accepte["batch_id"]), "replay")


@pytest.mark.parametrize("ecriture", [
    pytest.param(str.upper, id="majuscules"),
    pytest.param(lambda b: b.replace("-", ""), id="sans_tirets"),
    pytest.param(lambda b: "{" + b + "}", id="accolades"),
    pytest.param(lambda b: "urn:uuid:" + b, id="urn"),
])
def test_rejeu_sous_une_autre_ecriture(pile, lot_accepte, ecriture):
    """Même identifiant écrit autrement : 409, ou 422 si le serveur impose une seule écriture ; jamais accepté."""
    pile.exiger_refus(f.fabriquer(batch_id=ecriture(lot_accepte["batch_id"])), {"replay", "structure"})


def test_lot_refuse_puis_corrige(pile):
    """Le rejeu vise les lots déjà ACCEPTÉS : un refus ne brûle pas le batch_id."""
    refuse = f.fabriquer(defauts=["signature"])
    pile.exiger_refus(refuse, "signature")
    pile.exiger_accepte(f.fabriquer(batch_id=refuse["batch_id"]))


# --- preuve de refus ------------------------------------------------------------------------------

def test_sender_pseudo_est_le_hmac_du_sujet(pile):
    """Envoyé depuis la boucle locale du conteneur, où l'IP de connexion est connue : 127.0.0.1."""
    avant = pile.etat()
    resultat = pile.envoyer_depuis_conteneur(f.fabriquer(defauts=["hash"]))
    assert resultat["code"] == 422
    rejets = pile.etat(avant.dernier_rejet).nouveaux_rejets
    assert [r["sender_pseudo"] for r in rejets] == [resultat["pseudo_attendu"]]


def test_sender_pseudo_distingue_les_modules(pile):
    avant = pile.etat()
    for module in ("module-a", "module-a", "module-b"):
        assert pile.envoyer(f.fabriquer(defauts=["pow"], source_module=module)).code == 429
    pseudos = [r["sender_pseudo"] for r in pile.etat(avant.dernier_rejet).nouveaux_rejets]
    assert len(pseudos) == 3 and pseudos[0] == pseudos[1] != pseudos[2]


# --- corpus d'exemples du kit ---------------------------------------------------------------------

@pytest.mark.parametrize("fichier, cause", [
    ("01-normal-batch.json", "clock"),
    ("02-mixed-security-batch.json", "clock"),
    ("03-secret-leak-batch.json", "clock"),
    ("04-invalid-signature-batch.json", "signature"),
    ("05-replay-first.json", "clock"),
    ("06-replay-copy.json", "clock"),
    ("07-insufficient-pow-batch.json", "pow"),
    ("08-clock-skew-future.json", "clock"),
])
def test_corpus_du_kit(pile, fichier, cause):
    """Lots à date fixe, donc hors délai : seuls 04 et 07 échouent avant le contrôle de fraîcheur."""
    corpus = next((c for p in Path(__file__).resolve().parents for c in p.glob("*/KIT/sample-corpus")), None)
    if corpus is None:
        pytest.skip("corpus d'exemples du kit absent de cette machine")
    pile.exiger_refus(json.loads((corpus / fichier).read_text(encoding="utf-8")), cause)
