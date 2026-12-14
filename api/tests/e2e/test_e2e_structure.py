"""Contrôle 1 : le schéma JSON exact, et jamais d'erreur 5xx sur une entrée hostile."""

import json

import fabrique as f
import pytest
from pile import attendre

ABSENT = object()


def lot_avec_evenement(**champs):
    """Lot entièrement valide (hash, signature, PoW) hormis l'événement modifié : seule la structure peut le refuser."""
    modifie = {k: v for k, v in f.evenement(**champs).items() if v is not ABSENT}
    return f.fabriquer(logs=[f.evenement(1), modifie])


def lot_avec_enveloppe(**champs):
    return {k: v for k, v in (f.fabriquer() | champs).items() if v is not ABSENT}


def libelle(champs):
    return "-".join(f"{nom}={str(valeur)[:16]!a}x{len(str(valeur))}" for nom, valeur in champs.items())


# --- lots conformes au schéma : à accepter --------------------------------------------------------

@pytest.mark.parametrize("nombre", [1, 2, 3, 499, 500])
def test_nombre_d_evenements_admis(pile, nombre):
    lot = f.fabriquer(nombre=nombre)
    maillon = pile.exiger_accepte(lot)
    assert maillon["merkle_root"] == f.hklib.merkle_root(f.hklib.merkle_leaves(lot["logs"]))

@pytest.mark.partie3
@pytest.mark.parametrize("nombre", [1, 500])
def test_lignes_events_d_un_lot_accepte(pile, nombre):
    lot = f.fabriquer(nombre=nombre)
    pile.exiger_accepte(lot)
    assert attendre(lambda: pile.nombre_evenements(lot["batch_id"]), lambda n: n >= nombre) == nombre


@pytest.mark.parametrize("champs", [
    {"status": 0}, {"status": 599},
    {"free_text": ""}, {"free_text": "x" * 4096}, {"free_text": "é" * 4096}, {"free_text": "\U0001f512" * 4096},
    {"source_node": "n"}, {"source_node": "n" * 64},
    {"src_ip": "::"}, {"src_ip": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"}, {"dst_ip": "f" * 45},
    {"subject_id": "s"}, {"subject_id": "s" * 128}, {"actor": "a" * 128}, {"action": "a" * 512},
    {"free_text": "guillemet \" barre \\ saut \n tabulation \t et '; DROP TABLE custody; --"},
    {"source_type": "http"}, {"source_type": "ssh"}, {"source_type": "db"},
    {"event_type": "ddos"}, {"event_type": "brute_force"}, {"event_type": "sqli"}, {"event_type": "secret_leak"},
], ids=libelle)
def test_bornes_de_l_evenement_admises(pile, champs):
    pile.exiger_accepte(lot_avec_evenement(**champs))


@pytest.mark.parametrize("options", [
    {"source_module": "m"}, {"source_module": "m" * 64}, {"source_module": "module:é|x"},
    {"defi": "12345678"}, {"defi": "d" * 128}, {"defi": "défi:à:deux-points"},
    {"depart_nonce": 2**63 - 100_000},
], ids=libelle)
def test_bornes_de_l_enveloppe_admises(pile, options):
    lot = f.fabriquer(**options)
    maillon = pile.exiger_accepte(lot)
    assert maillon["source_module"] == lot["source_module"]
    assert maillon["pow_nonce"] == lot["pow_nonce"]


@pytest.mark.parametrize("options", [
    pytest.param({"ensure_ascii": True}, id="accents_echappes"),
    pytest.param({"indent": 4}, id="indente"),
    pytest.param({"sort_keys": True}, id="cles_triees"),
])
def test_mise_en_forme_sans_effet_sur_le_hash(pile, options):
    """La forme canonique est recalculée par le serveur : la mise en forme du JSON reçu ne compte pas."""
    lot = lot_avec_evenement(free_text="échec \U0001f512 d’authentification")
    pile.exiger_accepte(lot, f.octets(lot, **options))


def test_lot_de_deux_mio(pile):
    """500 événements de 4 096 caractères : environ 2,2 Mio, entièrement conformes au schéma."""
    pile.exiger_accepte(f.fabriquer(logs=[f.evenement(i, free_text="x" * 4096) for i in range(500)]))


# --- lots non conformes : 422, cause « structure » ------------------------------------------------

@pytest.mark.parametrize("nombre", [0, 501, 5000])
def test_nombre_d_evenements_refuse(pile, nombre):
    pile.exiger_refus(f.fabriquer(nombre=nombre), "structure")


@pytest.mark.parametrize("champ", list(f.fabriquer(nombre=1)))
@pytest.mark.parametrize("valeur", [ABSENT, None, [], {}], ids=["absent", "null", "liste", "objet"])
def test_champ_de_l_enveloppe_absent_ou_mal_type(pile, champ, valeur):
    pile.exiger_refus(lot_avec_enveloppe(**{champ: valeur}), "structure")


@pytest.mark.parametrize("champ", list(f.evenement()))
@pytest.mark.parametrize("valeur", [ABSENT, None, ["x"], True], ids=["absent", "null", "liste", "booleen"])
def test_champ_de_l_evenement_absent_ou_mal_type(pile, champ, valeur):
    pile.exiger_refus(lot_avec_evenement(**{champ: valeur}), "structure")


@pytest.mark.parametrize("champs", [
    {"champ_inattendu": 1}, {"Batch_id": "x"}, {"__proto__": {}},
    {"batch_id": "pas-un-uuid"}, {"batch_id": ""}, {"batch_id": 12}, {"batch_id": "x" * 100_000},
    {"created_at": "hier"}, {"created_at": ""}, {"created_at": 1_790_000_000}, {"created_at": "2026-02-30T12:00:00Z"},
    {"created_at": "2026-01-01"}, {"created_at": "2026-01-01T25:00:00Z"},
    {"source_module": ""}, {"source_module": "m" * 65}, {"source_module": 1},
    {"public_key": "A" * 79}, {"public_key": "A" * 1025}, {"public_key": "-" * 124}, {"public_key": "A" * 124 + "\n"},
    {"payload_hash": "0" * 63}, {"payload_hash": "0" * 65}, {"payload_hash": "g" * 64},
    {"signature": "A" * 79}, {"signature": "A" * 257}, {"signature": "é" * 96}, {"signature": "=" * 96},
    {"pow_challenge": "1234567"}, {"pow_challenge": "d" * 129}, {"pow_challenge": 12345678},
    {"pow_nonce": -1}, {"pow_nonce": "1"}, {"pow_nonce": 1.5}, {"pow_nonce": True},
    {"pow_difficulty": 7}, {"pow_difficulty": 0}, {"pow_difficulty": "8"}, {"pow_difficulty": True},
    {"logs": "x"}, {"logs": [None]}, {"logs": [[]]}, {"logs": ["x"]}, {"logs": [{}]},
], ids=libelle)
def test_enveloppe_non_conforme(pile, champs):
    pile.exiger_refus(lot_avec_enveloppe(**champs), "structure")


@pytest.mark.parametrize("transformer", [
    pytest.param(str.upper, id="majuscules"),
    pytest.param(lambda h: h + "\n", id="saut_de_ligne_final"),
])
def test_ecriture_du_hash(pile, transformer):
    """Le motif impose 64 hexadécimaux minuscules ; `$` ne doit pas tolérer un saut de ligne final. PoW valide sur l'annonce."""
    lot = f.fabriquer()
    annonce = transformer(lot["payload_hash"])
    nonce = f.chercher_nonce(lot["pow_challenge"], annonce, 6)
    pile.exiger_refus(lot | {"payload_hash": annonce, "pow_nonce": nonce}, "structure")


def test_date_sans_fuseau(pile):
    pile.exiger_refus(f.fabriquer(created_at=f.horodatage().removesuffix("Z")), "structure")


@pytest.mark.parametrize("champs", [
    {"champ_inattendu": 1}, {"password": "x"},
    {"log_id": "pas-un-uuid"}, {"timestamp": "hier"}, {"timestamp": "2026-13-01T00:00:00Z"},
    {"source_type": "HTTP"}, {"source_type": "ftp"}, {"event_type": "Normal"}, {"event_type": ""},
    {"source_node": ""}, {"source_node": "n" * 65},
    {"src_ip": "1"}, {"src_ip": "1" * 46}, {"dst_ip": ""}, {"dst_ip": "1" * 46}, {"src_ip": 3221225985},
    {"subject_id": ""}, {"subject_id": "s" * 129}, {"actor": ""}, {"actor": "a" * 129},
    {"action": ""}, {"action": "a" * 513}, {"free_text": "x" * 4097}, {"free_text": 1},
    {"status": -1}, {"status": 600}, {"status": "200"}, {"status": 200.5}, {"status": 10**30},
], ids=libelle)
def test_evenement_non_conforme(pile, champs):
    pile.exiger_refus(lot_avec_evenement(**champs), "structure")


def test_defaut_dans_le_dernier_des_500_evenements(pile):
    logs = f.evenements(500)
    logs[-1]["status"] = 600
    pile.exiger_refus(f.fabriquer(logs=logs), "structure")


# --- corps illisibles -----------------------------------------------------------------------------

def corps_avec_fragment(fragment: bytes, champ: str = "free_text") -> bytes:
    """Corps d'un lot dont une valeur est remplacée par des octets bruts que json.dumps refuserait d'écrire."""
    lot = f.fabriquer(source_module="ZONE") if champ == "source_module" else f.fabriquer(logs=[f.evenement(**{champ: "ZONE"})])
    corps = f.octets(lot)
    assert corps.count(b'"ZONE"') == 1
    return corps.replace(b'"ZONE"', fragment)


@pytest.mark.parametrize("corps", [
    pytest.param(b"", id="vide"),
    pytest.param(b"   \n", id="blancs"),
    pytest.param(b"{", id="tronque"),
    pytest.param(b"pas du json", id="texte"),
    pytest.param(b"null", id="null"),
    pytest.param(b"123", id="nombre"),
    pytest.param(b'"texte"', id="chaine"),
    pytest.param(b"{}", id="objet_vide"),
    pytest.param(b"[]", id="tableau_vide"),
    pytest.param(b"NaN", id="nan_seul"),
    pytest.param(b"\x00\x01\x02\xff", id="binaire"),
    pytest.param(b"[" * 200_000, id="crochets_ouverts"),
    pytest.param(b"[" * 200_000 + b"]" * 200_000, id="tableaux_imbriques"),
    pytest.param(b'{"a":' * 100_000 + b"1" + b"}" * 100_000, id="objets_imbriques"),
])
def test_corps_qui_n_est_pas_un_lot(pile, corps):
    pile.exiger_refus(corps, "structure")


def test_tableau_de_lots_a_la_racine(pile):
    pile.exiger_refus(f.octets([f.fabriquer()]), "structure")


def test_texte_apres_le_lot(pile):
    pile.exiger_refus(f.octets(f.fabriquer()) + b" x", "structure")


@pytest.mark.parametrize("fragment", [
    pytest.param(b'"\xff\xfe"', id="utf8_invalide"),
    pytest.param(b'"\xed\xa0\x80"', id="surrogate_code_en_utf8"),
    pytest.param(b'"saut \n brut"', id="caractere_de_controle_brut"),
    pytest.param(b"NaN", id="nan"),
    pytest.param(b"-Infinity", id="infini"),
    pytest.param(b"[" * 50_000 + b"]" * 50_000, id="imbrication_profonde"),
    pytest.param(b"9" * 10_000, id="entier_de_10000_chiffres"),
])
def test_valeur_brute_illisible_dans_un_evenement(pile, fragment):
    pile.exiger_refus(corps_avec_fragment(fragment), "structure")


@pytest.mark.parametrize("champ", ["free_text", "subject_id", "source_module"])
def test_surrogate_isole(pile, champ):
    """Échappement JSON admis par la grammaire mais impossible à coder en UTF-8 : 422, par la structure ou par le hash."""
    pile.exiger_refus(corps_avec_fragment(rb'"\ud800"', champ), {"structure", "hash"})


@pytest.mark.parametrize("champ", ["batch_id", "pow_challenge", "nom_de_champ"])
def test_surrogate_isole_dans_l_enveloppe(pile, champ):
    lot = f.fabriquer()
    cible = b'"source_module"' if champ == "nom_de_champ" else f.octets(lot[champ])
    corps = f.octets(lot).replace(cible, rb'"\ud800abcdefgh"')
    assert corps != f.octets(lot)
    pile.exiger_refus(corps, {"structure", "pow"})


@pytest.mark.parametrize("nonce", [
    pytest.param(b"9" * 10_000, id="10000_chiffres"),
    pytest.param(b"1e400", id="debordement"),
    pytest.param(b"NaN", id="nan"),
    pytest.param(b"-0.5", id="negatif_decimal"),
])
def test_nonce_numerique_hostile(pile, nonce):
    lot = f.fabriquer()
    corps = f.octets(lot).replace(b'"pow_nonce": %d' % lot["pow_nonce"], b'"pow_nonce": ' + nonce)
    assert corps != f.octets(lot)
    pile.exiger_refus(corps, {"structure", "pow"})


# --- zones floues du sujet : accepté ou refusé, mais jamais de 5xx --------------------------------

@pytest.mark.parametrize("champs", [
    pytest.param({"free_text": "avant\x00après"}, id="caractere_nul_dans_free_text"),
    pytest.param({"actor": "a\x00b"}, id="caractere_nul_dans_actor"),
    pytest.param({"source_node": "\x00"}, id="caractere_nul_dans_source_node"),
    pytest.param({"timestamp": "0001-01-01T00:00:00+14:00"}, id="date_avant_l_an_1"),
    pytest.param({"timestamp": "9999-12-31T23:59:59-14:00"}, id="date_apres_l_an_9999"),
    pytest.param({"timestamp": "2016-12-31T23:59:60Z"}, id="seconde_intercalaire"),
    pytest.param({"status": 200.0}, id="entier_ecrit_200.0"),
])
def test_evenement_limite_sans_erreur_serveur(pile, champs):
    pile.exiger_sans_5xx(lot_avec_evenement(**champs))


@pytest.mark.parametrize("options", [
    pytest.param({"source_module": "m\x00m"}, id="caractere_nul_dans_source_module"),
    pytest.param({"defi": "12345678\x00"}, id="caractere_nul_dans_pow_challenge"),
    pytest.param({"depart_nonce": 2**63}, id="nonce_au_dela_du_bigint"),
    pytest.param({"depart_nonce": 10**40}, id="nonce_geant"),
])
def test_enveloppe_limite_sans_erreur_serveur(pile, options):
    pile.exiger_sans_5xx(f.fabriquer(**options))


def test_evenements_en_double_dans_un_lot(pile):
    pile.exiger_sans_5xx(f.fabriquer(logs=[f.evenement()] * 2))


def test_cle_json_en_double(pile):
    lot = f.fabriquer()
    pile.exiger_sans_5xx(lot, f.octets(lot)[:-1] + b', "pow_difficulty": 6}')


@pytest.mark.parametrize("codage", ["utf-8-sig", "utf-16"])
def test_autre_codage_du_corps(pile, codage):
    lot = f.fabriquer()
    pile.exiger_sans_5xx(lot, json.dumps(lot).encode(codage))


@pytest.mark.parametrize("corps", [
    pytest.param(lambda: f.octets(f.fabriquer() | {"rembourrage": "x" * (20 << 20)}), id="champ_de_20_Mio"),
    pytest.param(lambda: b"x" * (20 << 20), id="20_Mio_illisibles"),
    pytest.param(lambda: f.octets(f.fabriquer() | {"logs": [0] * (4 << 20)}), id="4_millions_d_elements"),
])
def test_corps_de_plusieurs_mio(pile, corps):
    """413, 422 ou connexion coupée : les trois arrêtent le lot. L'API doit répondre normalement ensuite."""
    pile.exiger_refus(corps(), "structure", codes=(413, 422, 0), coupure_admise=True)
    assert pile.requete("GET", "/health").code == 200
    pile.exiger_accepte(f.fabriquer())


def test_lot_conforme_de_plus_de_8_mio(pile):
    """500 textes de 4 096 caractères sur 4 octets : conforme au schéma, mais une limite de taille reste défendable."""
    lot = f.fabriquer(logs=[f.evenement(i, free_text="\U0001f512" * 4096) for i in range(500)])
    reponse = pile.envoyer(lot, coupure_admise=True)
    assert reponse.acceptee or reponse.code in (0, 413, 422), f"HTTP {reponse.code}"
    assert bool(pile.maillon(lot["batch_id"])) == reponse.acceptee
