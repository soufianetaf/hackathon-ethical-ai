"""Vie privée de bout en bout : rien en clair nulle part, décompte des secrets, clés par sujet, preuves sur le lot reçu."""

from __future__ import annotations

import base64
import json
import secrets
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import fabrique as f
import pytest
from pile import attendre, litteral

sys.path.append(str(Path(__file__).resolve().parents[1] / "secrets"))
import corpus_secrets as corpus  # noqa: E402

DELAI_ECRITURES = 6  # le sujet donne 5 s aux écritures N1, N2, N3
GENRES = corpus.GENRES

# Lit chaque version d'objet écrite depuis @DEPUIS@, telle quelle et décompressée, avec son nom et ses métadonnées.
SCRIPT_OBJETS = """
import bz2, hashlib, json, lzma, os, zlib
from minio import Minio
aiguilles = [a.lower().encode() for a in json.loads(@AIGUILLES@)]
resultat = {}
for noeud, hote in (("n1", "warm-n1"), ("n2", "cold-n2"), ("n3", "cold-n3")):
    client = Minio(hote + ":9000", os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
    lus, fuites, du_lot = 0, [], {}
    for seau in client.list_buckets():
        for objet in client.list_objects(seau.name, recursive=True, include_version=True):
            if objet.is_delete_marker or objet.last_modified.timestamp() < @DEPUIS@:
                continue
            reponse = client.get_object(seau.name, objet.object_name, version_id=objet.version_id)
            donnees = reponse.read()
            entetes = " ".join(f"{k}: {v}" for k, v in reponse.headers.items())
            reponse.close()
            reponse.release_conn()
            lus += 1
            formes = [donnees, f"{objet.object_name} {entetes}".encode()]
            for ouvrir in (lambda d: zlib.decompress(d, 47), bz2.decompress, lzma.decompress):
                try:
                    formes.append(ouvrir(donnees))
                except Exception:
                    pass
            if any(a in forme.lower() for a in aiguilles for forme in formes):
                fuites.append(objet.object_name)
            if @LOT@ in objet.object_name:
                du_lot[objet.object_name] = hashlib.sha256(donnees).hexdigest()
    resultat[noeud] = {"lus": lus, "fuites": fuites, "du_lot": du_lot}
print(json.dumps(resultat))
"""

SCRIPT_PSEUDONYMES = """
import hashlib, hmac, json, os
cle = os.environ["HK_HMAC_KEY"].encode()
print(json.dumps({v: hmac.new(cle, v.encode(), hashlib.sha256).hexdigest()[:16] for v in json.loads(@VALEURS@)}))
"""

# Ouvre chaque enveloppe dans le conteneur : seuls des constats en sortent, jamais une clé.
SCRIPT_CLES = """
import base64, json, os
import psycopg
from app import subject_crypto
constats = []
with psycopg.connect(host="hot", dbname=os.environ["HK_DB_NAME"], user=os.environ["HK_DB_USER"],
                     password=os.environ["HK_DB_PASSWORD"]) as conn:
    tables = [t for (t,) in conn.execute("SELECT table_name FROM information_schema.tables"
                                         " WHERE table_schema = 'public' AND table_type = 'BASE TABLE'")]
    lignes = conn.execute("SELECT subject_pseudo, key_id, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                          [json.loads(@PSEUDOS@)]).fetchall()
    cles = [subject_crypto.unwrap(pseudo, key_id, bytes(enveloppe)).dek for pseudo, key_id, enveloppe in lignes]
    for (pseudo, _, enveloppe), dek in zip(lignes, cles):
        motifs = [f"%{dek.hex()}%", f"%{base64.b64encode(dek).decode()}%"]
        constats.append({
            "pseudo": pseudo, "longueur_cle": len(dek), "cle_en_clair": dek in bytes(enveloppe),
            "cle_maitresse": os.environ["HK_MASTER_KEY"].encode() in (dek, bytes(enveloppe)),
            "tables": [t for t in tables if conn.execute(
                f'SELECT count(*) FROM "{t}" t WHERE t::text LIKE ANY(%s)', [motifs]).fetchone()[0]],
        })
print(json.dumps({"constats": constats, "cles_distinctes": len(set(cles)) == len(cles)}))
"""


def formes(marqueur: str) -> list[str]:
    """Le marqueur en clair ou en Base64 (3 alignements), puis chacun en hexadécimal, forme des colonnes bytea."""
    brut, textes = marqueur.encode(), [marqueur]
    for decalage, debut in enumerate((0, 2, 3)):
        code = base64.b64encode(b"\0" * decalage + brut).decode().rstrip("=")
        textes.append(code[debut:len(code) - bool((decalage + len(brut)) % 3)])
    return [*textes, *(t.encode().hex() for t in textes)]


# --- lectures, toutes sans effet ------------------------------------------------------------------

def tables_contenant(pile, aiguilles: list[str]) -> dict[str, int]:
    """Lignes de chaque table publique dont une colonne, quelle qu'elle soit, contient une des aiguilles."""
    motifs = ", ".join(litteral(f"%{a}%") for a in aiguilles)
    lignes = pile.sql(
        "SELECT table_name || '=' || (xpath('/row/c/text()', query_to_xml("
        "format('SELECT count(*) AS c FROM %I t WHERE t::text ILIKE ANY(ARRAY[', table_name) || "
        f"{litteral(motifs)} || '])', false, true, '')))[1]::text"
        " FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
    ).splitlines()
    comptes = dict(ligne.rsplit("=", 1) for ligne in lignes)
    assert {"events", "custody", "rejections", "subject_keys"} <= comptes.keys(), "tables du socle introuvables"
    return {table: int(n) for table, n in comptes.items() if int(n)}


def lire_objets(pile, depuis: float, aiguilles: list[str], batch_id: str = "aucun") -> dict[str, dict]:
    return pile.python_api(SCRIPT_OBJETS.replace("@AIGUILLES@", repr(json.dumps(aiguilles)))
                           .replace("@DEPUIS@", repr(depuis)).replace("@LOT@", repr(batch_id)))


def heure_serveur(pile) -> float:
    return float(pile.sql("SELECT extract(epoch FROM clock_timestamp())"))


def pseudonymes(pile, valeurs: list[str]) -> dict[str, str]:
    """Valeurs attendues, calculées dans le conteneur avec sa propre clé, sans le code testé."""
    return pile.python_api(SCRIPT_PSEUDONYMES.replace("@VALEURS@", repr(json.dumps(valeurs))))


def constats_cles(pile, pseudos: list[str]) -> dict:
    return pile.python_api(SCRIPT_CLES.replace("@PSEUDOS@", repr(json.dumps(pseudos))))


def cles_de_sujets(pile) -> dict[str, str]:
    """subject_pseudo → enveloppe en hexadécimal, pour toute la table."""
    return pile.sql_json("SELECT coalesce(json_object_agg(subject_pseudo, encode(wrapped_key, 'hex')), '{}') FROM subject_keys")


def lignes_evenements(pile, batch_id: str) -> list[dict]:
    return pile.sql_json("SELECT coalesce(json_agg(e ORDER BY e.leaf_index), '[]') FROM events e"
                         f" WHERE e.batch_id = {litteral(batch_id)}::uuid")


def masquages(pile) -> dict[str, float]:
    releve = pile.metriques()
    return {g: sum(v for (nom, labels), v in releve.items()
                   if nom == "hk_secret_redactions_total" and ("kind", g) in labels) for g in GENRES}


# --- lots piégés ----------------------------------------------------------------------------------

@dataclass
class LotPiege:
    lot: dict
    sujet: str
    aiguilles: list[str]  # toutes les formes de tout ce qui ne doit jamais sortir


def lot_piege(**options) -> LotPiege:
    """Secrets, IP, sujet et acteur uniques, placés dans chaque champ libre, et les identifiants répétés dans free_text."""
    unique = secrets.token_hex(6)
    bloc = f"{corpus.TIRETS}BEGIN {corpus.PRIVEE}{corpus.TIRETS}"
    caches = [f"HKDEV{champ}{unique}" for champ in ("jeton", "passe", "cookie", "cle", "pem", "action", "noeud", "json")]
    jeton, passe, cookie, cle, pem, action, noeud, imbrique = caches
    a, b, c, d = (secrets.randbelow(200) + 20 for _ in range(4))
    identite = {"src_ip": f"198.18.{a}.{b}", "dst_ip": f"2001:db8:{a + 4096:x}:{b + 4096:x}::{c + 4096:x}:{d + 4096:x}",
                "subject_id": f"sujet-{unique}", "actor": f"acteur-{unique}"}
    textes = [
        f"debug: Authorization: Bearer {jeton}", f"login failed password={passe} ; essai avec {passe}",
        f"Cookie: session_id={cookie}; Path=/",
        f"config api_key={cle}", f"trace {bloc} {pem}", json.dumps({"corps": json.dumps({"password": imbrique})}),
        "échec pour {subject_id} ({actor}) depuis {src_ip} vers {dst_ip}".format(**identite),
    ]
    logs = [f.evenement(i, **identite, free_text=texte) for i, texte in enumerate(textes)]
    logs[0]["action"] = f"GET /login?password={action}"
    logs[1]["source_node"] = f"node-01 token={noeud}"
    cherches = [*caches, *identite.values()]
    return LotPiege(f.fabriquer(logs=logs, **options), identite["subject_id"], [x for m in cherches for x in formes(m)])


def exiger_rien_en_clair(pile, piege: LotPiege, depuis: float) -> dict[str, dict]:
    # Journaux d'abord : la recherche SQL contient elle-même les marqueurs.
    journaux = pile.journaux().lower()
    assert not [a for a in piege.aiguilles if a.lower() in journaux], "donnée en clair dans docker compose logs"
    exposees = pile.requete("GET", "/metrics").corps.decode("utf-8").lower()
    assert not [a for a in piege.aiguilles if a.lower() in exposees], "donnée en clair dans /metrics"
    assert tables_contenant(pile, piege.aiguilles) == {}, "donnée en clair dans la base"
    objets = lire_objets(pile, depuis, piege.aiguilles, piege.lot["batch_id"])
    assert {noeud: o["fuites"] for noeud, o in objets.items()} == {"n1": [], "n2": [], "n3": []}
    return objets


# --- rien en clair --------------------------------------------------------------------------------

def test_lot_accepte_sans_donnee_en_clair(pile):
    depuis, piege = heure_serveur(pile) - 1, lot_piege()
    reponse = pile.envoyer(piege.lot)
    assert reponse.acceptee, f"HTTP {reponse.code}"
    assert not [a for a in piege.aiguilles if a.encode() in reponse.corps]
    assert tables_contenant(pile, piege.aiguilles) == {}, "donnée en clair dans la base juste après la réponse"
    time.sleep(DELAI_ECRITURES)
    exiger_rien_en_clair(pile, piege, depuis)


@pytest.mark.parametrize("cause", f.ORDRE)
def test_lot_refuse_sans_donnee_ni_cle_ni_decompte(pile, lot_accepte, cause):
    """Le sujet inconnu d'un lot refusé, ou rejoué avec un autre contenu, ne laisse aucune ligne dans subject_keys."""
    depuis = heure_serveur(pile) - 1
    piege = lot_piege(defauts=[cause], batch_id=lot_accepte["batch_id"] if cause == "replay" else None)
    cles, comptes = cles_de_sujets(pile), masquages(pile)
    pile.exiger_refus(piege.lot, cause)
    time.sleep(1)
    assert cles_de_sujets(pile) == cles, "un lot refusé a créé ou changé une clé de sujet"
    assert masquages(pile) == comptes, "un lot refusé a compté des secrets masqués"
    exiger_rien_en_clair(pile, piege, depuis)


# --- décompte des secrets -------------------------------------------------------------------------

def lot_a_compter() -> tuple[dict, dict[str, int]]:
    """2 jetons, 3 mots de passe, 1 cookie, 4 clés, sous les formes mêmes du générateur du kit ; 2 événements neutres."""
    pem = f"stack trace {corpus.TIRETS}BEGIN {corpus.PRIVEE}{corpus.TIRETS} HKDEV-privkey-{{n}} "\
          f"{corpus.TIRETS}END {corpus.PRIVEE}{corpus.TIRETS}"
    gabarits = {"token": ["debug: Authorization: Bearer HKDEV-token-{n}-eyJhbGciOiJIUzI1NiJ9"] * 2,
                "password": ["login failed for admin password=HKDEV-pass-{n}!"] * 3,
                "cookie": ["upstream error, Cookie: session_id=HKDEV-cookie-{n}; Path=/; HttpOnly"],
                "key": ["config dump api_key=HKDEV-apikey-{n}-sk_" + "test_51Hx"] * 2 + [pem] * 2}
    textes = [t.format(n=1000 + i) for i, t in enumerate(t for liste in gabarits.values() for t in liste)]
    logs = [f.evenement(i, free_text=texte) for i, texte in enumerate([*textes, "Opération terminée", "token expired"])]
    return f.fabriquer(logs=logs), {genre: len(liste) for genre, liste in gabarits.items()}


def ecart(pile, avant: dict[str, float], attendu: dict[str, int]) -> dict[str, float]:
    """Variation par genre, relue une seconde après avoir été atteinte pour voir aussi un décompte en trop."""
    def lire():
        return {g: n - avant[g] for g, n in masquages(pile).items()}
    attendre(lire, lambda e: e == attendu, 5)
    time.sleep(1)
    return lire()


def test_decompte_exact_puis_rejeu(pile):
    lot, attendu = lot_a_compter()
    avant = masquages(pile)
    pile.exiger_accepte(lot)
    assert ecart(pile, avant, attendu) == attendu
    apres = masquages(pile)
    pile.exiger_refus(lot, "replay")
    assert ecart(pile, apres, dict.fromkeys(GENRES, 0)) == dict.fromkeys(GENRES, 0), "un rejeu a compté des secrets"


def test_decompte_unique_pour_dix_envois_simultanes(pile):
    lot, attendu = lot_a_compter()
    avant, corps = masquages(pile), f.octets(lot)
    with ThreadPoolExecutor(10) as fils:
        codes = Counter(fils.map(lambda _: pile.envoyer(corps).code, range(10)))
    assert codes[200] + codes[202] == 1 and codes[409] == 9, f"codes reçus : {dict(codes)}"
    assert ecart(pile, avant, attendu) == attendu


# --- clés par sujet -------------------------------------------------------------------------------

def test_cles_de_sujets(pile):
    """Une ligne par sujet, nommée par son HMAC, dont l'enveloppe n'est jamais la clé elle-même."""
    sujets = [f"sujet-{secrets.token_hex(8)}" for _ in range(3)]
    avant = cles_de_sujets(pile)
    pile.exiger_accepte(f.fabriquer(logs=[f.evenement(i, subject_id=sujets[i % 3]) for i in range(7)]))
    apres = cles_de_sujets(pile)
    attendus = set(pseudonymes(pile, sujets).values())
    assert apres.keys() - avant.keys() == attendus, "subject_pseudo doit être HMAC(HK_HMAC_KEY, subject_id) sur 16 hexadécimaux"
    assert all(apres[p] == avant[p] for p in avant), "une clé existante a changé"
    enveloppes = [bytes.fromhex(apres[p]) for p in attendus]
    assert {len(e) for e in enveloppes} == {61}, "docs/ARCHITECTURE.md, section 5 : version, nonce, clé chiffrée et étiquette"

    constats = constats_cles(pile, sorted(attendus))
    assert constats["cles_distinctes"] and len(constats["constats"]) == 3
    for constat in constats["constats"]:
        assert constat["longueur_cle"] == 32
        assert not constat["cle_en_clair"] and not constat["cle_maitresse"]
        assert constat["tables"] == [], "une clé de sujet est lisible en clair dans la base"


def test_un_sujet_garde_sa_cle(pile):
    """Vingt lots simultanés d'un sujet jamais vu : tous acceptés, une seule clé, qui ne change plus ensuite."""
    sujet = f"sujet-{secrets.token_hex(8)}"
    pseudo = pseudonymes(pile, [sujet])[sujet]
    avant = cles_de_sujets(pile)
    lots = [f.octets(f.fabriquer(logs=[f.evenement(subject_id=sujet)])) for _ in range(20)]
    with ThreadPoolExecutor(20) as fils:
        codes = Counter(reponse.code for reponse in fils.map(pile.envoyer, lots))
    assert set(codes) <= {200, 202}, f"codes reçus : {dict(codes)}"
    apres = cles_de_sujets(pile)
    assert apres.keys() - avant.keys() == {pseudo}
    pile.exiger_accepte(f.fabriquer(logs=[f.evenement(subject_id=sujet)]))
    assert cles_de_sujets(pile)[pseudo] == apres[pseudo]


# --- preuves sur le lot reçu ----------------------------------------------------------------------

def test_preuves_calculees_sur_le_lot_recu(pile):
    """Le nettoyage ne touche ni payload_hash, ni la racine de Merkle, ni le maillon : le jury part de son corpus."""
    lot = lot_piege().lot
    maillon = pile.exiger_accepte(lot)
    racine = f.hklib.merkle_root(f.hklib.merkle_leaves(lot["logs"]))
    assert maillon["payload_hash"] == f.hklib.payload_hash(lot["logs"])
    assert maillon["merkle_root"] == racine
    assert maillon["current_hash"] == f.hklib.custody_hash(
        maillon["previous_hash"], lot["batch_id"], lot["payload_hash"], racine, lot["created_at"], lot["source_module"],
        lot["pow_nonce"], lot["pow_difficulty"])


# --- corpus adverse à travers l'API ---------------------------------------------------------------

def lot_du_corpus() -> tuple[dict, list[corpus.Cas]]:
    cas = [c for c in corpus.CAS if c.niveau == "attendu"]
    return f.fabriquer(logs=[f.evenement(i, free_text=c.texte) for i, c in enumerate(cas)]), cas


def test_corpus_adverse_absent_de_la_base(pile):
    """Tous les secrets du corpus portent HKDEV : cette marque ne doit exister dans aucune table."""
    lot, _ = lot_du_corpus()
    pile.exiger_accepte(lot)
    for pause in (0, DELAI_ECRITURES):
        time.sleep(pause)
        assert tables_contenant(pile, ["HKDEV", b"HKDEV".hex()]) == {}


# --- une fois les lignes events et les objets écrits ----------------------------------------------

@pytest.mark.partie3
def test_lignes_et_objets_nettoyes(pile):
    depuis, piege = heure_serveur(pile) - 1, lot_piege()
    pile.exiger_accepte(piege.lot)
    logs, identifiant = piege.lot["logs"], piege.lot["batch_id"]
    lignes = attendre(lambda: lignes_evenements(pile, identifiant), lambda recues: len(recues) == len(logs))
    assert len(lignes) == len(logs)
    evenement = logs[0]
    attendus = pseudonymes(pile, [evenement[c] for c in ("src_ip", "dst_ip", "subject_id", "actor")])
    for ligne, recu in zip(lignes, logs):
        assert ligne["src_ip_pseudo"] == attendus[recu["src_ip"]] and ligne["dst_ip_pseudo"] == attendus[recu["dst_ip"]]
        assert ligne["subject_pseudo"] == attendus[recu["subject_id"]] and ligne["actor_pseudo"] == attendus[recu["actor"]]
        assert ligne["leaf_hash"] == f.hklib.merkle_leaves([recu])[0].hex(), "la feuille porte sur l'événement reçu"
    assert all(corpus.REMPLACEMENT.search(ligne["content_masked"]) for ligne in lignes[:6])
    assert corpus.REMPLACEMENT.search(lignes[0]["action"]), "secret non masqué dans action"
    time.sleep(DELAI_ECRITURES)
    objets = exiger_rien_en_clair(pile, piege, depuis)
    for noeud, constat in objets.items():
        assert constat["du_lot"], f"aucun objet du lot dans {noeud} après {DELAI_ECRITURES} s"
    communs = objets["n2"]["du_lot"]
    assert communs == objets["n3"]["du_lot"], "N2 et N3 doivent contenir les mêmes octets"
    assert objets["n1"]["du_lot"].items() <= communs.items(), "un objet de N1 diffère de sa copie N2"


@pytest.mark.partie3
def test_corpus_adverse_dans_events(pile):
    """Chaque cas attendu, relu dans content_masked, puis jugé par l'expression du jury telle que PostgreSQL l'applique."""
    lot, cas = lot_du_corpus()
    pile.exiger_accepte(lot)
    lignes = attendre(lambda: lignes_evenements(pile, lot["batch_id"]), lambda recues: len(recues) == len(cas))
    assert len(lignes) == len(cas)
    visibles = [corpus.INVISIBLES.sub("", corpus.REMPLACEMENT.sub("", ligne["content_masked"])) for ligne in lignes]
    restes = [c.nom for c, visible in zip(cas, visibles) if any(m in visible for m in corpus.fenetres(c))]
    assert not restes
    suspects = int(pile.sql(f"SELECT count(*) FROM events WHERE batch_id = {litteral(lot['batch_id'])}::uuid"
                            f" AND content_masked ~* {litteral(corpus.DETECTEUR_JURY.pattern)}"))
    assert suspects == 0, "hk_db_secret_scan_suspects passerait au rouge sur le tableau G"
