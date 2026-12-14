"""Masquage des secrets : redaction.redact(text) -> (texte, {genre: nombre}), contre le corpus adverse."""

from __future__ import annotations

import base64
import binascii
import importlib
import json
import subprocess
import sys
import warnings
from pathlib import Path

import corpus_secrets as corpus
import pytest

API = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(API))
ATTENDUS = [c for c in corpus.CAS if c.niveau == "attendu"]
DIFFICILES = [c for c in corpus.CAS if c.niveau == "difficile"]
TEMPS_MAX = 0.050
GABARITS_DU_KIT = (  # KIT/generator-dev/hk2026_generator.py, SECRET_LEAK_TEMPLATES ; contexte à conserver, genre
    ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9", "debug:", "token"),
    ("login failed for admin password=HKDEV-pass-1001!", "login failed for admin", "password"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly", "upstream error,", "cookie"),
    ("config dump api_key=HKDEV-apikey-1003-sk_" + "test_51Hx", "config dump", "key"),
    (f"stack trace {corpus.TIRETS}BEGIN {corpus.PRIVEE}{corpus.TIRETS} HKDEV-privkey-1004 "
     f"{corpus.TIRETS}END {corpus.PRIVEE}{corpus.TIRETS}", "stack trace", "key"),
)

# Exécuté à part : une expression régulière qui s'emballe ne peut être interrompue que de l'extérieur.
CHRONOMETRE = """
import json, sys, time
sys.path.insert(0, sys.argv[1])
from app.redaction import redact
redact("password=HKDEVchauffe")
for nom, texte in json.load(sys.stdin).items():
    print(json.dumps({"debut": nom}), flush=True)
    durees = []
    for _ in range(3):
        debut = time.perf_counter()
        redact(texte)
        durees.append(time.perf_counter() - debut)
    print(json.dumps({"fin": nom, "duree": min(durees)}), flush=True)
"""


@pytest.fixture(scope="module")
def redact():
    """Jamais ignoré : sans cette fonction, aucun secret n'est masqué."""
    try:
        module = importlib.import_module("app.redaction")
    except ImportError as erreur:
        pytest.fail(f"app.redaction est inutilisable ({erreur}) : docs/ARCHITECTURE.md, section 2", pytrace=False)
    fonction = getattr(module, "redact", None)
    if not callable(fonction):
        pytest.fail("app.redaction.redact(text) -> tuple[str, dict[str, int]] est absente", pytrace=False)
    return fonction


# --- le corpus lui-même, sans le code testé -------------------------------------------------------

def test_corpus_bien_forme():
    noms = [c.nom for c in corpus.CAS]
    assert len(noms) == len(set(noms)) and len(ATTENDUS) >= 150
    for cas in corpus.CAS:
        assert cas.secrets and all(s and s in cas.texte for s in cas.secrets), f"{cas.nom} : secret absent du texte"
        assert len(cas.texte) <= corpus.LONGUEUR_MAX, cas.nom
        assert corpus.fenetres(cas), f"{cas.nom} : rien à rechercher dans la sortie"
        assert cas.genres and cas.genres | set(cas.minimums) <= set(corpus.GENRES), cas.nom
        assert corpus.defauts(cas, cas.texte, {}), f"{cas.nom} : le texte d'origine passerait pour masqué"


def test_secrets_factices():
    """Tous portent la marque HKDEV, en clair ou une fois décodés."""
    for cas in corpus.CAS:
        for secret in cas.secrets:
            formes = [corpus.INVISIBLES.sub("", secret).encode()]
            for decoder in (bytes.fromhex, lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))):
                try:
                    formes.append(decoder(secret))
                except (ValueError, binascii.Error):
                    pass
            assert any(b"HKDEV" in f for f in formes), cas.nom


def test_phrases_et_textes_hostiles_bien_formes():
    assert len(corpus.PHRASES) == len(set(corpus.PHRASES)) >= 40
    assert not [p for p in corpus.PHRASES if corpus.DETECTEUR_JURY.search(p)], "le jury lui-même y verrait un secret"
    assert {len(t) for t in corpus.HOSTILES.values()} == {corpus.LONGUEUR_MAX}


# --- masquage -------------------------------------------------------------------------------------

@pytest.mark.parametrize("cas", ATTENDUS, ids=lambda c: c.nom)
def test_secret_masque(redact, cas):
    reproches = corpus.defauts(cas, *redact(cas.texte))
    assert not reproches, " ; ".join(reproches)


def test_secrets_tres_difficiles(redact):
    """Formes détournées ou ambiguës : un seul avertissement les récapitule ; seule une exception est une erreur."""
    manques = [cas.nom for cas in DIFFICILES if corpus.defauts(cas, *redact(cas.texte))]
    if manques:
        warnings.warn(f"{len(manques)} très difficiles sur {len(DIFFICILES)} non masqués : {', '.join(manques)}", stacklevel=2)


@pytest.mark.parametrize("texte, contexte, genre", GABARITS_DU_KIT, ids=[g for *_, g in GABARITS_DU_KIT[:4]] + ["pem"])
def test_gabarits_du_kit(redact, texte, contexte, genre):
    """Un secret = un seul décompte, dans le genre annoncé par le kit, et le contexte utile à l'enquête survit."""
    sortie, comptes = redact(texte)
    assert {g: n for g, n in comptes.items() if n} == {genre: 1}
    assert sortie.startswith(contexte) and corpus.REMPLACEMENT.findall(sortie) == [genre]
    assert "HKDEV" not in sortie


def test_le_detecteur_du_jury_ignore_toutes_les_sorties(redact):
    """hk_db_secret_scan doit rester à 0 ; le texte de remplacement lui-même ne doit pas passer pour un secret."""
    textes = {c.nom: c.texte for c in ATTENDUS} | {f"kit_{i}": t for i, (t, *_) in enumerate(GABARITS_DU_KIT)}
    textes |= {f"phrase_{i}": p for i, p in enumerate(corpus.PHRASES)}
    assert not [nom for nom, texte in textes.items() if corpus.DETECTEUR_JURY.search(redact(texte)[0])]


def test_le_format_ne_ressemble_pas_a_un_secret():
    for genre in corpus.GENRES:
        remplacement = corpus.FORMAT.format(genre)
        assert corpus.REMPLACEMENT.fullmatch(remplacement)
        for contexte in ("{}", "password={}", "api_key: {}", "Authorization: Bearer {}", "Cookie: sessionid={}"):
            assert not corpus.DETECTEUR_JURY.search(contexte.format(remplacement))


@pytest.mark.parametrize("phrase", corpus.PHRASES)
def test_phrase_normale_inchangee(redact, phrase):
    sortie, comptes = redact(phrase)
    assert sortie == phrase
    assert not any(comptes.values())


def test_texte_vide(redact):
    sortie, comptes = redact("")
    assert sortie == "" and not any(comptes.values())


def test_appels_independants(redact):
    """Aucun état gardé entre deux appels : les comptes d'un texte ne débordent pas sur le suivant."""
    premier = redact("password=HKDEVabc12")[1]
    assert redact("Opération locale terminée")[1] != premier
    assert redact("password=HKDEVabc12")[1] == premier


def test_temps_de_calcul(redact):
    """50 ms au plus par texte de 4 096 caractères ; meilleur de 3 essais, pour ne pas mesurer le bruit du poste."""
    commande = [sys.executable, "-B", "-c", CHRONOMETRE, str(API)]
    try:
        sortie = subprocess.run(commande, input=json.dumps(corpus.HOSTILES).encode(), capture_output=True, timeout=60)
    except subprocess.TimeoutExpired as arret:
        lignes = (arret.stdout or b"").decode().splitlines()
        pytest.fail(f"bloqué plus d'une minute ; dernière étape : {lignes[-1] if lignes else 'aucune'}", pytrace=False)
    assert sortie.returncode == 0, sortie.stderr.decode("utf-8", "replace")[-800:]
    mesures = [json.loads(ligne) for ligne in sortie.stdout.decode().splitlines()]
    durees = {m["fin"]: m["duree"] for m in mesures if "fin" in m}
    assert durees.keys() == corpus.HOSTILES.keys()
    lents = {nom: f"{duree * 1000:.0f} ms" for nom, duree in durees.items() if duree > TEMPS_MAX}
    assert not lents


def test_repetitions_sans_libelle(redact):
    valeur = "HKDEVtest9876"
    texte, comptes = redact(f"{valeur} puis password={valeur} et rappel {valeur}")
    assert valeur not in texte
    assert texte == "[SECRET-password] puis password=[SECRET-password] et rappel [SECRET-password]"
    assert comptes == {"password": 3}
    assert redact(texte) == (texte, {})
    assert redact("password=a puis a") == ("password=[SECRET-password] puis [SECRET-password]", {"password": 2})
