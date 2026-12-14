"""Pseudonymes et clés par sujet, d'après docs/ARCHITECTURE.md (sections 2 et 5).

Le code est appelé dans un processus séparé, avec des variables HK_* propres à ce test : les réglages lus par
d'autres tests n'interfèrent pas. Seuls des constats (vrai, faux, longueur) en sortent, jamais une clé.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

API = Path(__file__).resolve().parents[2]
SIGNATURES = {
    "redaction.redact": ["text"],
    "redaction.mask_identifiers": ["text", "event"],
    "pseudonyms.pseudo": ["value"],
    "pseudonyms.log_ref": ["log_id"],
    "subject_crypto.encrypt_block": ["key", "batch_id", "items"],
    "subject_crypto.decrypt_block": ["key", "batch_id", "block"],
    "subject_crypto.wrap": ["key"],
    "subject_crypto.unwrap": ["pseudo", "key_id", "wrapped"],
    "key_store.confirm": ["conn", "keys", "stored"],
    "key_store.KeyStore.for_subjects": ["self", "pseudos"],
    "key_store.KeyStore.invalidate": ["self", "pseudos"],
}

LIRE_SIGNATURES = """
import functools, importlib, inspect
for chemin in json.loads(sys.argv[2]):
    module, _, attribut = chemin.partition(".")
    try:
        fonction = functools.reduce(getattr, attribut.split("."), importlib.import_module("app." + module))
        constats[chemin] = list(inspect.signature(fonction).parameters)
    except (ImportError, AttributeError) as erreur:
        constats[chemin] = f"{type(erreur).__name__}: {erreur}"
"""

IDENTIFIANTS = """
from app import hklib, pseudonyms, redaction
cle = os.environ["HK_HMAC_KEY"]
valeurs = ["198.51.100.7", "subject-001", "éric", "2001:db8::1"]
constats["pseudo_hklib"] = all(pseudonyms.pseudo(v) == hklib.pseudonym(cle, v) for v in valeurs)
references = [pseudonyms.log_ref(f"00000000-0000-4000-8000-00000000000{i}") for i in (1, 1, 2)]
constats["log_ref"] = references
evenement = {"src_ip": "198.51.100.7", "dst_ip": "203.0.113.9", "subject_id": "subject-HKDEV-001", "actor": "acteur-HKDEV-002"}
texte = "échec pour subject-HKDEV-001 (acteur-HKDEV-002) depuis 198.51.100.7 vers 203.0.113.9:443, fin"
constats["masque"] = redaction.mask_identifiers(texte, evenement)
constats["neutre"] = redaction.mask_identifiers("Opération locale terminée", evenement)
"""

CHIFFREMENT = """
import uuid
from app import subject_crypto
from app.models import SubjectKey
def refuse(fonction, *arguments):
    try:
        fonction(*arguments)
    except Exception:
        return True
    return False
dek, autre = os.urandom(32), os.urandom(32)
cle = SubjectKey("0123456789abcdef", uuid.uuid4(), dek)
voisine = SubjectKey("fedcba9876543210", uuid.uuid4(), autre)
enveloppe = subject_crypto.wrap(cle)
constats["longueur"] = len(enveloppe)
constats["cle_absente"] = dek not in enveloppe
constats["nonce_neuf"] = enveloppe != subject_crypto.wrap(cle)
constats["aller_retour"] = subject_crypto.unwrap(cle.pseudo, cle.key_id, enveloppe) == cle
constats["autre_sujet_refuse"] = refuse(subject_crypto.unwrap, voisine.pseudo, cle.key_id, enveloppe)
constats["autre_key_id_refuse"] = refuse(subject_crypto.unwrap, cle.pseudo, voisine.key_id, enveloppe)
alteree = enveloppe[:-1] + bytes([enveloppe[-1] ^ 1])
constats["alteration_refusee"] = refuse(subject_crypto.unwrap, cle.pseudo, cle.key_id, alteree)
constats["repr_masque"] = not any(f in repr(cle) for f in (repr(dek)[2:-1], dek.hex()))
lot = uuid.uuid4()
donnees = [[0, "log", "198.51.100.7", "203.0.113.9", "subject-HKDEV-001", "acteur", "action", "texte accentué é"]]
bloc = subject_crypto.encrypt_block(cle, lot, donnees)
constats["bloc_clair"] = "HKDEV" in json.dumps(bloc)
constats["bloc_key_id"] = bloc[0] == str(cle.key_id)
constats["bloc_nonce_neuf"] = bloc[1:] != subject_crypto.encrypt_block(cle, lot, donnees)[1:]
relu = json.loads(json.dumps(bloc))
constats["bloc_relu"] = json.loads(json.dumps(subject_crypto.decrypt_block(cle, lot, relu))) == donnees
constats["bloc_autre_lot_refuse"] = refuse(subject_crypto.decrypt_block, cle, uuid.uuid4(), relu)
constats["bloc_autre_cle_refusee"] = refuse(subject_crypto.decrypt_block, SubjectKey(cle.pseudo, cle.key_id, autre), lot, relu)
efface = SubjectKey(cle.pseudo, cle.key_id, None)
constats["bloc_efface"] = subject_crypto.encrypt_block(efface, lot, donnees) == [str(cle.key_id), None, None]
"""


def constater(script: str) -> dict:
    exemple = (API.parent / ".env.example").read_text(encoding="utf-8")
    variables = dict(re.findall(r"(?m)^(HK_\w+)=(.*?)\s*$", exemple))
    entete = "import json, os, sys\nsys.path.insert(0, sys.argv[1])\nconstats = {}\n"
    resultat = subprocess.run(
        [sys.executable, "-B", "-c", entete + script + "\nprint(json.dumps(constats))", str(API), json.dumps(list(SIGNATURES))],
        capture_output=True, timeout=60, env=os.environ | variables | {"PYTHONIOENCODING": "utf-8"})
    assert resultat.returncode == 0, resultat.stderr.decode("utf-8", "replace")[-1200:]
    return json.loads(resultat.stdout.decode("utf-8").splitlines()[-1])


@pytest.fixture(scope="module")
def signatures() -> dict:
    return constater(LIRE_SIGNATURES)


@pytest.mark.parametrize("chemin", SIGNATURES)
def test_signature_documentee(signatures, chemin):
    assert signatures[chemin] == SIGNATURES[chemin], f"app.{chemin} diffère de docs/ARCHITECTURE.md, section 2"


def test_pseudonymes_et_identifiants():
    constats = constater(IDENTIFIANTS)
    assert constats["pseudo_hklib"], "pseudo(v) doit valoir hklib.pseudonym(HK_HMAC_KEY, v) : le jury recherche cette valeur"
    reference, meme, autre = constats["log_ref"]
    assert re.fullmatch(r"[0-9a-f]{32}", reference) and reference == meme != autre
    for identifiant in ("subject-HKDEV-001", "acteur-HKDEV-002", "198.51.100.7", "203.0.113.9"):
        assert identifiant not in constats["masque"]
    assert constats["neutre"] == "Opération locale terminée"


def test_cles_et_blocs_par_sujet():
    constats = constater(CHIFFREMENT)
    assert constats.pop("longueur") == 1 + 12 + 48, "wrapped_key = version + nonce + AES-256-GCM(clé)"
    assert constats.pop("bloc_clair") is False
    assert not [nom for nom, vrai in constats.items() if not vrai]
