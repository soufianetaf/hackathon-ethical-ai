"""Contrôle hors ligne de la fabrique : chaque lot a exactement les défauts demandés, et aucun autre."""

import json
import re
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path

import fabrique as f
import pytest

pytestmark = pytest.mark.hors_ligne

CHAMPS_LOT = {"batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
              "pow_challenge", "pow_nonce", "pow_difficulty", "logs"}
CHAMPS_EVENEMENT = {"log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                    "actor", "action", "status", "free_text", "event_type"}
EMPREINTE_DEV = "d1c90cffe462bc92086e78e181b40a7f3b83435ce1d95ac2df8ce6ba4149adba"  # publique, .env.example du kit


def defauts_constates(lot: dict, deja_acceptes: set[str], bits_exiges: int = 6) -> set[str]:
    """Évalue les 7 contrôles indépendamment les uns des autres, avec hklib."""
    constates = set()
    if set(lot) != CHAMPS_LOT or not 1 <= len(lot["logs"]) <= 500:
        constates.add("structure")
    if not f.hklib.pow_ok(lot["pow_challenge"], lot["payload_hash"], lot["pow_nonce"], bits_exiges):
        constates.add("pow")
    if f.hklib.payload_hash(lot["logs"]) != lot["payload_hash"]:
        constates.add("hash")
    if f.hklib.key_fingerprint(lot["public_key"]) != EMPREINTE_DEV:
        constates.add("key")
    # Signature jugée avec la clé annoncée : un lot du pirate, cohérent avec lui-même, n'a que le défaut « key ».
    if not f.hklib.verify_signature(f.hklib.load_public_key(lot["public_key"]), lot["logs"], lot["signature"]):
        constates.add("signature")
    if abs((datetime.now(UTC) - datetime.fromisoformat(lot["created_at"])).total_seconds()) >= 120:
        constates.add("clock")
    if lot["batch_id"] in deja_acceptes:
        constates.add("replay")
    return constates


TOUTES = [c for taille in range(8) for c in combinations(f.ORDRE, taille)]


@pytest.mark.parametrize("defauts", TOUTES, ids=lambda d: "+".join(d) or "aucun")
def test_defauts_exactement_ceux_demandes(defauts):
    connu = f.fabriquer()["batch_id"]
    lot = f.fabriquer(defauts=defauts, batch_id=connu if "replay" in defauts else None)
    assert defauts_constates(json.loads(f.octets(lot)), {connu}) == set(defauts)


@pytest.mark.parametrize("difficulte", [6, 8])
@pytest.mark.parametrize("nombre", [1, 500])
def test_lot_conforme_aux_contrats(difficulte, nombre):
    lot = f.fabriquer(difficulte=difficulte, nombre=nombre, marqueur="MARQUEUR0123456789abcdef")
    assert defauts_constates(lot, set(), difficulte) == set()
    assert len(lot["logs"]) == nombre
    assert re.fullmatch(r"[0-9a-f]{64}", lot["payload_hash"])
    assert re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", lot["public_key"]) and 80 <= len(lot["public_key"]) <= 1024
    assert re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", lot["signature"]) and 80 <= len(lot["signature"]) <= 256
    assert 8 <= len(lot["pow_challenge"]) <= 128 and lot["pow_difficulty"] == difficulte
    for evenement in lot["logs"]:
        assert set(evenement) == CHAMPS_EVENEMENT
        assert len(evenement["subject_id"]) <= 128 and len(evenement["actor"]) <= 128


def test_lots_uniques():
    assert len({f.fabriquer(nombre=1)["batch_id"] for _ in range(50)}) == 50


def test_travail_fourni_independant_de_la_difficulte_annoncee():
    for bits in ((0, 0), (5, 5), (6, 7)):
        lot = f.fabriquer(difficulte=8, bits=bits)
        digest = f.hklib.pow_digest(lot["pow_challenge"], lot["payload_hash"], lot["pow_nonce"])
        assert lot["pow_difficulty"] == 8 and bits[0] <= f.hklib.leading_zero_bits(digest) <= bits[1]


def test_modification_apres_signature():
    lot = f.fabriquer()
    lot["logs"][0]["status"] = 500
    assert defauts_constates(lot, set()) == {"hash", "signature"}
    assert defauts_constates(f.resceller(lot), set()) == {"signature"}
    assert defauts_constates(f.resceller(lot, signature=True), set()) == set()


def test_contrats_du_kit_inchanges():
    """Les champs et bornes utilisés par ces tests sont bien ceux des schémas officiels."""
    contrats = next((c for p in Path(__file__).resolve().parents for c in p.glob("*/KIT/contracts")), None)
    if contrats is None:
        pytest.skip("schémas du kit absents de cette machine")
    lot = json.loads((contrats / "batch.schema.json").read_text(encoding="utf-8"))
    evenement = json.loads((contrats / "event.schema.json").read_text(encoding="utf-8"))
    assert set(lot["required"]) == set(lot["properties"]) == CHAMPS_LOT
    assert set(evenement["required"]) == set(evenement["properties"]) == CHAMPS_EVENEMENT
    assert lot["additionalProperties"] is evenement["additionalProperties"] is False
    assert (lot["properties"]["logs"]["minItems"], lot["properties"]["logs"]["maxItems"]) == (1, 500)
    bornes = {nom: (p.get("minLength"), p["maxLength"]) for nom, p in evenement["properties"].items() if "maxLength" in p}
    assert bornes == {"source_node": (1, 64), "src_ip": (2, 45), "dst_ip": (2, 45), "subject_id": (1, 128),
                      "actor": (1, 128), "action": (1, 512), "free_text": (None, 4096)}
