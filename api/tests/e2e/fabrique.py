"""Fabrique de lots frais pour les tests boîte noire de POST /ingest/batch.

Chaque défaut peut être introduit seul ou combiné ; tous les autres contrôles restent valides,
pour que le code et la cause observés désignent sans ambiguïté le contrôle qui a refusé le lot.
Aucun accès réseau ici : ce module se vérifie hors ligne (test_e2e_fabrique.py).
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import uuid
from collections.abc import Collection
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app import hklib  # noqa: E402

# Les 7 contrôles, dans l'ordre du sujet, avec le code HTTP attendu.
CODES = {"structure": 422, "pow": 429, "hash": 422, "key": 403, "signature": 403, "clock": 422, "replay": 409}
ORDRE = tuple(CODES)

# Clé DEV publique du kit, dérivée comme dans KIT/generator-dev/hk2026_generator.py.
CLE_DEV = ec.derive_private_key(int("1f" * 32, 16), ec.SECP256R1())
CLE_PIRATE = ec.generate_private_key(ec.SECP256R1())
CLE_TIERCE = ec.generate_private_key(ec.SECP256R1())

_decalage = timedelta(0)


def regler_horloge(decalage_secondes: float) -> None:
    """Aligne les dates produites sur l'horloge du serveur (la machine virtuelle de Docker peut dériver)."""
    global _decalage
    _decalage = timedelta(seconds=decalage_secondes)


def horodatage(ecart_secondes: float = 0, zone: tzinfo = UTC, precision: str = "seconds") -> str:
    instant = datetime.now(UTC) + _decalage + timedelta(seconds=ecart_secondes)
    return instant.astimezone(zone).isoformat(timespec=precision).replace("+00:00", "Z")


def cle_publique_b64(cle: ec.EllipticCurvePrivateKey) -> str:
    der = cle.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def signer(cle: ec.EllipticCurvePrivateKey, logs: Any) -> str:
    return base64.b64encode(cle.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))).decode("ascii")


def chercher_nonce(defi: str, empreinte: str, minimum: int, maximum: int = 256, depart: int = 0) -> int:
    """Premier nonce dont le digest a entre `minimum` et `maximum` bits de tête à zéro."""
    nonce = depart
    while not minimum <= hklib.leading_zero_bits(hklib.pow_digest(defi, empreinte, nonce)) <= maximum:
        nonce += 1
    return nonce


def evenement(index: int = 0, **champs: Any) -> dict[str, Any]:
    return {
        "log_id": str(uuid.uuid4()),
        "timestamp": horodatage(),
        "source_type": ("http", "ssh", "db")[index % 3],
        "source_node": f"node-{index % 6 + 1:02d}",
        "src_ip": f"198.51.100.{index % 254 + 1}",
        "dst_ip": f"203.0.113.{index % 254 + 1}",
        "subject_id": f"subject-{index % 80 + 1:03d}",
        "actor": f"user-{index % 40 + 1:03d}",
        "action": "read_profile",
        "status": 200,
        "free_text": "Opération locale terminée",
        "event_type": "normal",
    } | champs


def evenements(nombre: int, marqueur: str | None = None) -> list[dict[str, Any]]:
    champs = {}
    if marqueur:
        champs = {"free_text": f"note {marqueur}", "subject_id": f"s-{marqueur}", "actor": f"a-{marqueur}"}
    return [evenement(i, **champs) for i in range(nombre)]


def fabriquer(
    *,
    defauts: Collection[str] = (),
    nombre: int = 3,
    logs: Any = None,
    marqueur: str | None = None,
    batch_id: str | None = None,
    created_at: str | None = None,
    source_module: str = "e2e-brothers",
    defi: str | None = None,
    difficulte: int = 6,
    bits: tuple[int, int] | None = None,
    depart_nonce: int = 0,
) -> dict[str, Any]:
    """Lot scellé. `difficulte` est la valeur annoncée, `bits` l'intervalle du travail réellement fourni.

    Le défaut « replay » exige le batch_id d'un lot déjà accepté. Les autres défauts :
    structure (champ en trop), pow (5 bits au plus), hash (annonce fausse, PoW valide sur l'annonce),
    key (autre clé P-256, signature cohérente), signature (clé de confiance, signé par une autre), clock (-300 s).
    """
    inconnus = set(defauts) - set(ORDRE)
    if inconnus:
        raise ValueError(f"défauts inconnus : {sorted(inconnus)}")
    if "replay" in defauts and batch_id is None:
        raise ValueError("le défaut « replay » exige le batch_id d'un lot déjà accepté")
    if logs is None:
        logs = evenements(nombre, marqueur)
    canonique = hklib.canonical_json(logs)
    empreinte = hklib.sha256_hex(canonique + b" " if "hash" in defauts else canonique)

    publique = signataire = CLE_DEV
    if "key" in defauts:
        publique = signataire = CLE_PIRATE
    if "signature" in defauts:
        signataire = CLE_TIERCE

    if "pow" in defauts:
        bits = (0, 5)
    minimum, maximum = bits or (difficulte, 256)
    defi = defi if defi is not None else f"e2e-{secrets.token_hex(12)}"
    lot = {
        "batch_id": batch_id or str(uuid.uuid4()),
        "created_at": created_at or horodatage(-300 if "clock" in defauts else 0),
        "source_module": source_module,
        "public_key": cle_publique_b64(publique),
        "payload_hash": empreinte,
        "signature": signer(signataire, logs),
        "pow_challenge": defi,
        "pow_nonce": chercher_nonce(defi, empreinte, minimum, maximum, depart_nonce),
        "pow_difficulty": difficulte,
        "logs": logs,
    }
    if "structure" in defauts:
        lot["champ_inattendu"] = "valeur"
    return lot


def resceller(lot: dict[str, Any], *, signature: bool = False) -> dict[str, Any]:
    """Recalcule hash et PoW après modification des logs ; garde l'ancienne signature sauf demande contraire."""
    empreinte = hklib.payload_hash(lot["logs"])
    nonce = chercher_nonce(lot["pow_challenge"], empreinte, lot["pow_difficulty"])
    nouveau = lot | {"payload_hash": empreinte, "pow_nonce": nonce}
    if signature:
        nouveau["signature"] = signer(CLE_DEV, lot["logs"])
    return nouveau


def octets(lot: Any, **options: Any) -> bytes:
    return json.dumps(lot, **({"ensure_ascii": False} | options)).encode("utf-8")
