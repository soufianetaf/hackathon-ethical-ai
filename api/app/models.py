"""Types partagés entre les modules. Ils sont immuables : personne ne modifie un lot en route."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

# Les 7 causes de refus, dans l'ordre des contrôles, avec le code HTTP imposé par le sujet.
HTTP_CODES = {"structure": 422, "pow": 429, "hash": 422, "key": 403, "signature": 403, "clock": 422, "replay": 409}


@dataclass(frozen=True, slots=True)
class SubjectKey:
    """Clé de chiffrement d'une personne. `dek` ne s'affiche jamais ; None veut dire « personne effacée »."""

    pseudo: str
    key_id: UUID
    dek: bytes | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class Envelope:
    """Les champs du lot utiles au récepteur ; jamais le contenu des événements."""

    batch_id_raw: str       # texte exact reçu : c'est lui qui entre dans le hash de garde
    batch_id: UUID          # forme normalisée : changer la casse ne contourne pas le contrôle du rejeu
    created_at: str
    source_module: str
    payload_hash: str       # valeur ANNONCÉE, pas encore vérifiée
    pow_challenge: str
    pow_nonce: int
    pow_difficulty: int     # valeur annoncée : sert au hash de garde, JAMAIS au contrôle
    event_count: int
    # Identifiants en clair, le temps de trouver les clés : jamais affichés, et vidés dans Prepared.
    subject_ids: frozenset[str] = field(default=frozenset(), repr=False)


@dataclass(frozen=True, slots=True)
class BatchContext:
    """Ce que le processus de calcul ne peut pas savoir seul."""

    received_at: datetime
    trusted_fingerprint: str
    subject_keys: dict[str, SubjectKey]  # pseudonyme -> clé, pour chaque sujet du lot


@dataclass(frozen=True, slots=True)
class Rejected:
    cause: str

    @property
    def http_code(self) -> int:
        return HTTP_CODES[self.cause]


@dataclass(frozen=True, slots=True)
class Prepared:
    """Un lot qui a passé les contrôles 1 à 6 et attend le contrôle 7 (rejeu) dans la transaction.

    Ne jamais y mettre un événement en clair. Le lot nettoyé est prêt pour COPY et la réplication.
    """

    envelope: Envelope
    key_fingerprint: str
    public_key: bytes
    signature: bytes
    merkle_root: str
    received_at: datetime
    pow_required: int
    redactions: dict[str, int]                   # secrets masqués, par genre
    rows_copy: bytes = field(repr=False)         # lignes de la table `events`, au format texte de COPY
    object_bytes: bytes = field(repr=False)
    manifest_bytes: bytes = field(repr=False)
    object_sha256: str
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class Accepted:
    seq: int
    current_hash: str


@dataclass(frozen=True, slots=True)
class Replay:
    """Ce batch_id a déjà été accepté."""


@dataclass(frozen=True, slots=True)
class StaleKeys:
    """Des clés ont changé pendant la préparation (effacement) : rien n'est écrit, le lot est à préparer de nouveau."""

    pseudos: frozenset[str]
