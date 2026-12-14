"""Configuration lue dans l'environnement : les noms HK_* sont imposés par le jury."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


def _env(name: str, default: str = ""):
    # repr=False : afficher Settings ne doit révéler aucun secret.
    return field(default_factory=lambda: os.environ.get(name, default), repr=False)


def _env_int(name: str, default: int):
    return field(default_factory=lambda: int(os.environ.get(name, default)))


@dataclass(frozen=True)
class Settings:
    team_slug: str = _env("HK_TEAM_SLUG", "inconnue")
    generator_public_key_b64: str = _env("HK_GENERATOR_PUBLIC_KEY_B64")
    generator_key_fingerprint: str = _env("HK_GENERATOR_KEY_FINGERPRINT")
    jury_token: str = _env("HK_JURY_TOKEN")
    approval_a: str = _env("HK_APPROVAL_A")
    approval_b: str = _env("HK_APPROVAL_B")
    hmac_key: str = _env("HK_HMAC_KEY")
    master_key: str = _env("HK_MASTER_KEY")
    db_name: str = _env("HK_DB_NAME", "hk2026")
    db_user: str = _env("HK_DB_USER", "hk2026")
    db_password: str = _env("HK_DB_PASSWORD")
    minio_user: str = _env("HK_MINIO_ROOT_USER")
    minio_password: str = _env("HK_MINIO_ROOT_PASSWORD")
    hot_retention_hours: int = _env_int("HK_HOT_RETENTION_HOURS", 24)
    worm_retention_days: int = _env_int("HK_WORM_RETENTION_DAYS", 365)
    integrity_interval_s: int = _env_int("HK_INTEGRITY_INTERVAL_SECONDS", 10)
