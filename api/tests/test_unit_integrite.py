"""Vérifications locales des chaînes et de la restauration, sans conteneurs."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import audit, hklib, integrity  # noqa: E402


def test_audit_modifie():
    parent = hklib.GENESIS_HASH
    content = (datetime.now(timezone.utc), "restore", None, None, None, "success", {"incident": 7})
    child = audit.digest(parent, *content)
    assert audit.valid([(parent, child, *content)])
    assert not audit.valid([(parent, child, *content[:-1], {"incident": 8})])


def test_source_incorrecte_interdite(monkeypatch):
    monkeypatch.setattr(integrity, "read_bytes", lambda *args: b"incorrect")
    clients = {"n2": object(), "n1": SimpleNamespace(put_object=lambda *a: pytest.fail("écriture interdite"))}
    with pytest.raises(ValueError, match="Source invalide"):
        integrity.restore(clients, "lot", "version", hklib.sha256_hex(b"original"))
    with pytest.raises(ValueError, match="Version"):
        integrity.restore(clients, "lot", None, "")
