"""Sérialisation unique dans le processus de calcul, avant toute réplication."""

from __future__ import annotations

from datetime import datetime

from .hklib import canonical_json, sha256_hex
from .models import Envelope

COLUMNS = ["i", "log_ref", "timestamp", "source_type", "source_node", "status", "event_type", "block"]


def build(env: Envelope, received: datetime, cleaned: dict, leaves: list[bytes], root: str,
          fingerprint: str, public_key: str, signature: str) -> dict:
    common = {"batch_id": str(env.batch_id), "payload_hash": env.payload_hash, "merkle_root": root}
    fields = {**common, "format": "brothers.archive/1", "created_at": env.created_at, "received_at": received.isoformat(),
              "source_module": env.source_module, "event_count": env.event_count, "columns": COLUMNS}
    # Les tableaux de _clean sont déjà du JSON canonique. Éviter de les décoder et réencoder.
    encoded = {name: canonical_json(value) for name, value in fields.items()}
    encoded.update(events=cleaned["archive_events"], blocks=cleaned["archive_blocks"])
    body = b"{" + b",".join(canonical_json(k) + b":" + encoded[k] for k in sorted(encoded)) + b"}"
    digest = sha256_hex(body)
    manifest = canonical_json({
        **common, "format": "brothers.manifest/1", "object_key": f"batches/{env.batch_id}.json",
        "object_sha256": digest, "object_size": len(body), "leaves": [leaf.hex() for leaf in leaves],
        "key_fingerprint": fingerprint, "public_key": public_key, "signature": signature,
    })
    return dict(object_bytes=body, manifest_bytes=manifest, object_sha256=digest, manifest_sha256=sha256_hex(manifest))
