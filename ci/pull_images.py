#!/usr/bin/env python3
"""Tire les images du kit par digest et leur donne le nom local attendu par docker-compose.yml.

    python ci/pull_images.py [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

LOCK = Path(__file__).resolve().parent / "images.lock.json"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
EXPECTED_IMAGES = 9
ATTEMPTS = 3


def pull(source: str, platform: str) -> None:
    for attempt in range(1, ATTEMPTS + 1):
        if subprocess.run(["docker", "pull", "--quiet", "--platform", platform, source]).returncode == 0:
            return
        print(f"échec {attempt}/{ATTEMPTS} : {source}", flush=True)
        if attempt < ATTEMPTS:
            time.sleep(10 * attempt)
    raise SystemExit(f"ERREUR : impossible de tirer {source}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="afficher sans appeler Docker")
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    images = lock["images"]
    if len(images) != EXPECTED_IMAGES:
        raise SystemExit(f"ERREUR : {len(images)} images dans {LOCK.name}, {EXPECTED_IMAGES} attendues")
    for image in images:
        if not DIGEST.fullmatch(image["amd64_digest"]):
            raise SystemExit(f"ERREUR : digest invalide pour {image['name']}")
        source = f"{image['ref'].rpartition(':')[0]}@{image['amd64_digest']}"
        print(f"{source} -> {image['local_ref']}", flush=True)
        if not args.dry_run:
            pull(source, lock["platform"])
            subprocess.run(["docker", "tag", source, image["local_ref"]], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
