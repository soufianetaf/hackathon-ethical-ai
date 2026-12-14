#!/usr/bin/env python3
"""Crée un .env jetable à partir de .env.example, avec des secrets aléatoires.

    python ci/prepare_env.py [racine du dépôt]

Refuse d'écraser un .env existant. Les valeurs ne sont pas affichées ; sur GitHub Actions elles
sont déclarées au masquage des journaux.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    lines, generated = [], []
    for line in (root / ".env.example").read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and value.startswith("change-me"):
            generated.append(secrets.token_hex(24))
            line = f"{key}={generated[-1]}"
        lines.append(line)
    if not generated:
        print("ERREUR : aucune valeur « change-me » dans .env.example")
        return 1
    try:
        with (root / ".env").open("x", encoding="utf-8", newline="\n") as output:
            output.write("\n".join(lines) + "\n")
    except FileExistsError:
        print("ERREUR : .env existe déjà, il n'est pas remplacé")
        return 1
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for value in generated:
            print(f"::add-mask::{value}")
    print(f".env créé, {len(generated)} secrets aléatoires")
    return 0


if __name__ == "__main__":
    sys.exit(main())
