#!/usr/bin/env python3
"""Contrôle l'archive produite par remettre.py : dossier racine, empreinte, fichiers requis et interdits.

    python ci/check_archive.py <dossier>.zip

Le dossier racine attendu et le fichier .sha256 se déduisent du nom de l'archive.
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

from check_secrets import forbidden_name

REQUIRED = ("README.md", "PREUVES.md", "docker-compose.yml", ".env.example",
            "api/Dockerfile", "api/requirements.txt", "api/app/main.py")
REQUIRED_PREFIXES = ("vendor/wheels/", "db/migrations/", "monitoring/grafana/jury/")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    archive = Path(sys.argv[1])
    root = f"{archive.stem}/"
    with zipfile.ZipFile(archive) as content:
        names = content.namelist()
        corrupted = content.testzip()
    inside = {name.removeprefix(root) for name in names if name.startswith(root)}
    problems = [f"hors de {root} : {name}" for name in names if not name.startswith(root)]
    problems += [f"absent : {name}" for name in REQUIRED if name not in inside]
    problems += [f"dossier vide : {prefix}" for prefix in REQUIRED_PREFIXES if not any(n.startswith(prefix) for n in inside)]
    problems += [f"interdit : {name}" for name in sorted(inside) if forbidden_name(name)]
    if corrupted:
        problems.append(f"entrée corrompue : {corrupted}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if archive.with_suffix(".sha256").read_text(encoding="utf-8") != f"{digest}  {archive.name}\n":
        problems.append("le fichier .sha256 ne correspond pas à l'archive")
    for problem in problems:
        print(f"ERREUR : {problem}")
    print(f"{archive.name} : {len(names)} fichiers, SHA-256 {digest}, {len(problems)} problème(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
