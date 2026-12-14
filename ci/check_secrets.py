#!/usr/bin/env python3
"""Échoue si un fichier suivi par git est un fichier de secrets ou contient une vraie clé privée.

    python ci/check_secrets.py [racine du dépôt]

Les clés factices des tests sont admises si le marqueur HKDEV figure DANS le bloc, entre son
en-tête et sa fin. Le contenu trouvé n'est jamais affiché : seulement le fichier et la ligne.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

FORBIDDEN_SUFFIXES = {".key", ".p12", ".pfx", ".pem"}
FORBIDDEN_NAMES = {"id_rsa", "id_ed25519"}
DUMMY_MARKER = b"HKDEV"
HEADER = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
BLOCK_END = re.compile(rb"-----(?:END|BEGIN) ")
# Une ligne PEM fait 64 caractères ; une suite aussi longue ne se trouve pas dans une simple regex ou phrase.
KEY_MATERIAL = re.compile(rb"[A-Za-z0-9+/=]{40,}")
MAX_BLOCK = 16_384
UNCLOSED_WINDOW = 200


def forbidden_name(relative: str) -> bool:
    path = PurePosixPath(relative)
    name = path.name.lower()
    is_env = name == ".env" or (name.startswith(".env.") and name != ".env.example")
    return is_env or name in FORBIDDEN_NAMES or path.suffix.lower() in FORBIDDEN_SUFFIXES


def private_key_lines(data: bytes) -> list[int]:
    """Numéros de ligne des blocs de clé privée qui ne sont pas des clés factices."""
    lines = []
    for header in HEADER.finditer(data):
        end = BLOCK_END.search(data, header.end(), header.end() + MAX_BLOCK)
        body = data[header.end():end.start() if end else header.end() + UNCLOSED_WINDOW]
        if DUMMY_MARKER not in body and KEY_MATERIAL.search(body):
            lines.append(data.count(b"\n", 0, header.start()) + 1)
    return lines


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    listing = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True).stdout
    tracked = [name for name in listing.decode("utf-8").split("\0") if name]
    if not tracked:
        print("ERREUR : aucun fichier suivi par git, rien n'a été contrôlé")
        return 2
    problems = []
    for relative in tracked:
        if forbidden_name(relative):
            problems.append(f"{relative} : fichier de secrets interdit")
        path = root / relative
        if path.is_file() and not path.is_symlink():
            problems += [f"{relative}:{line} : bloc de clé privée" for line in private_key_lines(path.read_bytes())]
    for problem in problems:
        print(f"ERREUR : {problem}")
    print(f"{len(tracked)} fichiers suivis contrôlés, {len(problems)} problème(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
