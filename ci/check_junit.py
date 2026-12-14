#!/usr/bin/env python3
"""Refuse un rapport JUnit de pytest vide ou dont des tests sont ignorés faute de vecteurs officiels.

    python ci/check_junit.py rapport.xml
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET

VECTOR_MARKERS = ("hk_kit_vectors", "test-vectors", "vecteur")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    cases = list(ET.parse(sys.argv[1]).getroot().iter("testcase"))
    blocking = executed = 0
    for case in cases:
        skipped = case.find("skipped")
        if skipped is None:
            executed += 1
            continue
        reason = f"{skipped.get('message') or ''} {skipped.text or ''}"
        missing_vectors = any(marker in reason.lower() for marker in VECTOR_MARKERS)
        blocking += missing_vectors
        level = "ERREUR" if missing_vectors else "avertissement"
        print(f"{level} : {case.get('classname')}::{case.get('name')} ignoré ({skipped.get('message')})")
    print(f"{len(cases)} tests, {executed} exécutés, {blocking} ignorés faute de vecteurs")
    if not executed:
        print("ERREUR : aucun test exécuté")
    return 1 if blocking or not executed else 0


if __name__ == "__main__":
    sys.exit(main())
