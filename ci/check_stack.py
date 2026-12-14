#!/usr/bin/env python3
"""Attend que /health réponde « healthy », puis vérifie les noms de métriques exposés par /metrics.

    python ci/check_stack.py [--base-url URL] [--timeout SECONDES]

Sans --base-url, le port est lu dans le .env du dépôt (HK_PUBLIC_PORT).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACTS = {"metrics-required.txt": 14, "metrics-dashboard.txt": 15}


def fetch(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def default_base_url() -> str:
    env = (HERE.parent / ".env").read_text(encoding="utf-8")
    match = re.search(r"(?m)^HK_PUBLIC_PORT=(\d+)\s*$", env)
    if not match:
        raise SystemExit("ERREUR : HK_PUBLIC_PORT absent de .env")
    return f"http://localhost:{match.group(1)}"


def wait_healthy(base_url: str, timeout: float) -> bool:
    start = time.monotonic()
    last = None
    while time.monotonic() - start < timeout:
        try:
            code, body = fetch(f"{base_url}/health")
            payload = json.loads(body)
            healthy = code == 200 and payload["status"] == "healthy"
            state = f"HTTP {code} {body[:500]}"
        except (OSError, ValueError, KeyError, TypeError) as exc:
            healthy, state = False, type(exc).__name__
        if healthy:
            print(f"/health : healthy après {time.monotonic() - start:.0f} s")
            return True
        last = state
        time.sleep(2)
    print(f"ERREUR : /health n'est pas healthy après {timeout:.0f} s ; dernier état : {last}")
    return False


def check_metrics(base_url: str) -> bool:
    code, text = fetch(f"{base_url}/metrics")
    passed = code == 200
    for filename, expected in CONTRACTS.items():
        names = (HERE / "contracts" / filename).read_text(encoding="utf-8").split()
        if len(names) != expected:
            raise SystemExit(f"ERREUR : {filename} contient {len(names)} noms, {expected} attendus")
        # Même règle que le validateur public du kit : une ligne HELP, TYPE ou une série.
        missing = [n for n in names if not re.search(rf"(?m)^(?:#\s+(?:HELP|TYPE)\s+)?{re.escape(n)}(?:\{{|\s)", text)]
        print(f"/metrics HTTP {code}, {filename} : {expected - len(missing)}/{expected}, absentes : {missing}")
        passed = passed and not missing
    return passed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url")
    parser.add_argument("--timeout", type=float, default=300)
    args = parser.parse_args()
    base_url = (args.base_url or default_base_url()).rstrip("/")
    return 0 if wait_healthy(base_url, args.timeout) and check_metrics(base_url) else 1


if __name__ == "__main__":
    sys.exit(main())
