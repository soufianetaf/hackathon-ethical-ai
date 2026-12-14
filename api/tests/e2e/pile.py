"""Accès à la pile comme le fera le jury : HTTP public, psql dans « hot », client MinIO dans « api ».

Toutes les commandes Docker de ce module sont des lectures (exec de consultation, logs) et passent par
`docker compose` dans le dossier du dépôt : seuls les conteneurs du projet sont visés.
Aucune valeur de .env n'est affichée ; le pseudonyme attendu est calculé dans le conteneur.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import fabrique
from prometheus_client.parser import text_string_to_metric_families

DEPOT = Path(__file__).resolve().parents[3]
PSQL = 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAXq -v ON_ERROR_STOP=1'
HEX16 = re.compile(r"[0-9a-f]{16}")

SCRIPT_MINIO = """
import hashlib, json, os
from minio import Minio
resultat = {}
for noeud, hote in (("n1", "warm-n1"), ("n2", "cold-n2"), ("n3", "cold-n3")):
    client = Minio(hote + ":9000", os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
    noms = sorted(f"{o.object_name}@{o.version_id}" for o in client.list_objects("logs", recursive=True, include_version=True))
    resultat[noeud] = {"versions": len(noms), "empreinte": hashlib.sha256("\\n".join(noms).encode()).hexdigest()}
print(json.dumps(resultat))
"""

# Le corps du lot remplace @CORPS@ en Base64.
SCRIPT_ENVOI_INTERNE = """
import base64, hashlib, hmac, json, os, urllib.error, urllib.request
corps = base64.b64decode("@CORPS@")
requete = urllib.request.Request("http://127.0.0.1:8080/ingest/batch", data=corps, method="POST",
                                 headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(requete, timeout=20) as reponse:
        code = reponse.status
except urllib.error.HTTPError as erreur:
    code = erreur.code
message = json.loads(corps)["source_module"] + "|127.0.0.1"
attendu = hmac.new(os.environ["HK_HMAC_KEY"].encode(), message.encode(), hashlib.sha256).hexdigest()[:16]
print(json.dumps({"code": code, "pseudo_attendu": attendu}))
"""


@dataclass
class Reponse:
    code: int  # 0 = connexion coupée par le serveur
    corps: bytes
    duree: float

    @property
    def acceptee(self) -> bool:
        return self.code in (200, 202)


@dataclass
class Etat:
    custody: int
    events: int
    rejections: int
    dernier_rejet: int
    nouveaux_rejets: list[dict[str, Any]] = field(default_factory=list)


def attendre(lire: Callable[[], Any], condition: Callable[[Any], bool], delai: float = 5.0, pas: float = 0.2) -> Any:
    """Relit jusqu'à ce que la condition soit vraie ; rend la dernière valeur lue, que la condition le soit ou non."""
    limite = time.monotonic() + delai
    while True:
        valeur = lire()
        if condition(valeur) or time.monotonic() >= limite:
            return valeur
        time.sleep(pas)


def lire_env(nom: str) -> str:
    texte = (DEPOT / ".env").read_text(encoding="utf-8")
    trouve = re.search(rf"(?m)^{re.escape(nom)}=(.*?)\s*$", texte)
    if not trouve:
        raise RuntimeError(f"{nom} absent de .env")
    return trouve.group(1).strip("\"'")


def litteral(texte: str) -> str:
    return "'" + texte.replace("'", "''") + "'"


class Pile:
    def __init__(self) -> None:
        self.hote, self.port = "127.0.0.1", int(lire_env("HK_PUBLIC_PORT"))

    # --- HTTP -------------------------------------------------------------------------------------

    def connexion(self, delai: float = 30) -> http.client.HTTPConnection:
        return http.client.HTTPConnection(self.hote, self.port, timeout=delai)

    def requete(self, methode: str, chemin: str, corps: bytes | None = None, *, coupure_admise: bool = False,
                connexion: http.client.HTTPConnection | None = None) -> Reponse:
        """Une connexion neuve par requête (sauf `connexion`) : jamais de renvoi caché qui fausserait les compteurs."""
        lien = connexion or self.connexion()
        entetes = {"Content-Type": "application/json"} if corps is not None else {}
        debut = time.perf_counter()
        try:
            try:
                lien.request(methode, chemin, body=corps, headers=entetes)
            except OSError:
                if not coupure_admise:
                    raise
            try:
                reponse = lien.getresponse()
                return Reponse(reponse.status, reponse.read(), time.perf_counter() - debut)
            except (OSError, http.client.HTTPException):
                if not coupure_admise:
                    raise
                return Reponse(0, b"", time.perf_counter() - debut)
        finally:
            if connexion is None:
                lien.close()

    def envoyer(self, lot: bytes | dict[str, Any], **options: Any) -> Reponse:
        corps = lot if isinstance(lot, bytes) else fabrique.octets(lot)
        return self.requete("POST", "/ingest/batch", corps, **options)

    def metriques(self) -> dict[tuple[str, tuple[tuple[str, str], ...]], float]:
        reponse = self.requete("GET", "/metrics")
        assert reponse.code == 200, f"/metrics répond {reponse.code}"
        familles = text_string_to_metric_families(reponse.corps.decode("utf-8"))
        return {(s.name, tuple(sorted(s.labels.items()))): s.value for f in familles for s in f.samples}

    # --- Docker, en lecture -----------------------------------------------------------------------

    def compose(self, *arguments: str, entree: str = "", delai: float = 120) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
        commande = ["docker", "compose", "--project-directory", str(DEPOT), *arguments]
        resultat = subprocess.run(commande, input=entree.encode("utf-8"), capture_output=True, timeout=delai, env=env, cwd=DEPOT)
        if resultat.returncode:
            raise RuntimeError(f"docker compose {arguments[0]} a échoué : {resultat.stderr.decode('utf-8', 'replace')[-800:]}")
        return resultat.stdout.decode("utf-8", "replace")

    def sql(self, requete: str) -> str:
        return self.compose("exec", "-T", "hot", "sh", "-c", PSQL, entree=requete + ";\n").strip()

    def sql_json(self, requete: str) -> Any:
        return json.loads(self.sql(requete))

    def python_api(self, script: str) -> Any:
        return json.loads(self.compose("exec", "-T", "api", "python", "-", entree=script))

    def journaux(self) -> str:
        """Journaux récents de tous les services du projet : PostgreSQL aussi peut recopier une valeur refusée."""
        return self.compose("logs", "--no-color", "--since", "15m")

    def decalage_horloge(self) -> float:
        avant = time.time()
        serveur = float(self.sql("SELECT extract(epoch FROM clock_timestamp())"))
        return serveur - (avant + time.time()) / 2

    # --- constats ---------------------------------------------------------------------------------

    def etat(self, depuis: int = 2**62) -> Etat:
        """Compteurs des trois tables, plus les refus enregistrés après l'identifiant `depuis`."""
        return Etat(**self.sql_json(
            "SELECT json_build_object("
            "'custody', (SELECT count(*) FROM custody), 'events', (SELECT count(*) FROM events),"
            "'rejections', (SELECT count(*) FROM rejections), 'dernier_rejet', (SELECT coalesce(max(id), 0) FROM rejections),"
            "'nouveaux_rejets', (SELECT coalesce(json_agg(r ORDER BY r.id), '[]') FROM rejections r"
            f" WHERE r.id > {int(depuis)}))"
        ))

    def maillon(self, batch_id: str) -> dict[str, Any] | None:
        return self.sql_json(
            f"SELECT coalesce((SELECT row_to_json(c) FROM custody c WHERE c.batch_id = {litteral(batch_id)}::uuid), 'null')"
        )

    def chaine(self) -> list[dict[str, Any]]:
        return self.sql_json("SELECT coalesce(json_agg(c ORDER BY c.seq), '[]') FROM custody c")

    def nombre_evenements(self, batch_id: str) -> int:
        return int(self.sql(f"SELECT count(*) FROM events WHERE batch_id = {litteral(batch_id)}::uuid"))

    def minio_stable(self, delai: float = 30) -> dict[str, Any]:
        """Versions présentes dans N1, N2, N3, une fois finies les copies des lots acceptés auparavant."""
        precedent = self.python_api(SCRIPT_MINIO)
        limite = time.monotonic() + delai
        while time.monotonic() < limite:
            time.sleep(1)
            courant = self.python_api(SCRIPT_MINIO)
            if courant == precedent:
                return courant
            precedent = courant
        raise AssertionError(f"le contenu de MinIO change encore après {delai:.0f} s : un autre client écrit-il ?")

    def tables_contenant(self, marqueur: str) -> dict[str, int]:
        """Toutes les tables du schéma public, y compris celles ajoutées au socle ; bytea compris (forme hexadécimale)."""
        motif = " OR ".join(f"t::text LIKE '%{m}%'" for m in (marqueur, marqueur.encode().hex()))
        lignes = self.sql(
            "SELECT table_name || '=' || (xpath('/row/c/text()', query_to_xml("
            f"format('SELECT count(*) AS c FROM %I t WHERE ', table_name) || {litteral(motif)}, false, true, '')))[1]::text"
            " FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
        ).splitlines()
        comptes = dict(ligne.rsplit("=", 1) for ligne in lignes)
        assert {"events", "custody", "rejections"} <= comptes.keys(), "tables du socle introuvables"
        return {table: int(n) for table, n in comptes.items() if int(n)}

    def envoyer_depuis_conteneur(self, lot: dict[str, Any]) -> dict[str, Any]:
        """Envoi par la boucle locale du conteneur : l'IP de connexion, donc le pseudonyme, est connue exactement."""
        return self.python_api(SCRIPT_ENVOI_INTERNE.replace("@CORPS@", base64.b64encode(fabrique.octets(lot)).decode()))

    # --- exigences du sujet -----------------------------------------------------------------------

    def exiger_accepte(self, lot: dict[str, Any], corps: bytes | None = None) -> dict[str, Any]:
        """Lot accepté, réponse JSON, maillon déjà écrit dans custody quand la réponse arrive."""
        reponse = self.envoyer(corps if corps is not None else lot)
        assert reponse.acceptee, f"lot valide refusé : HTTP {reponse.code} {reponse.corps[:300]!r}"
        json.loads(reponse.corps)
        maillon = self.maillon(lot["batch_id"])
        assert maillon, "lot accepté sans maillon dans custody au moment de la réponse"
        assert maillon["event_count"] == len(lot["logs"])
        assert maillon["payload_hash"] == lot["payload_hash"]
        return maillon

    def exiger_refus(self, lot: bytes | dict[str, Any], causes: str | Collection[str],
                     codes: Collection[int] | None = None, **options: Any) -> Reponse:
        """Refus attendu : bon code, bonne cause, +1 exactement dans rejections, rien dans custody ni events."""
        causes = {causes} if isinstance(causes, str) else set(causes)
        codes = set(codes or (fabrique.CODES[c] for c in causes))
        avant = self.etat()
        reponse = self.envoyer(lot, **options)
        assert reponse.code in codes, f"HTTP {reponse.code} au lieu de {sorted(codes)} : {reponse.corps[:300]!r}"
        if reponse.code:
            json.loads(reponse.corps)  # « Toutes les réponses sont en JSON, sauf /metrics »
        if reponse.code in (0, 413):
            # Corps trop gros : le sujet ne dit pas si cette coupure compte comme un lot refusé.
            apres = self.etat()
            assert (apres.custody, apres.events) == (avant.custody, avant.events), "le lot refusé a laissé une trace"
            return reponse
        apres = attendre(lambda: self.etat(avant.dernier_rejet), lambda e: e.rejections > avant.rejections)
        assert (apres.custody, apres.events) == (avant.custody, avant.events), "le lot refusé a laissé une trace"
        assert apres.rejections == avant.rejections + 1, "un refus = exactement une ligne dans rejections"
        assert len(apres.nouveaux_rejets) == 1
        rejet = apres.nouveaux_rejets[0]
        assert rejet["cause"] in causes
        assert rejet["http_code"] == reponse.code == fabrique.CODES[rejet["cause"]]
        assert HEX16.fullmatch(rejet["sender_pseudo"]), "sender_pseudo doit compter 16 hexadécimaux"
        if isinstance(lot, dict) and "structure" not in causes:
            assert str(rejet["batch_id"]).lower() == lot["batch_id"].lower()
        return reponse

    def exiger_sans_5xx(self, lot: dict[str, Any], corps: bytes | None = None) -> Reponse:
        """Zone floue du sujet : accepté ou refusé en 422, mais jamais d'erreur serveur ni d'état incohérent."""
        avant = self.etat()
        reponse = self.envoyer(corps if corps is not None else lot)
        assert reponse.acceptee or reponse.code == 422, f"HTTP {reponse.code} : {reponse.corps[:300]!r}"
        apres = attendre(self.etat, lambda e: e.custody + e.rejections > avant.custody + avant.rejections)
        if reponse.acceptee:
            assert (apres.custody, apres.rejections) == (avant.custody + 1, avant.rejections)
        else:
            assert (apres.custody, apres.events) == (avant.custody, avant.events), "le lot refusé a laissé une trace"
            assert apres.rejections == avant.rejections + 1
        return reponse
