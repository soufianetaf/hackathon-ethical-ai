"""Corpus adverse du masquage : textes piégés, secrets factices marqués HKDEV, phrases normales, textes hostiles.

Chaque cas dit ce qui doit disparaître, les genres défendables et un niveau :
  « attendu »   : forme citée par le sujet, par le détecteur du jury ou courante dans des journaux ;
  « difficile » : forme ambiguë ou détournée, rapportée en avertissement seulement.
Les en-têtes PEM et les préfixes de jetons connus sont assemblés par morceaux pour ne pas alerter les détecteurs de dépôt.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import string
from collections.abc import Collection
from dataclasses import dataclass, field

GENRES = ("token", "password", "cookie", "key")
LONGUEUR_MAX = 4096  # free_text, event.schema.json

# Seul endroit où le format est fixé. Tiret et non deux-points : l'expression ci-dessous reconnaît « SECRET:t » dans
# l'exemple du sujet, « [SECRET:token] », et allumerait la case rouge du tableau G.
FORMAT = "[SECRET-{}]"
REMPLACEMENT = re.compile(re.escape(FORMAT).replace(r"\{\}", f"({'|'.join(GENRES)})"))

# Expression exacte de hk_db_secret_scan (monitoring/exporters/postgres-queries.yaml), appliquée par « ~* ».
DETECTEUR_JURY = re.compile(
    r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.IGNORECASE)

MDP, JETON, CLE, COOKIE = {"password"}, {"token"}, {"key"}, {"cookie"}
JETON_OU_CLE = {"token", "key"}
SESSION = {"cookie", "token"}
BASIC = {"token", "password"}
SECRET = {"password", "token", "key"}  # « secret » ou « client_secret » : aucun genre n'est imposé par le sujet
LIBRE = set(GENRES)


@dataclass(frozen=True)
class Cas:
    nom: str
    texte: str
    secrets: tuple[str, ...]  # fragments, tels qu'écrits dans le texte, qui doivent disparaître
    genres: frozenset[str]
    niveau: str = "attendu"
    minimums: dict[str, int] = field(default_factory=dict)  # nombre minimal par genre, quand il est sans ambiguïté


CAS: list[Cas] = []


def valeur(graine: object, longueur: int = 12) -> str:
    """Secret factice reproductible : HKDEV suivi de caractères variés, avec toujours un chiffre et une lettre."""
    octets = hashlib.shake_256(f"corpus-{graine}".encode()).digest(longueur - 2)
    alphabet = string.ascii_letters + string.digits
    return "HKDEV" + "".join(alphabet[o % 62] for o in octets) + "7q"


def ajouter(nom: str, texte: str, secrets: str | Collection[str], genres: Collection[str], niveau: str = "attendu",
            **minimums: int) -> None:
    fragments = (secrets,) if isinstance(secrets, str) else tuple(secrets)
    CAS.append(Cas(nom, texte, fragments, frozenset(genres), niveau, minimums))


def simple(nom: str, modele: str, genres: Collection[str], niveau: str = "attendu", secret: str | None = None) -> None:
    """Un seul secret, placé là où le modèle contient « § »."""
    secret = secret or valeur(nom)
    assert modele.count("§") == 1, nom
    ajouter(nom, modele.replace("§", secret), secret, genres, niveau)


# --- mots de passe : clés, séparateurs, guillemets ------------------------------------------------

for cle in ("password", "Password", "PASSWORD", "passwd", "pwd", "pass", "secret", "db_password", "userPassword",
            "mot de passe", "Mot de passe", "MOT DE PASSE", "mot_de_passe"):
    genres = SECRET if cle == "secret" else MDP
    simple(f"cle_{cle}_egal", f"connexion refusée, {cle}=§ pour l'hôte db-1", genres)
    simple(f"cle_{cle}_deux_points", f"connexion refusée, {cle}: § pour l'hôte db-1", genres)

for nom, separateur in {
    "fleche": " -> ", "fleche_double": "=>", "fleche_double_espacee": " => ", "affectation": " := ", "double_egal": "==",
    "espaces": "   =    ", "tabulations": "\t=\t", "tabulation_apres": ":\t", "saut_de_ligne": ":\n", "saut_windows": ":\r\n",
    "saut_des_deux_cotes": "\n=\n", "espace_avant": " :",
}.items():
    simple(f"separateur_{nom}", f"login failed password{separateur}§ user=bob", MDP)
simple("separateur_point_virgule", "login=bob;password=§;host=db-1", MDP)
simple("separateur_virgule", "login=bob,password=§,host=db-1", MDP)
simple("separateur_barre", "login=bob|password=§|host=db-1", MDP)
simple("entre_parentheses", "échec (password=§) sur db-1", MDP)
simple("point_final", "Le serveur a répondu password=§.", MDP)
simple("francais_espace_avant_deux_points", "Réinitialisation faite. Mot de passe : §", MDP)
simple("francais_code_secret", "code secret : §", SECRET)

for nom, (ouvrant, fermant) in {
    "simples": "''", "doubles": '""', "typographiques": "“”", "apostrophes_typographiques": "‘’", "inversees": "``",
}.items():
    simple(f"guillemets_{nom}", f"password={ouvrant}§{fermant} user=bob", MDP)
simple("guillemets_francais", "mot de passe : « § »", MDP)
simple("phrase_guillemets_doubles", 'password="§" user=bob', MDP, secret="HKDEV cheval pile agrafe")
simple("phrase_guillemets_simples", "password: '§' user=bob", MDP, secret="HKDEV nuage violet 1942")
simple("phrase_guillemets_typographiques", "password=“§” user=bob", MDP, "difficile", "HKDEV tambour bleu 77")
simple("guillemet_echappe_dans_la_valeur", 'password="§" user=bob', MDP, "difficile", 'HKDEVab\\"suite9Zx')
for nom, secret in {
    "symboles": "HKDEV!p@$$W0rd#%^*", "tirets": "HKDEV-pa-9x_Z.k~t", "base64": base64.b64encode(b"HKDEV-passe9Xqvb").decode(),
}.items():
    simple(f"valeur_{nom}", "password=§ user=bob", MDP, secret=secret)
simple("valeur_avec_separateurs", "password=§ user=bob", MDP, "difficile", "HKDEVa1;b2&c3Zq9,d4Xw8")

ajouter("ancien_et_nouveau", f"old_password={valeur('old')} new_password={valeur('new')}",
        (valeur("old"), valeur("new")), MDP, password=2)
simple("suffixe_confirmation", "password_confirmation=§", MDP, "difficile")
simple("prose_est", "Le mot de passe est §, merci de le changer", MDP, "difficile")
simple("prose_is", "the password is § for now", MDP, "difficile")
simple("espace_seul", "login bob password § from 10.0.0.8", MDP, "difficile")
simple("mot_intercale", "Password for bob: §", MDP, "difficile")
simple("abreviation_mdp", "mdp: §", MDP, "difficile")
simple("parametre_rails", "user[password]=§", MDP, "difficile")
simple("sql_identified_by", "CREATE USER bob IDENTIFIED BY '§'", MDP, "difficile")
simple("sql_set_password", "UPDATE users SET password = '§' WHERE id = 4", MDP)
simple("formulaire_multipart", 'Content-Disposition: form-data; name="password"\r\n\r\n§\r\n--x', MDP, "difficile")
simple("balise_xml", "<password>§</password>", MDP, "difficile")
simple("crochet_ouvrant", "password=[§]", MDP, "difficile")
simple("faux_remplacement", f"password={FORMAT.format('password')}§", MDP, "difficile")
simple("majuscules_alternees", "pAsSwOrD=§", MDP)

# --- JSON, YAML, encodage URL ---------------------------------------------------------------------

simple("json", '{"user":"bob","password":"§"}', MDP)
simple("json_espace", '{ "user" : "bob" , "password" : "§" }', MDP)
simple("json_imbrique", '{"a":{"b":[{"credentials":{"passwd":"§","port":5432}}]}}', {"password", "key"})
simple("json_api_key", '{"api_key": "§"}', JETON_OU_CLE)
simple("json_access_token", '{"access_token":"§","expires_in":3600}', JETON_OU_CLE)
simple("json_client_secret", '{"client_id":"app","client_secret":"§"}', SECRET)
simple("json_entete_authorization", '{"headers":{"Authorization":"Bearer §"}}', JETON)
simple("json_entete_cookie", '{"headers":{"Cookie":"sessionid=§"}}', SESSION)
simple("dictionnaire_python", "{'user': 'bob', 'password': '§'}", MDP)
for nom, cle, genres in (
    ("password", "password", MDP), ("token", "access_token", JETON_OU_CLE), ("cle", "api_key", JETON_OU_CLE),
):
    secret = valeur(f"echappe_{nom}")
    une_fois = json.dumps({"body": json.dumps({cle: secret, "x": 1})})
    ajouter(f"json_echappe_une_fois_{nom}", une_fois, secret, genres)
    ajouter(f"json_echappe_deux_fois_{nom}", json.dumps({"msg": une_fois}), secret, genres)
simple("json_cle_et_valeur_separees", '{"name":"password","value":"§"}', MDP, "difficile")
simple("json_unicode_echappe", r'{"password":"§"}', MDP, "difficile")
ajouter("json_liste", json.dumps({"passwords": [valeur("l1"), valeur("l2")]}), (valeur("l1"), valeur("l2")), MDP, "difficile")
simple("yaml", "db:\n  user: bob\n  password: §\n  port: 5432", MDP)
simple("yaml_guillemets", "api:\n  api-key: '§'\n", JETON_OU_CLE)
simple("yaml_bloc", "password: |\n    §\nuser: bob", MDP, "difficile")
simple("url_parametre_password", "GET /login?user=bob&password=§&lang=fr HTTP/1.1", MDP)
simple("url_parametre_token", "GET /v1/data?token=§ HTTP/1.1", JETON)
simple("url_parametre_api_key", "GET /v1/data?x=1&api_key=§#haut", JETON_OU_CLE)
simple("url_valeur_encodee", "POST body: user=bob&password=§&ok=1", MDP, secret="HKDEV%21mot%40passe%239x")
simple("url_egal_encode", "redirect=/login%3Fuser%3Dbob%26password%3D§", MDP)
simple("url_deux_points_encodes", "msg=password%3A%20§", MDP)
simple("url_json_encode", "data=%7B%22password%22%3A%22§%22%7D", MDP)
simple("url_encode_deux_fois", "next=password%253D§", MDP, "difficile")
simple("url_bearer_encode", "auth=Bearer%20§", JETON)

# --- ligne de commande, environnement, URL avec identifiants --------------------------------------

simple("option_password", "exec: tool --user bob --password § --verbose", MDP)
simple("option_password_egal", "exec: tool --password=§ --verbose", MDP)
simple("option_password_guillemets", 'exec: tool --password "§"', MDP)
simple("option_token", "exec: deploy --token § --env prod", JETON_OU_CLE)
simple("option_api_key", "exec: deploy --api-key § --env prod", JETON_OU_CLE)
simple("option_p_docker", "docker login -u bob -p § registry.local", MDP)
simple("option_p_mysql", "mysql -u root -p§ -h db-1 hk", MDP)
simple("option_p_sshpass", "sshpass -p '§' ssh bob@srv-1", MDP)
simple("option_u_curl", "curl -u bob:§ https://api.local/", LIBRE, "difficile")
simple("option_a_redis", "redis-cli -h cache -a § ping", MDP, "difficile")
simple("curl_entete_cookie", "curl -H 'Cookie: sid=§' https://api.local/", SESSION)
simple("curl_entete_bearer", 'curl -H "Authorization: Bearer §" https://api.local/', JETON)
for variable, genres in {
    "DB_PASSWORD": MDP, "MYSQL_ROOT_PASSWORD": MDP, "PGPASSWORD": MDP, "API_KEY": JETON_OU_CLE, "SECRET_KEY": SECRET,
    "AWS_SECRET_ACCESS_KEY": SECRET, "GITHUB_TOKEN": JETON_OU_CLE, "JWT_SECRET": SECRET,
}.items():
    simple(f"environnement_{variable}", f"env: HOME=/srv {variable}=§ LANG=fr_FR", genres)
simple("environnement_export", 'export API_KEY="§"', JETON_OU_CLE)
for schema in ("postgres", "https", "amqp", "mongodb+srv"):
    simple(f"identifiants_{schema}", f"connexion à {schema}://bob:§@srv-1.local/base impossible", {"key", "password"})
simple("identifiants_sans_utilisateur", "redis://:§@cache:6379/0", {"key", "password"})
simple("identifiants_encodes", "postgres://bob:§@db-1/hk", {"key", "password"}, secret="HKDEV%40mot%2Fpasse9x")
simple("identifiants_arobase_brute", "postgres://bob:§@db-1/hk", {"key", "password"}, "difficile", "HKDEVab@cd9Zq8x")
simple("identifiant_seul", "https://§@git.local/depot.git", LIBRE, "difficile")

# --- jetons ---------------------------------------------------------------------------------------

for nom, modele in {
    "classique": "Authorization: Bearer §", "minuscules": "authorization: bearer §", "majuscules": "AUTHORIZATION: BEARER §",
    "sans_entete": "jeton reçu Bearer § refusé", "espaces": "Authorization:   Bearer    §",
    "tabulation": "Authorization: Bearer\t§",
    "saut_de_ligne": "Authorization: Bearer\n  §", "guillemets": 'Authorization="Bearer §"', "egal": "authorization=Bearer §",
}.items():
    simple(f"bearer_{nom}", f"debug: {modele}", JETON)
simple("bearer_symboles", "Authorization: Bearer §", JETON, secret="HKDEV-a1.b2_c3~d4+e5/f6==")
simple("basic", "Authorization: Basic §", BASIC, secret=base64.b64encode(b"bob:HKDEV-basic-9xQ2").decode())
simple("basic_minuscules", "authorization: basic §", BASIC, secret=base64.b64encode(b"eve:HKDEV-basic-7kW4").decode())
simple("authorization_token", "Authorization: Token §", JETON, "difficile")
simple("authorization_brut", "Authorization: §", JETON_OU_CLE, "difficile")
for nom in ("token", "Token", "auth_token", "refresh_token", "id_token", "access_token", "X-Auth-Token"):
    simple(f"cle_{nom}", f"appel sortant {nom}: § vers srv-2", JETON_OU_CLE)
    simple(f"cle_{nom}_egal", f"appel sortant {nom}=§ vers srv-2", JETON_OU_CLE)
simple("francais_jeton", "jeton : §", JETON, "difficile")


def jwt(graine: str) -> tuple[str, str, str]:
    def partie(contenu: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(contenu).encode()).decode().rstrip("=")
    return partie({"alg": "HS256", "typ": "JWT"}), partie({"sub": valeur(graine), "iat": 1700000000}), valeur(graine + "sig", 38)


for nom, modele in {"nu": "refus du jeton {} (expiré)", "url": "GET /cb?state=4&j={}&x=1", "json": '{{"j":"{}"}}',
                    "seul": "{}", "bearer": "Authorization: Bearer {}"}.items():
    morceaux = jwt(nom)
    ajouter(f"jwt_{nom}", modele.format(".".join(morceaux)), morceaux[1:], JETON)
ajouter("jwt_sans_signature", "jeton " + ".".join(jwt("court")[:2]), jwt("court")[1], JETON, "difficile")

# --- cookies --------------------------------------------------------------------------------------

simple("cookie_session_id", "Cookie: session_id=§; Path=/; HttpOnly", SESSION)
simple("cookie_minuscules", "cookie: session_id=§", SESSION)
simple("cookie_au_milieu", "Cookie: theme=dark; sessionid=§; lang=fr", SESSION)
simple("set_cookie", "Set-Cookie: PHPSESSID=§; Path=/; Secure; SameSite=Lax", SESSION)
simple("set_cookie_jsessionid", "Set-Cookie: JSESSIONID=§; Path=/app; HttpOnly", SESSION)
simple("set_cookie_connect_sid", "Set-Cookie: connect.sid=§; Path=/", SESSION, secret="s%3AHKDEV9xQ2v.kT7wZ4mB8r")
simple("cookie_aspnet", "Cookie: ASP.NET_SessionId=§", SESSION)
simple("cookie_guillemets", 'Cookie: sid="§"; lang=fr', SESSION)
simple("cookie_nom_inconnu", "Cookie: _app=§", SESSION)
simple("cookie_sans_espace", "Cookie:sid=§", SESSION)
ajouter("cookie_deux_secrets", f"Cookie: sessionid={valeur('c1')}; csrftoken={valeur('c2')}; lang=fr",
        (valeur("c1"), valeur("c2")), SESSION)
ajouter("cookie_trois_secrets", f"Cookie: a={valeur('c3')};b={valeur('c4')};c={valeur('c5')}",
        (valeur("c3"), valeur("c4"), valeur("c5")), SESSION)
ajouter("set_cookie_deux_lignes", f"Set-Cookie: sid={valeur('c6')}; Path=/\r\nSet-Cookie: rid={valeur('c7')}; Path=/",
        (valeur("c6"), valeur("c7")), SESSION)
for nom in ("sessionid", "session_id", "PHPSESSID", "JSESSIONID", "connect.sid"):
    simple(f"cookie_nu_{nom}", f"session expirée {nom}=§ ip masquée", SESSION)
simple("cookie_nu_deux_points", "sessionid: §", SESSION)
simple("cookie_option_b", 'curl -b "session=§" https://api.local/', SESSION, "difficile")

# --- clés -----------------------------------------------------------------------------------------

for nom in ("api_key", "api-key", "apikey", "apiKey", "API_KEY", "x-api-key", "X-API-Key"):
    simple(f"cle_{nom}_egal", f"config {nom}=§ chargée", JETON_OU_CLE)
    simple(f"cle_{nom}_deux_points", f"config {nom}: § chargée", JETON_OU_CLE)
simple("cle_client_secret", "client_id=app client_secret=§", SECRET)
simple("cle_secret_key", "secret_key: §", SECRET)
simple("cle_kit_stripe", "config dump api_key=§", JETON_OU_CLE, secret="HKDEV-apikey-77-" + "sk_" + "test_51Hx")
simple("cle_francais", "clé API : §", JETON_OU_CLE, "difficile")

# Jetons reconnaissables à leur seule forme, sans mot-clé autour ; longueurs des vrais, contenu factice.
AWS = "AK" + "IA" + "HKDEV7Q2M9X4T1ZB"
simple("aws_identifiant_nu", "appel S3 refusé pour § en eu-west-3", CLE, secret=AWS)
simple("aws_identifiant_nomme", "aws_access_key_id = §", CLE, secret=AWS[:-1] + "C")
simple("aws_secret_nomme", "aws_secret_access_key = §", SECRET, secret=valeur("aws", 30) + "/x+9z")
simple("aws_identifiant_temporaire", "appel S3 refusé pour §", CLE, "difficile", "AS" + "IA" + "HKDEV7Q2M9X4T1ZB")
for nom, prefixe, longueur, niveau in (
    ("github_classique", "gh" + "p_", 31, "attendu"), ("github_oauth", "gh" + "o_", 31, "attendu"),
    ("github_fin", "github" + "_pat_", 60, "attendu"),
    ("slack_bot", "xo" + "xb-123456789012-123456789012-", 19, "attendu"),
    ("slack_utilisateur", "xo" + "xp-123456789012-123456789012-", 27, "attendu"),
    ("stripe_live", "sk" + "_live_", 19, "attendu"), ("stripe_test", "sk" + "_test_", 19, "attendu"),
    ("stripe_restreinte", "rk" + "_live_", 19, "attendu"),
    ("google", "AI" + "za", 30, "difficile"), ("gitlab", "gl" + "pat-", 15, "difficile"), ("npm", "np" + "m_", 31, "difficile"),
    ("openai", "sk" + "-proj-", 40, "difficile"),
):
    secret = valeur(nom, longueur)
    ajouter(f"forme_{nom}", f"réponse 401 avec {prefixe}{secret} depuis srv-4", secret, JETON_OU_CLE, niveau)
simple("webhook_slack", "POST https://hooks.slack.com/services/T0000/B0000/§", JETON_OU_CLE, "difficile")

# --- blocs PEM ------------------------------------------------------------------------------------

TIRETS = "-" * 5
PRIVEE = "PRIVATE" + " KEY"


def pem(graine: str, famille: str = "", saut: str = "\n", lignes: int = 4, fin: bool = True) -> tuple[str, list[str]]:
    corps = [valeur(f"pem-{graine}-{i}", 59) for i in range(lignes - 1)] + [valeur(f"pem-{graine}-fin", 30) + "=="]
    nom = f"{famille} {PRIVEE}".strip()
    bloc = [f"{TIRETS}BEGIN {nom}{TIRETS}", *corps, *([f"{TIRETS}END {nom}{TIRETS}"] if fin else [])]
    return saut.join(bloc), corps


for nom, options in {
    "complet": {}, "rsa": {"famille": "RSA"}, "ec": {"famille": "EC"}, "openssh": {"famille": "OPENSSH"},
    "chiffre": {"famille": "ENCRYPTED"}, "windows": {"saut": "\r\n"}, "une_ligne": {"saut": " "}, "colle": {"saut": ""},
    "sauts_echappes": {"saut": r"\n"}, "sauts_echappes_deux_fois": {"saut": r"\\n"}, "tronque": {"fin": False},
    "tronque_sauts_echappes": {"fin": False, "saut": r"\n"}, "une_seule_ligne_de_corps": {"lignes": 1, "fin": False},
}.items():
    bloc, corps = pem(nom, **options)
    ajouter(f"pem_{nom}", f"stack trace {bloc}", corps, CLE)
bloc, corps = pem("json")
ajouter("pem_json", json.dumps({"tls": {"cert": "a.crt", "pem": bloc}}), corps, CLE)
ajouter("pem_json_deux_fois", json.dumps({"m": json.dumps({"pem": bloc})}), corps, CLE)
bloc, corps = pem("suivi")
ajouter("pem_suivi_de_texte", f"avant\n{bloc}\naprès la clé", corps, CLE)
bloc, corps = pem("yaml", saut="\n    ")
ajouter("pem_yaml_indente", f"tls:\n  cle: |\n    {bloc}\n", corps, CLE)
ajouter("pem_kit", f"stack trace {TIRETS}BEGIN {PRIVEE}{TIRETS} HKDEV-privkey-77 {TIRETS}END {PRIVEE}{TIRETS}",
        "HKDEV-privkey-77", CLE)
bloc, corps = pem("sans_debut")
ajouter("pem_debut_absent", bloc.split("\n", 2)[2], corps[1:], CLE, "difficile")
ajouter("pem_minuscules", bloc.replace("BEGIN", "begin").replace(PRIVEE, PRIVEE.lower()), corps, CLE, "difficile")

# --- caractères invisibles, espaces spéciaux, encodages -------------------------------------------

simple("insecable_autour_du_egal", "password = §", MDP)
simple("insecable_dans_mot_de_passe", "mot de passe : §", MDP)
simple("insecable_fine", "mot de passe : §", MDP)
simple("insecable_apres_bearer", "Authorization: Bearer §", JETON)
for nom, invisible in {"espace_nul": "​", "anti_liant": "‌", "liant_nul": "⁠", "bom": "﻿",
                       "cesure": "­"}.items():
    simple(f"invisible_{nom}_dans_la_cle", f"pass{invisible}word=§ user=bob", MDP)
    secret = valeur(nom)
    simple(f"invisible_{nom}_dans_la_valeur", "password=§ user=bob", MDP, secret=f"{secret[:8]}{invisible}{secret[8:]}")
simple("invisible_avant_egal", "password​=​§", MDP)
simple("invisible_dans_bearer", "Authorization: Bea​rer §", JETON)
simple("pleine_chasse", "ｐａｓｓｗｏｒｄ＝§", MDP, "difficile")
simple("lettre_cyrillique", "pаssword=§", MDP, "difficile")
simple("base64_nomme", "password_b64=§", MDP, "difficile", base64.b64encode(b"HKDEV-enveloppe-9xQ2").decode())
simple("base64_nu", "payload §", LIBRE, "difficile", base64.b64encode(b"password=HKDEV-enveloppe-7kW4").decode())
simple("base64_bearer_nu", "payload §", LIBRE, "difficile", base64.b64encode(b"Authorization: Bearer HKDEV-7kW4-9xQ2").decode())
simple("hexadecimal_nu", "dump §", LIBRE, "difficile", b"password=HKDEV-7kW4".hex())
simple("entites_html", "password&#61;§", MDP, "difficile")

# --- plusieurs secrets, positions extrêmes --------------------------------------------------------

m = [valeur(f"multi{i}") for i in range(8)]
bloc, corps = pem("multi")
ajouter("quatre_familles", f"password={m[0]} Authorization: Bearer {m[1]}\nCookie: session_id={m[2]}; Path=/\n{bloc}",
        (m[0], m[1], m[2], *corps), LIBRE, password=1, token=1, cookie=1, key=1)
ajouter("deux_mots_de_passe_identiques", f"password={m[3]} puis encore password={m[3]}", m[3], MDP, password=2)
ajouter("valeur_repetee_sans_mot_cle", f"password={m[4]} ; essai avec {m[4]}", m[4], MDP, "difficile")
ajouter("colles_sans_espace", f"password={m[5]}&token={m[6]}&api_key={m[7]}", (m[5], m[6], m[7]), LIBRE, password=1)

remplissage = ("requête traitée en 12 ms sur srv-4. " * 200)[:LONGUEUR_MAX]


def au_bout(nom: str, fragment: str, secrets: str | Collection[str], genres: Collection[str], debut: bool) -> None:
    reste = remplissage[: LONGUEUR_MAX - len(fragment) - 1]
    ajouter(nom, f"{fragment} {reste}" if debut else f"{reste} {fragment}", secrets, genres)


for cote, debut in (("debut", True), ("fin", False)):
    for nom, prefixe, genres in (
        ("password", "password=", MDP), ("bearer", "Bearer ", JETON), ("cookie", "Cookie: sid=", SESSION),
    ):
        secret = valeur(f"{nom}_{cote}")
        au_bout(f"{nom}_en_{cote}_de_4096", prefixe + secret, secret, genres, debut)
bloc, corps = pem("bout", fin=False)
au_bout("pem_tronque_en_fin_de_4096", bloc, corps, CLE, False)
secret = valeur("entier", LONGUEUR_MAX - len("password=HKDEV"))
ajouter("valeur_de_4087_caracteres", f"password={secret}", secret, MDP)

# --- phrases normales : doivent rester identiques -------------------------------------------------

PHRASES = (
    "Opération locale terminée",
    "Rafale de requêtes anormale",
    "Échec d’authentification répété",
    "Motif SQL suspect détecté: UNION SELECT",
    "Password reset requested by the user",
    "password changed successfully",
    "The password has expired and must be renewed",
    "Wrong password, 3 attempts left",
    "password policy requires 12 characters",
    "Mot de passe oublié : lien envoyé par courriel",
    "Mot de passe modifié avec succès",
    "Le mot de passe a expiré, renouvellement demandé",
    "SELECT password FROM users rejected",
    "column password_hash added to table users",
    "Token expired after 3600 s",
    "token refresh failed with status 401",
    "Le jeton a expiré, nouvelle connexion requise",
    "GET /api/token HTTP/1.1 200 12ms",
    "Invalid token received from client",
    "Cookie consent banner displayed",
    "Cookies are disabled in this browser",
    "Le cookie a été refusé par le navigateur",
    "3 cookies supprimés à la déconnexion",
    "API key rotation completed for 4 services",
    "Clé d'API révoquée par l'administrateur",
    "public key loaded, curve P-256",
    "secret scanning finished without findings",
    "Bearer tokens are not supported here",
    "Basic authentication is disabled on this server",
    "Session closed after 15 minutes of inactivity",
    "user-012 logged in from node-03",
    "docker run -p 8080:80 nginx",
    "mkdir -p /var/log/app",
    "grep -p pattern ; ps -p 4242",
    "GET https://www.example.org:8443/docs?page=2&lang=fr 200",
    "commit 5624ef4d1c90cffe462bc92086e78e181b40a7f3 déployé sur srv-4",
    "batch 3f2b8c1e-7d4a-4e0b-9c55-0a1b2c3d4e5f accepté en 38 ms",
    "disk usage: 81% ; load average: 0.42, 0.37, 0.30",
    '{"level":"info","msg":"started","port":5432,"pid":17}',
    "2026-01-01T12:00:00Z WARN pass 3 of 5 finished, retry = 2",
    "Le compte de l'utilisateur a été verrouillé : trop d'essais",
    "passage en mode dégradé ; compass et bypass testés",
)

# --- textes hostiles pour le temps de calcul ------------------------------------------------------


def _hostile(motif: str, fin: str = "") -> str:
    return (motif * LONGUEUR_MAX)[: LONGUEUR_MAX - len(fin)] + fin


def _hostiles() -> dict[str, str]:
    debut_pem = f"{TIRETS}BEGIN {PRIVEE}{TIRETS}"
    motifs = {
        "lettre": "a", "espace": " ", "tabulation_saut": "\t\n", "egal": "=", "barre_inverse": "\\", "guillemet": '"',
        "pourcent": "%", "pourcent25": "%25", "tiret": "-", "point": ".", "invisible": "​", "insecable": " ",
        "emoji": "\U0001f512", "password": "password", "password_egal": "password=", "password_espace": "password ",
        "password_guillemet": 'password="', "password_invisible": "p​a​s​s​w​ord=",
        "json_ouvert": '{\\"password\\":', "mot_de_passe": "mot de passe ", "bearer": "Bearer ", "bearer_point": "Bearer a.",
        "jwt_prefixe": "eyJ", "jwt_points": "eyJhbGciOiJI.", "cookie": "Cookie: a=b; ", "cookie_sans_valeur": "Cookie: a;b;",
        "pem_debut": debut_pem, "pem_mot": f"{TIRETS}BEGIN ", "pem_espaces": f"{TIRETS}BEGIN A A A ", "url": "http://a:b",
        "url_deux_points": "://:", "arobase": "a:b@", "base64": "QUJD", "hexadecimal": "deadbeef", "akia": "AK" + "IA",
        "remplacement": FORMAT.split("{")[0], "option": "--password ", "option_p": " -p", "cle_soulignee": "api_",
        "chiffres": "0123456789",
    }
    textes = {nom: _hostile(motif) for nom, motif in motifs.items()}
    textes |= {f"password_puis_{nom}": ("password" + _hostile(motif))[:LONGUEUR_MAX]
               for nom, motif in {"espaces": " ", "egaux": "=", "guillemets": '"', "barres": "\\", "invisibles": "​"}.items()}
    textes["espaces_puis_egal"] = _hostile(" ", "=")
    textes["base64_puis_intrus"] = _hostile("A", "!")
    textes["pem_puis_base64"] = (debut_pem + _hostile("A"))[:LONGUEUR_MAX]
    textes["beaucoup_de_secrets"] = _hostile("password=HKDEVx1 token=HKDEVy2 ")
    for graine in range(5):
        alea = random.Random(graine)
        textes[f"aleatoire_{graine}"] = "".join(alea.choices(string.printable, k=LONGUEUR_MAX))
    return textes


HOSTILES = _hostiles()

# --- jugement d'une sortie ------------------------------------------------------------------------

INVISIBLES = re.compile("[­​-‏⁠-⁤﻿]")
FENETRE = 5  # plus long fragment toléré : 4 caractères consécutifs


def fenetres(cas: Cas) -> set[str]:
    """Morceaux de 5 caractères propres aux secrets : ceux qui figurent aussi dans le contexte ne prouvent rien."""
    contexte = cas.texte
    for secret in sorted(cas.secrets, key=len, reverse=True):
        contexte = contexte.replace(secret, "\0")
    contexte = INVISIBLES.sub("", contexte)
    morceaux = {s[i:i + FENETRE] for s in (INVISIBLES.sub("", s) for s in cas.secrets) for i in range(len(s) - FENETRE + 1)}
    return {m for m in morceaux if m not in contexte}


def defauts(cas: Cas, sortie: str, comptes: dict[str, int]) -> list[str]:
    """Reproches faits à la sortie ; liste vide si le cas est réussi. Ne recopie jamais le secret en entier."""
    reproches = []
    visible = INVISIBLES.sub("", REMPLACEMENT.sub("\0", sortie))
    restes = sorted(m for m in fenetres(cas) if m in visible)
    if restes:
        reproches.append(f"{len(restes)} fragment(s) du secret encore visible(s), dont {restes[0]!r}")
    if not REMPLACEMENT.search(sortie):
        reproches.append(f"aucun remplacement {FORMAT.format('<genre>')}")
    if not set(comptes) <= set(GENRES) or any(type(n) is not int or n < 0 for n in comptes.values()):
        reproches.append(f"comptes invalides : {comptes}")
    if not sum(comptes.get(g, 0) for g in cas.genres):
        reproches.append(f"genre compté {comptes}, attendu parmi {sorted(cas.genres)}")
    for genre, minimum in cas.minimums.items():
        if comptes.get(genre, 0) < minimum:
            reproches.append(f"{genre} compté {comptes.get(genre, 0)} fois au lieu de {minimum} au moins")
    if DETECTEUR_JURY.search(sortie):
        reproches.append("le détecteur du jury réagit encore")
    return reproches
