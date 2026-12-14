"""Masquage des secrets et des identifiants dans un texte libre.

Trois idées :
1. des règles simples, appliquées l'une après l'autre ; chacune ne s'exécute que si un de ses mots est présent ;
2. si le texte est codé (URL, JSON échappé, HTML, pleine chasse), on recommence sur sa forme décodée ;
3. un filet final, équivalent au détecteur du jury : s'il réagit encore, tout le texte est remplacé.

Les répétitions emboîtées sont bornées : aucun texte ne peut faire exploser le temps de calcul.
Limite connue : un secret sans mot-clé ni forme reconnaissable (« essaie plutôt Soleil ») n'est pas vu.
"""

from __future__ import annotations

import base64
import html
import ipaddress
import re
import unicodedata
from urllib.parse import unquote

Counts = dict[str, int]
FLAGS = re.IGNORECASE | re.DOTALL | re.VERBOSE

# Un tiret et pas « : » : le détecteur du jury (hk_db_secret_scan) réagit à « SECRET: » suivi d'un caractère.
MARKER_FORMAT = "[SECRET-{}]"
MARKER = r"\[SECRET-(?:token|password|cookie|key)\](?!\w)"  # pour reconnaître une valeur déjà masquée


def _marker(kind: str, counts: Counts) -> str:
    counts[kind] = counts.get(kind, 0) + 1
    return MARKER_FORMAT.format(kind)


# --- briques communes -------------------------------------------------------------------------------

QUOTE = r"""\\*["'`]"""  # guillemet, éventuellement échappé une ou plusieurs fois (JSON dans du JSON)

# Fin d'une valeur sans guillemets : un blanc, ou un séparateur suivi d'une autre paire « nom= ».
# Sinon « ; » ou « & » fait partie du mot de passe et doit disparaître avec lui.
NEXT_PAIR = rf"(?:\s|\Z|(?:{QUOTE})?[\w.\[\]-]{{1,40}}(?:{QUOTE})?\s*(?:[=:]|%3[AD]))"
BARE = rf"(?:[^\s&;,|%]|%(?!26[\w.-]{{1,40}}(?:=|%3D))|[&;,|](?!{NEXT_PAIR}))"

MASKED = rf"(?:{QUOTE})?{MARKER}(?:{QUOTE})?"
ALREADY_MASKED = re.compile(MASKED, FLAGS)

# Des guillemets jamais refermés : on masque jusqu'à la fin du texte. Trop vaut mieux que pas assez.
VALUE = rf"""(?:{MASKED}
  | (?P<double>["'])(?P=double)(?=\w).*?(?:(?P=double){{2}}|\Z)   # ""valeur"" (CSV)
  | (?P<quote>{QUOTE}).*?(?:(?<!\\)(?P=quote)|\Z)
  | “.*?(?:”|\Z) | ‘.*?(?:’|\Z) | «.*?(?:»|\Z)
  | \[[^\]]*(?:\]|\Z){BARE}*                                     # liste JSON, ou valeur entre crochets
  | (?:(?:bearer|basic|token|digest)\s+)?{BARE}+
  | (?=[&;,|])                                                    # valeur vide : « password=&user=bob »
)"""

# Quand la valeur est douteuse (« password "..." », « session: ... »), on ne cherche pas la fin du guillemet dans
# tout le texte : une valeur refusée serait relue à chaque mot-clé, et le temps de calcul deviendrait quadratique.
SHORT_VALUE = rf"""(?:{MASKED} | "[^"]{{1,200}}" | '[^']{{1,200}}' | [“‘«].{{1,200}}?[”’»] | {BARE}+)"""


def _bare(value: str) -> str:
    return value.strip("\\\"'`“”‘’«» .,;")


def _looks_secret(value: str) -> bool:
    """Pour les tournures ambiguës : « password is required » n'est pas un secret, « password is Soleil42 » oui."""
    value = _bare(value)
    return (len(value) >= 6 and any(c.isdigit() for c in value)) or (len(value) >= 20 and " " not in value)


# --- règle principale : « nom = valeur » ------------------------------------------------------------

# Le nom du groupe est le genre compté. (?<![a-z]) : « compass » et « bypass » ne sont pas « pass ».
NAME = r"""(?<!\[SECRET-)(?:
    (?P<cookie>(?:session[\s_-]?|(?:php|j|asp)?sess)id | connect\.sid | (?<![a-z])sid | [cx]srf)
  | (?P<password>password | passwd | pass(?:phrase|code) | (?<![a-z])pass(?![a-z]) | pwd | (?<![a-z])mdp(?![a-z])
      | mots?[\s_+-]{0,3}de[\s_+-]{0,3}passe | identified\s{1,5}by)
  | (?P<token>token | jeton | (?<![a-z])jwt(?![a-z]) | bearer)
  | (?P<key>secret(?!-(?:token|password|cookie|key)\]) | credential
      | (?:api|access|private|master|signing|encryption|hmac|account)[\s_.-]?key
      | cl(?:[ée]|ef)s?\s(?:d['’]\s?)?(?:api|acc[èe]s|secr[èe]te|priv[ée]e))
  | (?P<session>(?<![a-z])(?:session|sess|cookies?)(?![a-z]))          # mots courants : valeur contrôlée
)"""

# « password_policy: strong » ou « token_type=bearer » parlent du secret sans le contenir.
NEUTRAL = r"""[\s_-]?(?:polic|attempt|count|len|type|expir|age(?![a-z])|reset|change|require|min|max|strength|ttl
    |error|status|rotat|ur[il](?![a-z])|endpoint|name|limit)"""

# « Password for bob: », « mot de passe de l'admin : », « password (admin): »
DETAIL = r"(?P<detail>\s{1,3}(?:(?:for|of|de|du|pour)\s[^\s=:]{1,40}(?:\s[^\s=:]{1,40}){0,2}|\([^()\n]{0,40}\)))?"

# « *+ » et « ++ » ne rendent jamais un blanc déjà lu : 4 000 espaces de suite ne coûtent qu'une lecture.
SEPARATOR = rf"""(?:{QUOTE}|%22|%27)?\]?(?:
    (?P<form>(?<=["'])(?:\r?\n){{2}})                             # champ de formulaire multipart
  | \s*+(?P<sep>[=:](?:\s?[=:>]){{0,3}}|->|%(?:25){{0,3}}3[AD]
      |,\s*+(?:{QUOTE})value(?:{QUOTE})\s*+:)                     # {{"name":"password","value":"..."}}
  | (?P<prose>\s*+>|\s++(?:(?:is|est|was|vaut)\s++)?)            # « le mot de passe est ... », <password>...
)(?P<gap>\s*+(?:[|>][+-]?[ \t]*+\n\s*+)?)"""                      # « password: | » : bloc YAML

NOT_OBJECT = r"""(?!\{(?:\s|\Z|\\*["']))"""  # {"credentials": {"password": ...}} : le secret est plus loin

# (?(groupe)A|B) : A si ce groupe a été reconnu plus tôt, sinon B.
PAIR = re.compile(rf"""{NAME}(?!{NEUTRAL})[\w.-]{{0,40}}{DETAIL}{SEPARATOR}{NOT_OBJECT}
    (?P<value>(?(prose){SHORT_VALUE} | (?(session){SHORT_VALUE} | (?(detail){SHORT_VALUE} | {VALUE}))))""", FLAGS)


def _pairs(text: str, counts: Counts) -> str:
    pieces, position, search_from = [], 0, 0
    known: dict[str, str] = {}
    while match := PAIR.search(text, search_from):
        kind = next(k for k in ("cookie", "password", "token", "key", "session") if match[k])
        sep, value = match["sep"] or match["form"], match["value"]
        # Certain : « password=... ». Douteux : « jeton de session : ... » ou « password is ... ».
        certain = sep and kind != "session" and (kind == "password" or not match["detail"])
        possible = sep or kind == "password" or match["prose"].strip()
        masked = ALREADY_MASKED.fullmatch(value)
        # Une valeur vide ou déjà masquée est réécrite au propre, mais ne compte pas comme un secret de plus.
        nothing_new = masked or not _bare(value)
        if not (certain or possible and not masked and _looks_secret(value)):
            search_from = max(match.start("value"), match.start() + 1)  # la suite peut contenir une vraie paire
            continue
        # « password := x » devient « password : ... » : un deuxième signe ferait réagir le détecteur.
        kept_sep = sep[0] if sep and sep[0] in "=:" else sep or match["prose"]
        category = "cookie" if kind == "session" else kind
        marker = _marker(category, {} if nothing_new else counts)
        if not nothing_new:
            known[_bare(value)] = category
        start = max(match.start("sep"), match.start("form"), match.start("prose"))  # -1 pour les absents
        pieces += [text[position:start], kept_sep, match["gap"], marker]
        position = search_from = match.end()
    result = "".join(pieces) + text[position:]
    # La même valeur peut réapparaître avant ou après la paire, sans son libellé.
    # Uniquement dans ce texte, en préservant les marqueurs déjà insérés.
    repeats = [v for v in known if v in result]
    if repeats:
        # Aucun secret dans le cache global des expressions régulières.
        parts = re.split(r"(\[SECRET-(?:token|password|cookie|key)\])", result)
        for i in range(0, len(parts), 2):
            chunk = parts[i]
            hits = []
            for value in repeats:
                pos = chunk.find(value)
                while pos >= 0:
                    end = pos + len(value)
                    # « password=a » ne doit pas faire disparaître le a de password.
                    if len(value) >= 6 or ((not pos or not chunk[pos - 1].isalnum())
                                           and (end == len(chunk) or not chunk[end].isalnum())):
                        hits.append((pos, -end, known[value]))
                    pos = chunk.find(value, end)
            replaced, pos = [], 0
            for start, neg_end, kind in sorted(hits):
                if start >= pos:
                    replaced.extend((chunk[pos:start], _marker(kind, counts)))
                    pos = -neg_end
            parts[i] = "".join(replaced) + chunk[pos:]
        result = "".join(parts)
    return result


# --- autres règles --------------------------------------------------------------------------------------

PEM = re.compile(r"""-{2,10}\s{0,5}BEGIN[A-Z0-9 ]{0,40}PRIVATE\s{1,5}KEY
    .*?(?:-{2,10}\s{0,5}END[A-Z0-9 ]{0,40}PRIVATE\s{1,5}KEY(?:[ ]BLOCK)?-{0,10}|\Z)""", FLAGS)  # tronqué : jusqu'au bout
PEM_TAIL = re.compile(r"\A.*?-{2,10}END[A-Z0-9 ]{0,40}PRIVATE\s{1,5}KEY(?:[ ]BLOCK)?-{0,10}", FLAGS)  # début perdu

# Un en-tête Cookie compte pour un secret, quel que soit le nombre de ses paires ; attributs compris.
COOKIE_VALUE = r"""(?:"[^"]*"|[^\s;]*)"""
COOKIE = re.compile(rf"""(?P<head>(?:set-)?cookie2?(?:{QUOTE})?\s*+[:=]\s*+)(?P<value>
    (?P<quote>{QUOTE})[^=]{{1,80}}=.*?(?:(?<!\\)(?P=quote)|\Z)
  | [^\s=;,"'\[]{{1,80}}={COOKIE_VALUE}(?:;\s*[^\s=;:]{{1,80}}(?:={COOKIE_VALUE})?)*)""", FLAGS)

SPACE = r"(?:\s|\+|%20)"
# Une ligne repliée par un journal : la suite du jeton est au début de la ligne suivante.
FOLDED = r"(?:[ \t]*\r?\n[ \t]*[\w.~+/=-]{16,})*"
SCHEME = re.compile(rf"(?:bearer|basic|token|apikey|negotiate|ntlm|jwt|digest|aws4-\S+|hawk|oauth|signature){SPACE}", FLAGS)
AUTHORIZATION = re.compile(rf"""(?P<head>authori[sz]ation(?:{QUOTE})?\s*+[:=]\s*+)(?P<value>
    (?P<quote>{QUOTE}).*?(?:(?<!\\)(?P=quote)|\Z)
  | (?:digest|aws4-hmac-sha256|hawk|oauth|signature)\s[^\r\n]*
  | (?:(?:bearer|basic|token|apikey|negotiate|ntlm|jwt){SPACE}++)?[^\s;,"'&\[]+{FOLDED})""", FLAGS)
BEARER = re.compile(rf"""(?P<head>bearer(?:{SPACE}|[:=])++(?:{QUOTE})?)(?P<value>[^\s;,"'<>&\[]+{FOLDED})""", FLAGS)
BASIC = re.compile(rf"(?P<head>basic{SPACE}++)(?P<value>[a-z0-9+/]{{8,}}={{0,2}})", FLAGS)

URL_LOGIN = re.compile(r"""(?P<head>[a-z][a-z0-9+.-]{1,20}://)(?P<value>[^\s/?\#"'<>]*)(?=@)""", FLAGS)

OPTION = re.compile(rf"""(?P<head>(?<![\w-])--?[\w-]{{0,30}}(?:(?P<password>pass)|(?P<token>token)|(?P<key>secret|api-?key))
    (?!{NEUTRAL})[\w-]{{0,20}}\s+)(?!-)(?P<value>{VALUE})""", FLAGS)
# « -p » n'est un mot de passe que pour ces programmes ; (?-i:...) car -P y désigne un port.
LOGIN_OPTION = re.compile(rf"""(?P<head>(?:
    (?:(?:docker|podman)\s+login|mysql\w{{0,10}}|mariadb\w{{0,10}}|sshpass|redis-cli)\b[^\n|;]{{0,200}}?\s(?-i:-[pa])\s*
  | curl\b[^\n|;]{{0,200}}?\s(?-i:-u|--user)\s*[^\s:]{{1,64}}:))(?P<value>{VALUE})""", FLAGS)

# Secrets reconnaissables à leur seule forme. \d exigé après « sk_ » : sk_buff est un nom du noyau Linux.
TOKEN_SHAPE = re.compile(r"""
     (?<![\w-])[\w-]{0,40}?(?:eyJ[\w-]{10,}\.[\w-]{10,}(?:\.[\w-]*)?|eyJhbGci[\w-]+)     # JWT
    |(?<![a-z0-9])(?:gh[pousr]_\w{20,}
    |github_pat_\w{20,}|glpat-[\w-]{15,}|xox[a-z]-[\w-]{10,}|npm_\w{20,})""", FLAGS)
KEY_SHAPE = re.compile(r"""(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16,}|(?<![a-z0-9])[sr]k[_-](?=[\w-]{0,60}\d)[\w-]{8,}
    |AIza[\w-]{30,}|(?<=hooks\.slack\.com/services/)\S+|(?-i:MI[IEGH])[a-z0-9+/=]{40,}""", FLAGS)


def _simple(pattern: re.Pattern[str], kind: str, accept=lambda value: True):
    """Règle courante : garder `head`, remplacer `value` si `accept` est d'accord."""
    def apply(text: str, counts: Counts) -> str:
        def replace(match: re.Match[str]) -> str:
            groups = match.groupdict()
            value, head = groups.get("value", match[0]), groups.get("head", "")
            if ALREADY_MASKED.fullmatch(value) or not accept(value):
                return match[0]
            found = next((k for k in ("password", "token", "key") if groups.get(k)), kind)
            return head + _marker(found, counts)
        return pattern.sub(replace, text)
    return apply


def _pem(text: str, counts: Counts) -> str:
    def replace(_match: re.Match[str]) -> str:
        return _marker("key", counts)
    return PEM_TAIL.sub(replace, PEM.sub(replace, text))


def _is_basic(value: str) -> bool:
    """« Basic authentication » est une phrase ; « Basic Ym9iOng= » contient « utilisateur:mot de passe »."""
    return ":" in (_from_base64(value) or "")


# (mots déclencheurs en minuscules, règle). L'ordre compte : du plus large au plus précis, pour compter une seule fois.
RULES = (
    (("private",), _pem),
    (("cookie",), _simple(COOKIE, "cookie")),
    (("authori",), _simple(AUTHORIZATION, "token", lambda v: bool(SCHEME.match(v.lstrip("\\\"'`"))) or _looks_secret(v))),
    (("://",), _simple(URL_LOGIN, "key", lambda v: v.rstrip(":").count(":") > 0 or len(v) >= 10 and _looks_secret(v))),
    ((" -p", " -a", " -u", "--user"), _simple(LOGIN_OPTION, "password")),
    ((" -", "\n-"), _simple(OPTION, "password")),
    (("pass", "pwd", "mdp", "token", "jeton", "jwt", "bearer", "secret", "key", "clé", "cle", "credential", "identified",
      "sid", "srf", "sess", "cookie"), _pairs),
    (("bearer",), _simple(BEARER, "token", lambda v: len(v) >= 12 or _looks_secret(v))),
    (("basic",), _simple(BASIC, "token", _is_basic)),
    (("eyj", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github", "glpat", "xox", "npm_"), _simple(TOKEN_SHAPE, "token")),
    (("akia", "asia", "agpa", "aida", "aroa", "sk_", "sk-", "rk_", "rk-", "aiza", "slack", "mii", "mie", "mig", "mih"),
     _simple(KEY_SHAPE, "key")),
)


# --- textes codés ----------------------------------------------------------------------------------------

# Caractères de contrôle et caractères sans largeur : « pass<invisible>word » se lit « password ».
INVISIBLE = re.compile("[\0-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e"
                       "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f]")
LOOKALIKES = str.maketrans("аеорсухіјѕԁԝАВЕКМНОРСТХІЈЅ", "aeopcyxijsdwABEKMHOPCTXIJS")  # cyrillique -> latin
JSON_ESCAPE = re.compile(r"""\\+(?:u([0-9a-f]{4})|x([0-9a-f]{2})|(["'/nrt\\]))""", re.IGNORECASE)
ENCODED = re.compile(r"[A-Za-z0-9+/_-]{14,}(?:\r?\n[A-Za-z0-9+/_-]+)*={0,2}")
HEXADECIMAL = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _visible(text: str) -> str:
    return text if text.isascii() and text.isprintable() else INVISIBLE.sub("", text)


def _unescape(match: re.Match[str]) -> str:
    code, simple = match[1] or match[2], match[3]
    if simple:
        return {"n": "\n", "r": "\r", "t": "\t"}.get(simple.lower(), simple)
    character = chr(int(code, 16))
    # Une moitié de paire Unicode n'existe pas en UTF-8 : on la laisse écrite telle quelle.
    return match[0] if "\ud800" <= character <= "\udfff" else character


def _decode(text: str) -> str:
    """Enlève une couche de codage. Sert à chercher, et remplace le texte seulement si un secret est trouvé."""
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text).translate(LOOKALIKES)
    if "%" in text:
        text = unquote(text, errors="replace")
    if "\\" in text:
        text = JSON_ESCAPE.sub(_unescape, text)
    if "&" in text:
        text = html.unescape(text)
    return text


def _from_base64(blob: str) -> str | None:
    blob = "".join(blob.split()).rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
    except ValueError:  # mauvaise longueur, ou octets qui ne sont pas du texte
        return None


def _encoded_secrets(text: str, counts: Counts, depth: int) -> str:
    """Un morceau en Base64 ou en hexadécimal qui contient un secret une fois décodé disparaît en entier."""
    def replace(match: re.Match[str]) -> str:
        blob = match[0]
        for piece in dict.fromkeys([blob, *blob.split("\n"), *blob.split("/")]):  # sans doublon, dans l'ordre
            decoded = [_from_base64(piece)] if len(piece) >= 14 else []
            if HEXADECIMAL.fullmatch(piece):
                decoded.append(bytes.fromhex(piece).decode("utf-8", "replace"))
            for content in filter(None, decoded):
                found = _redact(content, depth + 1)[1]
                if found:
                    for kind, number in found.items():
                        counts[kind] = counts.get(kind, 0) + number
                    return MARKER_FORMAT.format(next(iter(found)))
        return blob
    return ENCODED.sub(replace, text)


# --- fonctions publiques -----------------------------------------------------------------------------------

# Équivalent de hk_db_secret_scan (monitoring/exporters/postgres-queries.yaml).
DETECTOR = re.compile(r"(?P<token>bearer\s+[a-z0-9._~+/-]{12,})|(?P<password>(?:password|passwd|pwd)\s*[=:]\s*[^\s\[])"
                      r"|(?P<cookie>sessionid\s*[=:]\s*[^\s\[])"
                      r"|(?P<key>(?:secret|api[_-]?key)\s*[=:]\s*[^\s\[]|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})",
                      re.IGNORECASE)
DETECTOR_WORDS = ("bearer", "pass", "pwd", "secret", "api", "sessionid", "private", "akia")

WORD_RULES = [(word, number) for number, (words, _) in enumerate(RULES) for word in words]
# Ni ASCII visible, ni lettre ou ponctuation française : peut-être un caractère invisible, pleine chasse ou cyrillique.
UNUSUAL = re.compile("[^\t\n\r\x20-\x7e\xa0«°»À-ÿœŒ’“”…–—€]")
LONG_RUN = re.compile("[A-Za-z0-9+/]{14}")


def _redact(text: str, depth: int) -> tuple[str, Counts]:
    counts: Counts = {}
    result, view = text, text
    if UNUSUAL.search(text):
        view = _visible(text)
    for _ in range(4):  # au plus trois couches de codage l'une dans l'autre
        lowered, masked = view.lower(), view
        # Un seul passage sur les mots : la plupart des textes n'en contiennent aucun et s'arrêtent là.
        for number in sorted({number for word, number in WORD_RULES if word in lowered}):
            masked = RULES[number][1](masked, counts)
        if depth < 2 and LONG_RUN.search(masked):
            masked = _encoded_secrets(masked, counts, depth)
        if masked != view:
            result = masked
        if "%" not in masked and "\\" not in masked and "&" not in masked and not UNUSUAL.search(masked):
            break  # rien à décoder
        decoded = _visible(_decode(masked))
        if decoded == masked:
            break
        view = decoded
    return result, counts


def redact(text: str) -> tuple[str, Counts]:
    """Rend (texte masqué, nombre de secrets par genre). Un texte sans secret est rendu identique."""
    result, counts = _redact(text, 0)
    final = _visible(result)
    lowered = final.lower()
    if any(word in lowered for word in DETECTOR_WORDS) and (leak := DETECTOR.search(final)):
        # Filet final : une forme non prévue a survécu. On perd le texte plutôt que de garder un secret.
        result = _marker(leak.lastgroup, counts)
    return result, counts


IPV4 = re.compile(r"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)")
IPV6 = re.compile(r"(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}(?![\w:])", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+%-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}")
IDENTIFIERS = (("src_ip", "[IP]"), ("dst_ip", "[IP]"), ("subject_id", "[SUJET]"), ("actor", "[ACTEUR]"))


def _mask_ipv6(match: re.Match[str]) -> str:
    try:
        ipaddress.IPv6Address(match[0])
        return "[IP]"
    except ValueError:  # une heure comme 12:34:56
        return match[0]


def mask_addresses(text: str) -> str:
    """Enlève toute IP et tout e-mail, quelle que soit la personne."""
    text = _visible(text)
    if "." in text:
        text = IPV4.sub("[IP]", text)
    if ":" in text:
        text = IPV6.sub(_mask_ipv6, text)
    if "@" in text:
        text = EMAIL.sub("[EMAIL]", text)
    return text


def mentions_identifier(text: str, event: dict) -> bool:
    lowered = text.lower()
    return (event["subject_id"].lower() in lowered or event["actor"].lower() in lowered
            or event["src_ip"].lower() in lowered or event["dst_ip"].lower() in lowered)


def mask_identifiers(text: str, event: dict) -> str:
    """Pour la table `events` : enlève les identifiants de CET événement, puis toute IP et tout e-mail."""
    text = _visible(text)
    present = [(event[field], label) for field, label in IDENTIFIERS if event[field].lower() in text.lower()]
    # Le plus long d'abord : « bob@mairie.fr » avant « bob ».
    for value, label in sorted(present, key=lambda item: -len(item[0])):
        # Un identifiant très court (« a ») n'est remplacé qu'en mot entier, sinon le texte devient illisible.
        pattern = re.escape(value) if len(value) >= 4 else rf"(?<!\w){re.escape(value)}(?!\w)"
        text = re.sub(pattern, label, text, flags=re.IGNORECASE)
    return mask_addresses(text)
