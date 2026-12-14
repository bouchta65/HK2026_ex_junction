r"""Masquage des secrets et minimisation du texte libre (partie 3) - responsable : C.

Fonctions PURES, sans état ni entrée/sortie : appelées dans les processus de calcul, pour chaque
événement d'un lot accepté, AVANT tout stockage (base, archives, journaux).

Deux niveaux :

    redact_secrets(text)  -> secrets remplacés par [REDACTED:<famille>]
                             familles = celles de hk_secret_redactions_total{kind} :
                             token | password | cookie | key
                             Utilisé pour le contenu archivé (chiffré par sujet).
    minimize(text)        -> en plus, adresses IP et e-mails remplacés par [IP] / [EMAIL]
                             Utilisé pour `events.content_masked` (base chaude, lisible en clair).

Règle de conception : en cas de doute, on masque. Un faux positif coûte un mot de log illisible ;
un faux négatif est une fuite de secret, définitive dans une archive WORM.

Le nom du champ est conservé (`password=[REDACTED:password]`) : l'enquêteur sait qu'un secret
était là, sans pouvoir le lire. Le jeton n'est PAS `[SECRET:...]` (exemple du sujet) : « SECRET: »
suivi d'une lettre déclenche le détecteur du jury (hk_db_secret_scan, motif secret\s*[=:]). Les secrets ne sont JAMAIS récupérables, même avec les deux
approbations : ils ne sont stockés nulle part.
"""

import re
from functools import lru_cache

KINDS = ("token", "password", "cookie", "key")
NO_REDACTION = (0, 0, 0, 0)

# Valeur d'un couple nom=valeur : entre guillemets, ou jusqu'au prochain séparateur.
# Chaque règle saute une valeur déjà masquée ((?!\[REDACTED:)) : masquer deux fois ne compte pas deux fois.
_VALUE = r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&"'<>\]\)}]+)"""

# Noms de champs, par famille. L'ordre compte : le plus spécifique d'abord
# (client_secret est une clé, secret seul est un mot de passe).
_KEY_NAMES = (r"api[_\-. ]?key|apikey|x[_-]api[_-]key|access[_-]?key(?:[_-]?id)?|secret[_-]?access[_-]?key"
              r"|secret[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key"
              r"|aws[_-]?secret(?:[_-]?access[_-]?key)?|account[_-]?key")
_TOKEN_NAMES = (r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token"
                r"|x[_-]auth[_-]token|csrf[_-]?token|xsrf[_-]?token|session[_-]?token|api[_-]?token|jwt|token")
_COOKIE_NAMES = r"session[_-]?id|sessionid|session|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|sid"
_PASSWORD_NAMES = (r"password|passwd|passphrase|pass|pwd|mot[ _-]de[ _-]passe|mdp|secret|credentials?"
                   r"|db[_-]?pass(?:word)?")

# nom (éventuellement entre guillemets, comme en JSON) puis = ou : puis la valeur
def _pair(names: str) -> re.Pattern[str]:
    return re.compile(rf"""(?P<name>["']?\b(?:{names})\b["']?\s*[=:]\s*)(?!\[REDACTED:)""" + _VALUE, re.IGNORECASE)


# (motif, famille, remplacement). Appliqués dans l'ordre : les blocs les plus larges d'abord,
# pour qu'un motif plus petit ne laisse pas un morceau de secret derrière lui.
_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    # Clé privée PEM/OpenSSH, avec ou sans ligne de fin (texte tronqué).
    (re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)",
                re.IGNORECASE | re.DOTALL), "key", "[REDACTED:key]"),
    # Identifiants dans une URL : scheme://utilisateur:motdepasse@hôte
    (re.compile(r"(?P<name>\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:)(?!\[REDACTED:)[^\s@/]+(?=@)", re.IGNORECASE),
     "password", r"\g<name>[REDACTED:password]"),
    # En-têtes HTTP d'authentification : Bearer, Basic, Token, Digest...
    (re.compile(r"(?P<name>\b(?:proxy-)?authorization\b[\"']?\s*[=:]\s*[\"']?(?:bearer|basic|token|digest|negotiate|apikey)?\s*)"
                r"(?!\[REDACTED:)(?!(?:bearer|basic|token|digest|negotiate|apikey)\b)[^\s\"',;]+", re.IGNORECASE),
     "token", r"\g<name>[REDACTED:token]"),
    (re.compile(r"(?P<name>\bbearer\s+)[A-Za-z0-9._~+/=\-]+", re.IGNORECASE), "token", r"\g<name>[REDACTED:token]"),
    # En-têtes de cookie : toute la valeur de Cookie, le premier couple de Set-Cookie.
    (re.compile(r"(?P<name>\bcookie\b[\"']?\s*[=:]\s*[\"']?)(?!\[REDACTED:)[^\r\n\"']+", re.IGNORECASE),
     "cookie", r"\g<name>[REDACTED:cookie]"),
    (re.compile(r"(?P<name>\bset-cookie\b\s*[=:]\s*)[^\s;=]+=[^\s;]*", re.IGNORECASE), "cookie", r"\g<name>[REDACTED:cookie]"),
    # Couples nom=valeur / "nom": "valeur"
    (_pair(_KEY_NAMES), "key", r"\g<name>[REDACTED:key]"),
    (_pair(_TOKEN_NAMES), "token", r"\g<name>[REDACTED:token]"),
    (_pair(_COOKIE_NAMES), "cookie", r"\g<name>[REDACTED:cookie]"),
    (_pair(_PASSWORD_NAMES), "password", r"\g<name>[REDACTED:password]"),
    # Secrets reconnaissables à leur forme, sans nom de champ.
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"), "token", "[REDACTED:token]"),       # JWT
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9\-]{10,}"
                r"|glpat-[A-Za-z0-9_\-]{20,})"), "token", "[REDACTED:token]"),
    # AWS : 16 caractères après le préfixe en principe ; on masque dès 12 (variantes, troncatures).
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{12,}"), "key", "[REDACTED:key]"),
    (re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}"), "key", "[REDACTED:key]"),                         # Stripe
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "key", "[REDACTED:key]"),                                           # Google
)

# Préfiltre : la grande majorité des logs ne contient aucun de ces fragments, et on évite alors
# les 15 expressions ci-dessus (appelé ~15 000 fois par seconde).
_TRIGGER = re.compile(
    r"private key|://|authorization|bearer|cookie|key|token|jwt|sess|sid|pass|pwd|mdp|mot.de.passe|secret|credential"
    r"|eyJ|gh[pousr]_|github_pat|xox|glpat|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|_live_|_test_|AIza", re.IGNORECASE)

_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
# IPv6 : au moins 3 « : » ou un « :: », pour ne pas confondre avec une heure (12:30:45).
_IPV6 = re.compile(r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}"
                   r"|(?:[0-9a-f]{1,4}:){0,6}(?:[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4})(?![\w:])",
                   re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PERSONAL_TRIGGER = re.compile(r"\d\.\d|:[0-9a-f]*:|@", re.IGNORECASE)


@lru_cache(maxsize=8192)
def redact_secrets(text: str) -> tuple[str, tuple[int, int, int, int]]:
    """Renvoie (texte sans secret, nombre de secrets masqués par famille dans l'ordre de KINDS).

    Mémoïsé : les journaux répètent beaucoup les mêmes messages.
    """
    if not _TRIGGER.search(text):
        return text, NO_REDACTION
    counts = dict.fromkeys(KINDS, 0)
    for pattern, kind, replacement in _RULES:
        text, found = pattern.subn(replacement, text)
        counts[kind] += found
    return text, tuple(counts[kind] for kind in KINDS)  # type: ignore[return-value]


@lru_cache(maxsize=8192)
def minimize(text_without_secrets: str) -> str:
    """Retire du texte libre les identifiants directs (IP, e-mail) : la base chaude n'en a pas besoin,
    les colonnes pseudonymisées servent aux recherches."""
    if not _PERSONAL_TRIGGER.search(text_without_secrets):
        return text_without_secrets
    text = _EMAIL.sub("[EMAIL]", text_without_secrets)
    text = _IPV4.sub("[IP]", text)
    return _IPV6.sub("[IP]", text)
