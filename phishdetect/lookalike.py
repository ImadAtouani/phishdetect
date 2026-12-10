"""Domaines qui imitent une marque connue.

Trois techniques, de la plus visible à la plus sournoise :

- combosquatting : la marque entourée d'autres mots (paypal-securite.com, paypal.com.evil.xyz) ;
- typosquatting  : une faute de frappe (paypall.com, pyapal.com) ou un chiffre (paypa1.com) ;
- homoglyphes    : des lettres d'un autre alphabet qui se ressemblent (аpple.com, « а » cyrillique).
"""

from __future__ import annotations

import re
import unicodedata

from .brands import BRANDS, USER_CONTENT_DOMAINS, USER_CONTENT_HOSTS
from .heuristics import KEYWORDS, Finding
from .url import ParsedURL, split_domain

LOOKALIKE, COMBO, BRAND_IN_PATH, OTHER_TLD, USER_CONTENT = 60, 45, 20, 20, 20

# Caractères qui se confondent avec une lettre latine (extrait de la liste Unicode « confusables »)
CONFUSABLES = str.maketrans({
    # cyrillique
    "а": "a", "в": "b", "е": "e", "ё": "e", "і": "i", "ј": "j", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "ӏ": "l", "һ": "h",
    # grec
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w",
    # latin accentué ou rare
    "ı": "i", "ɑ": "a", "ɡ": "g", "ℓ": "l",
})
# Substitutions visuelles en ASCII. Le 1 remplace un l ou un i : on essaie les deux.
DIGITS = ({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"},
          {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
SEQUENCES = (("rn", "m"), ("vv", "w"), ("cl", "d"))

MIN_TYPO_LENGTH = 5    # en dessous, une faute de frappe ressemble à trop de noms (sfr, edf, ebay...)
MIN_SUBSTRING = 5      # « paypal » collé à un mot (securepaypal) ; pas « free » dans « freedom »


# Noms qui sont aussi des mots courants (« free », « orange »...) : pas de recherche de fautes de
# frappe (tree.com n'imite pas free.fr), et la marque n'est signalée dans un nom de domaine que
# s'il contient aussi un mot typique du phishing (orange-remboursement.com, pas orange-county.com).
COMMON_WORDS = frozenset({"free", "orange", "apple", "amazon", "steam", "booking", "live", "office",
                          "outlook", "messenger", "mabanque", "engie", "x", "fb", "caf", "lcl"})


def de(brand: str) -> str:
    """« de PayPal », « d'Amazon »."""
    return f"d'{brand}" if brand[0] in "AEIOUYÉ" else f"de {brand}"


def _reference_names() -> dict[str, str]:
    """Nom comparé (sans extension) → marque : « paypal » → « PayPal »."""
    names = {}
    for brand, domains in BRANDS.items():
        for domain in domains:
            label = split_domain(domain)[1].split(".")[0]
            names.setdefault(label.replace("-", ""), brand)
    return names


NAMES = _reference_names()
OFFICIAL = {domain: brand for brand, domains in BRANDS.items() for domain in domains}


def skeletons(text: str) -> set[str]:
    """Formes « visuelles » de `text` : аpple, app1e et appIe donnent toutes « apple »."""
    base = unicodedata.normalize("NFKC", text).lower().translate(CONFUSABLES)
    base = "".join(c for c in unicodedata.normalize("NFD", base) if not unicodedata.combining(c))
    results = set()
    for digits in DIGITS:
        form = base.translate(str.maketrans(digits))
        for sequence, letter in SEQUENCES:
            form = form.replace(sequence, letter)
        results.add(form)
    return results


def scripts(text: str) -> set[str]:
    """Alphabets utilisés (LATIN, CYRILLIC, GREEK...), d'après le nom Unicode des lettres."""
    return {unicodedata.name(c, "?").split()[0] for c in text if c.isalpha()}


def distance(a: str, b: str) -> int:
    """Nombre minimal de fautes de frappe (ajout, oubli, remplacement, inversion) entre a et b."""
    previous2, previous = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            cost = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb))
            if previous2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, previous2[j - 2] + 1)  # deux lettres inversées
            current.append(cost)
        previous2, previous = previous, current
    return previous[-1]


def _is_typo(name: str, reference: str) -> bool:
    if reference in COMMON_WORDS or len(reference) < MIN_TYPO_LENGTH or abs(len(name) - len(reference)) > 2:
        return False
    return distance(name, reference) <= (2 if len(reference) >= 9 else 1)


def _host_words(host: str) -> set[str]:
    """Mots du nom d'hôte et leurs assemblages : credit-agricole-securite donne aussi creditagricole."""
    words = set()
    for form in skeletons(host):
        for label in form.split("."):
            tokens = [t for t in label.split("-") if t]
            for i in range(len(tokens)):
                for j in range(i + 1, len(tokens) + 1):
                    words.add("".join(tokens[i:j]))
    return words


def _uses_brand(reference: str, words: set[str]) -> bool:
    has_keyword = any(word in KEYWORDS for word in words)
    if reference in COMMON_WORDS:
        return reference in words and has_keyword
    if reference in words:
        return True
    # Collée à un mot typique : securepaypal, paypallogin
    return len(reference) >= MIN_SUBSTRING and any(
        reference in word and word.replace(reference, "", 1) in KEYWORDS for word in words)


def official_brand(url: ParsedURL) -> str | None:
    """Marque dont `url` est un domaine officiel (ou un sous-domaine d'un domaine officiel)."""
    host = url.host
    for domain, brand in OFFICIAL.items():
        if host == domain or host.endswith("." + domain):
            return brand
    return None


def is_user_content(url: ParsedURL) -> bool:
    """Page publiée par n'importe qui sur un service officiel (Google Sites, page perso Free...)."""
    if any(url.host == host or url.host.endswith("." + host) for host in USER_CONTENT_HOSTS):
        return True
    allowed = USER_CONTENT_DOMAINS.get(url.registered_domain)
    return allowed is not None and url.subdomain != "" and url.subdomain not in allowed


def check_lookalike(url: ParsedURL) -> list[Finding]:
    if url.is_ip:
        return []
    brand = official_brand(url)
    if brand and is_user_content(url):
        # Le domaine est officiel, mais pas le contenu : on continue avec les indices du chemin
        found = [Finding("user-content", USER_CONTENT,
                         f"page publiée sur un service {de(brand)} où chacun peut créer la sienne")]
        return found + _brand_in_path(url)
    if brand:
        return [Finding("official", 0, f"domaine officiel {de(brand)}")]

    registered_unicode = split_domain(url.host_unicode)[1]
    name = registered_unicode.split(".")[0]
    found: list[Finding] = []

    # 1. Homoglyphes et chiffres : le nom ressemble à s'y méprendre à une marque
    for form in skeletons(name.replace("-", "")):
        if form in NAMES and form != name:
            tricks = "lettres d'un autre alphabet" if not name.isascii() else "caractères qui se ressemblent"
            found.append(Finding("homoglyph", LOOKALIKE,
                                 f"imite {NAMES[form]} ({form}) avec des {tricks} : {name}"))
            return found
    if len(scripts(name)) > 1:
        found.append(Finding("mixed-scripts", LOOKALIKE,
                             f"mélange d'alphabets dans le nom ({', '.join(sorted(scripts(name)))})"))

    # 2. Typosquatting : une ou deux fautes de frappe
    plain = name.replace("-", "")
    for reference, brand in NAMES.items():
        if plain != reference and _is_typo(plain, reference):
            found.append(Finding("typosquat", LOOKALIKE,
                                 f"ressemble à {brand} ({reference}), à une faute de frappe près : {name}"))
            return found

    # 3. Le nom exact d'une marque, avec une autre extension : peut-être un site local de la marque
    #    (google.com.br), mais à vérifier
    if plain in NAMES and plain not in COMMON_WORDS:
        brand = NAMES[plain]
        message = f"nom {de(brand)}, mais pas sur un domaine officiel connu : {registered_unicode}"
        return found + [Finding("other-tld", OTHER_TLD, message)]

    # 4. Combosquatting : la marque, entourée d'autres mots
    words = _host_words(url.host_unicode)
    for reference, brand in NAMES.items():
        if _uses_brand(reference, words):
            return found + [Finding("combosquat", COMBO,
                                    f"utilise le nom {brand} sans être un domaine officiel {de(brand)}")]

    return found + _brand_in_path(url)


def _brand_in_path(url: ParsedURL) -> list[Finding]:
    """La marque n'apparaît que dans le chemin : indice plus faible."""
    path_tokens = set(re.split(r"[^a-z0-9]+", f"{url.path} {url.query}".lower()))
    for reference, brand in NAMES.items():
        if reference not in COMMON_WORDS and len(reference) >= MIN_TYPO_LENGTH and reference in path_tokens:
            return [Finding("brand-in-path", BRAND_IN_PATH,
                            f"le nom {brand} apparaît dans le chemin, sur un autre site")]
    return []
