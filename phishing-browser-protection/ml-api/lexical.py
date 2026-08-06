import re
import math
from urllib.parse import urlparse


SUSPICIOUS_TLDS = [
    "xyz","top","club","shop","site","online",
    "buzz","info","tk","ml","ga","cf","ru"
]


PHISHING_WORDS = [
    "login","verify","bank","secure",
    "update","account","signin","confirm"
]


BRAND_WORDS = [
    "paypal","google","amazon","facebook",
    "microsoft","apple","netflix"
]


# -----------------------------
# Helper Functions
# -----------------------------


def shannon_entropy(string):

    if len(string) == 0:
        return 0

    prob = [float(string.count(c)) / len(string) for c in set(string)]
    entropy = -sum([p * math.log2(p) for p in prob])

    return entropy


def digit_ratio(url):

    if len(url) == 0:
        return 0

    digits = sum(c.isdigit() for c in url)
    return digits / len(url)


def letter_ratio(url):

    if len(url) == 0:
        return 0

    letters = sum(c.isalpha() for c in url)
    return letters / len(url)


def special_char_ratio(url):

    if len(url) == 0:
        return 0

    special = re.findall(r"[^a-zA-Z0-9]", url)

    return len(special) / len(url)


def uppercase_ratio(url):

    if len(url) == 0:
        return 0

    upper = sum(c.isupper() for c in url)

    return upper / len(url)


def has_ip(domain):

    pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

    return 1 if re.match(pattern, domain) else 0


def keyword_flag(url, words):

    url = url.lower()

    return 1 if any(word in url for word in words) else 0


def consecutive_digits(url):

    return 1 if re.search(r"\d{4,}", url) else 0


def consecutive_consonants(domain):

    return 1 if re.search(r"[bcdfghjklmnpqrstvwxyz]{5,}", domain) else 0


# -----------------------------
# Feature Extraction
# -----------------------------


def extract_lexical_features(url):

    parsed = urlparse(url)

    domain = parsed.netloc
    path = parsed.path
    query = parsed.query

    features = {}

    # URL Length
    features["url_length"] = len(url)
    features["domain_length"] = len(domain)
    features["path_length"] = len(path)
    features["query_length"] = len(query)

    # Character Counts
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_underscore"] = url.count("_")
    features["num_slash"] = url.count("/")
    features["num_question"] = url.count("?")
    features["num_equal"] = url.count("=")
    features["num_at"] = url.count("@")

    # Digits / Letters
    features["num_digits"] = sum(c.isdigit() for c in url)
    features["num_letters"] = sum(c.isalpha() for c in url)

    # Domain Structure
    tokens = domain.split(".")
    features["num_subdomains"] = len(tokens)
    features["longest_subdomain_token"] = max(len(t) for t in tokens)
    features["avg_subdomain_length"] = sum(len(t) for t in tokens) / len(tokens)

    # TLD
    tld = tokens[-1] if tokens else ""
    features["tld_length"] = len(tld)
    features["suspicious_tld"] = 1 if tld in SUSPICIOUS_TLDS else 0

    # Entropy
    features["domain_entropy"] = shannon_entropy(domain)
    features["url_entropy"] = shannon_entropy(url)

    # Ratios
    features["digit_ratio"] = digit_ratio(url)
    features["letter_ratio"] = letter_ratio(url)
    features["special_char_ratio"] = special_char_ratio(url)
    features["uppercase_ratio"] = uppercase_ratio(url)

    # Complexity
    features["path_depth"] = path.count("/")
    features["url_token_count"] = len(re.split(r"[./\-]", url))
    features["domain_token_count"] = len(tokens)
    features["max_token_length"] = max(len(t) for t in re.split(r"[./\-]", url) if t)

    # Phishing Indicators
    features["has_ip"] = has_ip(domain)
    features["has_https"] = 1 if parsed.scheme == "https" else 0

    features["suspicious_keyword"] = keyword_flag(url, PHISHING_WORDS)
    features["brand_keyword"] = keyword_flag(url, BRAND_WORDS)

    features["login_keyword"] = 1 if "login" in url.lower() else 0
    features["secure_keyword"] = 1 if "secure" in url.lower() else 0
    features["verify_keyword"] = 1 if "verify" in url.lower() else 0

    # Pattern Indicators
    features["consecutive_digits"] = consecutive_digits(url)
    features["consecutive_consonants"] = consecutive_consonants(domain)

    return features