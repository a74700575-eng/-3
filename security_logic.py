from __future__ import annotations

import math
import re
import secrets
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address
from urllib.parse import urlparse

URL_SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
YEAR_ONLY_PATTERN = re.compile(r"^(19|20)\d{2,}$")

COMMON_WEAK_WORDS = {
    "password",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "123456",
    "12345678",
    "111111",
}

PHISHING_KEYWORDS = {
    "login",
    "verify",
    "secure",
    "update",
    "password",
    "confirm",
    "wallet",
    "recovery",
}

SUSPICIOUS_TLDS = {"zip", "click", "top", "gq", "tk", "work", "rest", "kim", "country"}
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "rb.gy",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
}

MAX_URL_INPUT_LENGTH = 2048
MAX_PASSWORD_SCORE = 10
PASSPHRASE_DEFAULT_WORDS = 4
PASSPHRASE_MIN_WORDS = 3
PASSPHRASE_MAX_WORDS = 8
PASSPHRASE_WORDLIST = (
    "amber",
    "anchor",
    "apex",
    "beacon",
    "blossom",
    "breeze",
    "canyon",
    "cipher",
    "comet",
    "coral",
    "delta",
    "ember",
    "falcon",
    "fjord",
    "frost",
    "galaxy",
    "harbor",
    "hazel",
    "horizon",
    "ivy",
    "jade",
    "jet",
    "lunar",
    "maple",
    "meadow",
    "mesa",
    "mosaic",
    "nimbus",
    "onyx",
    "opal",
    "orbit",
    "pearl",
    "pine",
    "quartz",
    "raven",
    "ripple",
    "sable",
    "sierra",
    "solstice",
    "spruce",
    "summit",
    "thunder",
    "topaz",
    "traveler",
    "valley",
    "velvet",
    "vertex",
    "willow",
    "zephyr",
)


def _build_sequential_windows() -> frozenset[str]:
    sources = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm")
    windows: set[str] = set()
    for source in sources:
        for idx in range(len(source) - 3):
            chunk = source[idx : idx + 4]
            windows.add(chunk)
            windows.add(chunk[::-1])
    return frozenset(windows)


SEQUENTIAL_WINDOWS = _build_sequential_windows()


@dataclass(frozen=True)
class PasswordAssessment:
    level: str
    score: int
    max_score: int
    recommendations: tuple[str, ...]


@dataclass(frozen=True)
class LinkAssessment:
    label: str
    score: int
    reasons: tuple[str, ...]


def dedupe_messages(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def normalize_url_for_parsing(raw_url: str) -> tuple[str, bool]:
    candidate = raw_url.strip()
    if not candidate:
        return "", False
    if URL_SCHEME_PATTERN.match(candidate):
        return candidate, True
    return f"//{candidate}", False


def estimate_entropy_bits(
    length: int,
    has_lower: bool,
    has_upper: bool,
    has_digit: bool,
    has_symbol: bool,
) -> float:
    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32
    if pool == 0:
        return 0.0
    return length * math.log2(pool)


def has_sequential_pattern(password_lower: str) -> bool:
    if len(password_lower) < 4:
        return False
    for idx in range(len(password_lower) - 3):
        if password_lower[idx : idx + 4] in SEQUENTIAL_WINDOWS:
            return True
    return False


@lru_cache(maxsize=1024)
def _evaluate_password_cached(password: str) -> PasswordAssessment:
    score = 0
    recommendations: list[str] = []
    password_lower = password.lower()
    length = len(password)

    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False
    repeated_triplet = False
    unique_chars: set[str] = set()
    prev1 = ""
    prev2 = ""

    for char in password:
        unique_chars.add(char)
        if char.islower():
            has_lower = True
        elif char.isupper():
            has_upper = True
        elif char.isdigit():
            has_digit = True
        else:
            has_symbol = True

        if char == prev1 == prev2:
            repeated_triplet = True
        prev2 = prev1
        prev1 = char

    entropy_bits = estimate_entropy_bits(length, has_lower, has_upper, has_digit, has_symbol)

    if length >= 16:
        score += 2
    elif length >= 12:
        score += 1
        recommendations.append("Use at least 16 characters for stronger security.")
    else:
        recommendations.append("Increase length to at least 16 characters.")

    if has_lower and has_upper:
        score += 1
    else:
        recommendations.append("Mix uppercase and lowercase letters.")

    if has_digit:
        score += 1
    else:
        recommendations.append("Include at least one number.")

    if has_symbol:
        score += 1
    else:
        recommendations.append("Include symbols like !@#$%^&*.")

    contains_weak_word = any(word in password_lower for word in COMMON_WEAK_WORDS)
    if not contains_weak_word and not password.isdigit():
        score += 1
    else:
        recommendations.append("Avoid common words, keyboard patterns, or fully numeric passwords.")

    if repeated_triplet:
        recommendations.append("Avoid repeated character patterns like aaa or 111.")
    else:
        score += 1

    unique_ratio = (len(unique_chars) / length) if length else 0
    if unique_ratio >= 0.6 and length >= 12:
        score += 1
    else:
        recommendations.append("Increase character variety and avoid repeated blocks.")

    if has_sequential_pattern(password_lower):
        recommendations.append("Avoid sequential patterns like 1234, abcd, or qwerty.")
    else:
        score += 1

    if YEAR_ONLY_PATTERN.fullmatch(password):
        recommendations.append("Avoid year-based passwords.")

    if entropy_bits >= 60:
        score += 1
    else:
        recommendations.append("Use a less predictable combination to improve entropy.")

    if password.isdigit():
        recommendations.append("Numeric-only passwords are easy to crack. Add letters and symbols.")
        score = min(score, 2)

    if score <= 2:
        level = "Weak"
    elif score <= 5:
        level = "Moderate"
    elif score <= 8:
        level = "Strong"
    else:
        level = "Very strong"

    return PasswordAssessment(level, score, MAX_PASSWORD_SCORE, dedupe_messages(recommendations))


def evaluate_password_strength(password: str) -> tuple[str, int, int, list[str]]:
    result = _evaluate_password_cached(password)
    return result.level, result.score, result.max_score, list(result.recommendations)


def generate_passphrase(word_count: int = PASSPHRASE_DEFAULT_WORDS) -> str:
    selected = [secrets.choice(PASSPHRASE_WORDLIST) for _ in range(word_count)]
    number = str(secrets.randbelow(900) + 100)
    symbol = secrets.choice(("!", "@", "#", "$", "%", "&", "*"))
    return "-".join(selected) + f"-{number}{symbol}"


@lru_cache(maxsize=1024)
def _evaluate_link_cached(url: str) -> LinkAssessment:
    reasons: list[str] = []
    risk_score = 0

    raw_url = url.strip()
    normalized_url, had_scheme = normalize_url_for_parsing(raw_url)
    parsed = urlparse(normalized_url)
    host = parsed.hostname or ""

    if len(raw_url) > MAX_URL_INPUT_LENGTH:
        risk_score += 2
        reasons.append("URL is too long and likely malformed.")

    if not had_scheme:
        risk_score += 2
        reasons.append("Missing URL scheme (http/https).")
    elif parsed.scheme != "https":
        risk_score += 2
        reasons.append("URL is not using HTTPS.")
        if parsed.scheme not in {"http", "https"}:
            risk_score += 1
            reasons.append("Unexpected URL scheme.")

    if not host:
        risk_score += 3
        reasons.append("Host is missing or malformed.")
    else:
        host_lower = host.lower()
        try:
            ip_obj = ip_address(host_lower)
            risk_score += 2
            reasons.append("Uses direct IP address instead of a normal domain.")
            if ip_obj.is_private or ip_obj.is_loopback:
                risk_score += 1
                reasons.append("Targets a private/local IP which is commonly abused in scam instructions.")
        except ValueError:
            pass

        if "xn--" in host_lower:
            risk_score += 2
            reasons.append("Contains punycode, possible lookalike domain.")
        if host_lower.count("-") >= 3:
            risk_score += 1
            reasons.append("Domain has many hyphens, often seen in phishing links.")
        if len(host_lower) > 35:
            risk_score += 1
            reasons.append("Domain is unusually long.")
        if host_lower.count(".") >= 4:
            risk_score += 1
            reasons.append("Domain has many subdomains and can be misleading.")
        tld = host_lower.split(".")[-1] if "." in host_lower else ""
        if tld in SUSPICIOUS_TLDS:
            risk_score += 1
            reasons.append("Domain uses a commonly abused TLD.")
        if host_lower in SHORTENER_DOMAINS:
            risk_score += 1
            reasons.append("Uses a URL shortener, hiding the final destination.")
        if any(ord(char) > 127 for char in host_lower):
            risk_score += 2
            reasons.append("Domain contains non-ASCII characters that can spoof brand names.")
        if parsed.username or parsed.password:
            risk_score += 2
            reasons.append("Contains embedded credentials in the URL.")

    full_url_lower = raw_url.lower()
    keyword_hits = sum(1 for word in PHISHING_KEYWORDS if word in full_url_lower)
    if keyword_hits >= 1:
        risk_score += 1
        reasons.append("Contains high-pressure account keywords.")
    if keyword_hits >= 3:
        risk_score += 1
        reasons.append("Contains multiple urgency keywords often used in phishing.")

    if len(raw_url) > 120:
        risk_score += 1
        reasons.append("Very long link can hide suspicious segments.")

    if " " in raw_url:
        risk_score += 1
        reasons.append("Contains whitespace, which is uncommon for legitimate links.")

    if risk_score <= 2:
        label = "Low"
    elif risk_score <= 5:
        label = "Medium"
    else:
        label = "High"

    return LinkAssessment(label, risk_score, dedupe_messages(reasons))


def evaluate_link_risk(url: str) -> tuple[str, int, list[str]]:
    result = _evaluate_link_cached(url)
    return result.label, result.score, list(result.reasons)
