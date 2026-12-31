"""Leakage-free feature engineering for indicators, vulnerabilities, and time series."""

from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "ru", "tk", "ml", "ga", "cf", "gq",
    "pw", "cc", "su", "team", "chat", "zya", "me", "info", "biz", "ws",
    "click", "link", "vip", "work", "cfd", "shop", "online",
}

SUSPICIOUS_TOKENS = (
    "login", "verify", "update", "secure", "account", "bank", "wallet",
    "signin", "auth", "support", "confirm", "password", "billing",
    "bot", "arm", "mips", "elf", "bin", "exe", "payload", "shell",
    "whatsapp", "paypal", "microsoft", "apple", "amazon",
)

VOWELS = set("aeiou")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_host_and_path(raw_indicator: str) -> tuple[str, str]:
    text = (raw_indicator or "").strip()
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
        path = (parsed.path or "") + (("?" + parsed.query) if parsed.query else "")
        return host.lower(), path.lower()

    # Handle host:port or domain/path without scheme
    if "/" in text:
        host_part, path_part = text.split("/", 1)
        path = "/" + path_part
    else:
        host_part, path = text, ""

    # Strip port on IPv4/domain
    if ":" in host_part and host_part.count(":") == 1:
        host_part = host_part.split(":", 1)[0]
    return host_part.lower(), path.lower()


def is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def longest_run(text: str, predicate) -> int:
    best = 0
    curr = 0
    for ch in text:
        if predicate(ch):
            curr += 1
            if curr > best:
                best = curr
        else:
            curr = 0
    return best


HOST_FEATURE_NAMES = [
    "host_length",
    "subdomain_count",
    "digit_count",
    "digit_ratio",
    "hyphen_count",
    "host_entropy",
    "tld_length",
    "suspicious_tld",
    "vowel_ratio",
    "max_consec_digits",
    "max_consec_consonants",
    "host_keyword_hits",
]

FULL_INDICATOR_FEATURE_NAMES = HOST_FEATURE_NAMES + [
    "is_ip_literal",
    "has_path",
    "path_length",
    "path_entropy",
    "path_keyword_hits",
]


def extract_host_features(raw_indicator: str) -> dict[str, float]:
    """Extract apples-to-apples lexical host features (no URL-path/scheme leakage)."""
    host, _ = extract_host_and_path(raw_indicator)
    ip_flag = is_ip_literal(host)
    alpha_chars = [c for c in host if c.isalpha()]
    digits = sum(1 for c in host if c.isdigit())
    hyphens = host.count("-")
    parts = [p for p in host.split(".") if p]
    tld = "" if (ip_flag or len(parts) < 2) else parts[-1]
    subdomains = 0 if (ip_flag or len(parts) <= 2) else len(parts) - 2

    vowel_count = sum(1 for c in alpha_chars if c in VOWELS)
    vowel_ratio = (vowel_count / len(alpha_chars)) if alpha_chars else 0.0

    return {
        "host_length": float(len(host)),
        "subdomain_count": float(subdomains),
        "digit_count": float(digits),
        "digit_ratio": float(digits / len(host)) if host else 0.0,
        "hyphen_count": float(hyphens),
        "host_entropy": float(round(shannon_entropy(host), 4)),
        "tld_length": float(len(tld)),
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "vowel_ratio": float(round(vowel_ratio, 4)),
        "max_consec_digits": float(longest_run(host, str.isdigit)),
        "max_consec_consonants": float(
            longest_run(host, lambda c: c.isalpha() and c not in VOWELS)
        ),
        "host_keyword_hits": float(sum(1 for tok in SUSPICIOUS_TOKENS if tok in host)),
    }


def extract_full_indicator_features(raw_indicator: str) -> dict[str, float]:
    """Extract full indicator features (used when all classes can have IPs/URLs/paths)."""
    host, path = extract_host_and_path(raw_indicator)
    feats = extract_host_features(raw_indicator)
    clean_path = "" if path in ("", "/") else path
    feats["is_ip_literal"] = 1.0 if is_ip_literal(host) else 0.0
    feats["has_path"] = 1.0 if clean_path else 0.0
    feats["path_length"] = float(len(clean_path))
    feats["path_entropy"] = float(round(shannon_entropy(clean_path), 4))
    feats["path_keyword_hits"] = float(sum(1 for tok in SUSPICIOUS_TOKENS if tok in clean_path))
    return feats


def parse_cvss_vector(vector: str) -> dict[str, str]:
    """Parse CVSS v3.x vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)."""
    out = {"AV": "UNK", "AC": "UNK", "PR": "UNK", "UI": "UNK", "S": "UNK", "C": "UNK", "I": "UNK", "A": "UNK"}
    for part in str(vector or "").split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            if k in out:
                out[k] = v
    return out


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())
