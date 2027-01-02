from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "anthropic-api-key",
    "openai-api-key",
    "x-goog-api-key",
    "x-auth-token",
    "mcp-session-id",
}

SENSITIVE_QUERY_PARAMS = {
    "api_key",
    "apikey",
    "key",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "secret",
    "password",
    "sig",
    "signature",
}

INLINE_SECRET_RE = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|"
    r"sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{32,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})\b"
)

INLINE_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})\b",
    re.IGNORECASE,
)

INLINE_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api_key|apikey|key|token|access_token|refresh_token|client_secret|secret|password|sig|signature)=)([^&#\x22\x27\s]+)",
    re.IGNORECASE,
)


def scrub_text(text: str) -> str:
    if not text:
        return text
    out = INLINE_SECRET_RE.sub("[REDACTED_SECRET]", text)
    out = INLINE_AUTH_SCHEME_RE.sub("[REDACTED_SECRET]", out)
    return INLINE_QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)


def scrub_url(raw_url: str) -> str:
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return scrub_text(raw_url)
    netloc = parts.netloc
    if "@" in netloc:
        _, hostpart = netloc.rsplit("@", 1)
        netloc = f"REDACTED:REDACTED@{hostpart}"
    if parts.query:
        q = [
            (k, "[REDACTED]" if k.lower() in SENSITIVE_QUERY_PARAMS else scrub_text(v))
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
        ]
        query = urlencode(q)
    else:
        query = ""
    return urlunsplit((parts.scheme, netloc, scrub_text(parts.path), query, scrub_text(parts.fragment)))


def scrub_headers(
    headers: Iterable[tuple[str, str]],
    extra_sensitive: Iterable[str] = (),
) -> dict[str, str]:
    deny = SENSITIVE_HEADERS | {h.lower() for h in extra_sensitive}
    out: dict[str, str] = {}
    for k, v in headers:
        kl = k.lower()
        # Preserve content-encoding so gzip/deflate raw transport streams decode identically on replay
        if kl in ("content-length", "transfer-encoding"):
            continue
        out[kl] = "[REDACTED]" if kl in deny else scrub_text(v)
    return out
