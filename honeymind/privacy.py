"""Deterministic redaction for attacker-controlled evidence."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from honeymind.config import PRIVACY

_SECRET = re.compile(
    r"""(?i)(authorization|cookie|set-cookie|token|secret|password|passwd|api[-_]?key|session)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^&\s;]+)"""
)
_AUTH = re.compile(r"(?i)\b(bearer|basic)\s+[^\s]+")


def redact_text(value: object, limit: int = PRIVACY.max_command_chars) -> str:
    text = str(value or "")[:limit]
    text = _AUTH.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    return _SECRET.sub(r"\1=[REDACTED]", text)


def redact_query(query: str) -> str:
    pairs = []
    for key, value in parse_qsl(query[: PRIVACY.max_body_chars], keep_blank_values=True):
        if re.search(r"(?i)(pass|token|secret|auth|key|cookie|session)", key):
            value = "[REDACTED]"
        pairs.append((key[:128], value[:256]))
    return urlencode(pairs)


def redact_path(path: str) -> str:
    parts = urlsplit(path[: PRIVACY.max_body_chars])
    return urlunsplit(("", "", parts.path, redact_query(parts.query), ""))


def redact_headers(headers: dict) -> dict:
    return {str(k)[:128]: "[REDACTED]" for k in list(headers)[:64]}
