"""Credential redaction for logs, errors and reports.

Cookie *values* are never captured anywhere in this codebase; the patterns
below are defence-in-depth for anything an underlying library might echo
back (URLs with credential query params, Authorization headers, JWTs).
"""
import re
from typing import Optional

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")
_AUTH_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic|token)\s+[^\s,;\"']+")
_COOKIE_RE = re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^;\n\r]*")
_QUERY_CRED_RE = re.compile(
    r"(?i)((?:access_token|refresh_token|id_token|api[_-]?key|apikey|token|password|passwd|pwd|secret|session(?:id)?|auth(?:_token)?|private[_-]?key|client[_-]?secret|key)=)[^&\s#\"']+")
_GENERIC_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]{8,}")


def redact(text: object) -> str:
    """Redact credential-looking substrings from *text*."""
    if text is None:
        return ""
    out = str(text)
    out = _JWT_RE.sub("[REDACTED-JWT]", out)
    out = _AUTH_RE.sub(lambda m: m.group(1) + (m.group(2) + " " if m.group(2) else "") + "[REDACTED]", out)
    out = _COOKIE_RE.sub(lambda m: m.group(1) + "[REDACTED]", out)
    out = _QUERY_CRED_RE.sub(lambda m: m.group(1) + "[REDACTED]", out)
    out = _GENERIC_BEARER_RE.sub("Bearer [REDACTED]", out)
    return out


def redact_url(url: Optional[str]) -> str:
    """Redact credential-looking query parameters from a URL for display."""
    if not url:
        return ""
    return redact(url)
