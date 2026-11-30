"""Policy-as-code: load, validate and evaluate cookie security policies.

Policies are JSON (stdlib) or YAML (needs PyYAML, ``pip install
cookie-security-auditor[policy]``). A policy file looks like:

    version: 1
    rules:
      - name: "session cookies are hardened"
        match: "session*"                 # one pattern, a list, or omitted = all cookies
        require:
          secure: true
          httponly: true
          samesite: [Lax, Strict]
          max_age_seconds: 86400
        severity: high                     # high|medium|low|informational (default: high)
    exceptions:
      - cookie: "prefs"
        rule: "session cookies are hardened"
        reason: "UI preference cookie, holds no credentials"
        expires: "2026-12-31"              # required; expired exceptions no longer suppress

Invalid policies raise PolicyError with a precise message; exceptions whose
``expires`` date has passed are reported and no longer suppress anything.
"""
from __future__ import annotations

import fnmatch
import json
from datetime import date
from typing import Any, Dict, List, Optional

POLICY_VERSION = 1

_ALLOWED_TOP_KEYS = {"version", "description", "rules", "exceptions"}
_REQUIRE_KEYS = {
    "secure", "httponly", "host_only", "partitioned",  # bool
    "samesite",          # str or list[str]
    "max_age_seconds",   # int >= 0
    "path",              # str starting with /
    "prefix",            # "__Host-" or "__Secure-"
}
_BOOL_KEYS = {"secure", "httponly", "host_only", "partitioned"}
_SAMESITE_ALLOWED = {"strict": "Strict", "lax": "Lax", "none": "None"}
_LEVELS = ("high", "medium", "low", "informational")
_PREFIX_ALLOWED = {"__host-": "__Host-", "__secure-": "__Secure-"}
_MAX_MAX_AGE = 10 * 365 * 24 * 3600  # 10 years sanity cap


class PolicyError(ValueError):
    """Raised for invalid policy files; message is safe to print."""


def _fail(msg: str) -> None:
    raise PolicyError(msg)


def _type(value: Any) -> str:
    return type(value).__name__


def _today() -> date:
    return date.today()


def load_policy(path: str) -> Dict[str, Any]:
    """Load and validate a JSON or YAML policy file. Raises PolicyError."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError:
        _fail("policy file not found: {}".format(path))
    except OSError as exc:
        _fail("could not read policy file {}: {}".format(path, exc))

    lowered = path.lower()
    if lowered.endswith((".yaml", ".yml")):
        raw = _load_yaml_text(text, path)
    else:
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            # Maybe the file is YAML despite its extension — try YAML as a fallback.
            raw = _load_yaml_text(text, path, optional=True)
            if raw is None:
                try:
                    raw = json.loads(text)
                except json.JSONDecodeError as exc:
                    _fail("policy file {} is not valid JSON: {}".format(path, exc))
    return parse_policy(raw, path)


def _load_yaml_text(text: str, path: str, optional: bool = False):
    try:
        import yaml  # type: ignore
    except ImportError:
        if optional:
            return None
        _fail(
            "policy file {} looks like YAML but PyYAML is not installed.\n"
            "Install it with:  pip install pyyaml\n"
            "or use JSON instead (JSON is natively supported): --example-policy or see examples/policy.json".format(path))
    try:
        data = yaml.safe_load(text)
    except Exception as exc:
        _fail("policy file {} is not valid YAML: {}".format(path, exc))
    return data


def _normalize_samesite(value: Any, where: str) -> List[str]:
    values = value if isinstance(value, list) else [value]
    if not values:
        _fail("{}: samesite list must not be empty".format(where))
    out = []
    for item in values:
        if not isinstance(item, str):
            _fail("{}: samesite values must be strings, got {}".format(where, _type(item)))
        key = item.strip().lower()
        if key not in _SAMESITE_ALLOWED:
            _fail("{}: samesite {!r} is invalid — use Strict, Lax or None".format(where, item))
        label = _SAMESITE_ALLOWED[key]
        if label not in out:
            out.append(label)
    return out


def _require_entry(key: str, value: Any, where: str):
    if key in _BOOL_KEYS:
        if not isinstance(value, bool):
            _fail("{}: '{}' must be a boolean, got {}".format(where, key, _type(value)))
        return value
    if key == "samesite":
        return _normalize_samesite(value, where)
    if key == "max_age_seconds":
        if isinstance(value, bool) or not isinstance(value, int):
            _fail("{}: 'max_age_seconds' must be an integer number of seconds, got {}".format(where, _type(value)))
        if value < 0 or value > _MAX_MAX_AGE:
            _fail("{}: 'max_age_seconds' must be between 0 and {} (10 years), got {}".format(where, _MAX_MAX_AGE, value))
        return value
    if key == "path":
        if not isinstance(value, str) or not value.startswith("/"):
            _fail("{}: 'path' must be a string starting with '/', got {!r}".format(where, value))
        return value
    if key == "prefix":
        if not isinstance(value, str):
            _fail("{}: 'prefix' must be a string, got {}".format(where, _type(value)))
        key_lower = value.strip().lower()
        if key_lower not in _PREFIX_ALLOWED:
            _fail("{}: 'prefix' must be '__Host-' or '__Secure-', got {!r}".format(where, value))
        return _PREFIX_ALLOWED[key_lower]
    _fail("{}: unknown requirement key '{}'. Valid: {}".format(where, key, ", ".join(sorted(_REQUIRE_KEYS))))


def _normalize_match(value: Any, where: str) -> Optional[List[str]]:
    if value is None:
        return None  # applies to all cookies
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            _fail("{}: match patterns must be non-empty strings, got {!r}".format(where, item))
        out.append(item.strip())
    if not out:
        _fail("{}: 'match' list must not be empty".format(where))
    return out


def parse_policy(raw: Any, source: str = "<policy>") -> Dict[str, Any]:
    """Validate an already-decoded policy object. Raises PolicyError."""
    if not isinstance(raw, dict):
        _fail("policy {} must be a JSON/YAML object at the top level, got {}".format(source, _type(raw)))

    unknown = sorted(set(raw) - _ALLOWED_TOP_KEYS)
    if unknown:
        _fail("policy {}: unknown top-level key(s): {}. Valid keys: {}".format(
            source, ", ".join(unknown), ", ".join(sorted(_ALLOWED_TOP_KEYS))))

    version = raw.get("version", POLICY_VERSION)
    if version != POLICY_VERSION:
        _fail("policy {}: unsupported 'version' {!r} — this tool understands version {} only".format(source, version, POLICY_VERSION))

    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        _fail("policy {}: 'rules' must be a non-empty list of rule objects".format(source))

    rules: List[Dict[str, Any]] = []
    names = set()
    for index, item in enumerate(raw_rules):
        where = "policy {} rule #{}:".format(source, index + 1)
        if not isinstance(item, dict):
            _fail("{} rule must be an object, got {}".format(where, _type(item)))
        unknown_rule = sorted(set(item) - {"name", "match", "require", "severity", "description"})
        if unknown_rule:
            _fail("{} unknown key(s): {}. Valid: name, match, require, severity, description".format(
                where, ", ".join(unknown_rule)))
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            _fail("{} 'name' is required and must be a non-empty string".format(where))
        name = name.strip()
        if name in names:
            _fail("{} duplicate rule name {!r}".format(where, name))
        names.add(name)

        require = item.get("require")
        if not isinstance(require, dict) or not require:
            _fail("{} rule {!r}: 'require' must be a non-empty object of requirements".format(where, name))
        normalized_require = {}
        for key, value in require.items():
            key_norm = str(key).strip().lower()
            if key_norm not in _REQUIRE_KEYS:
                _fail("{} rule {!r}: unknown requirement {!r}. Valid: {}".format(
                    where, name, key, ", ".join(sorted(_REQUIRE_KEYS))))
            normalized_require[key_norm] = _require_entry(key_norm, value, "{} rule {!r}:".format(where, name))

        severity = str(item.get("severity", "high")).strip().lower()
        if severity not in _LEVELS:
            _fail("{} rule {!r}: severity {!r} invalid — use one of {}".format(where, name, severity, ", ".join(_LEVELS)))

        description = item.get("description")
        if description is not None and not isinstance(description, str):
            _fail("{} rule {!r}: description must be a string".format(where, name))

        rules.append({
            "name": name,
            "match": _normalize_match(item.get("match"), "{} rule {!r}:".format(where, name)),
            "require": normalized_require,
            "severity": severity,
            "description": description,
        })

    exceptions: List[Dict[str, Any]] = []
    raw_exceptions = raw.get("exceptions", [])
    if raw_exceptions is None:
        raw_exceptions = []
    if not isinstance(raw_exceptions, list):
        _fail("policy {}: 'exceptions' must be a list of exception objects".format(source))
    for index, item in enumerate(raw_exceptions):
        where = "policy {} exception #{}:".format(source, index + 1)
        if not isinstance(item, dict):
            _fail("{} must be an object, got {}".format(where, _type(item)))
        unknown_exc = sorted(set(item) - {"cookie", "rule", "reason", "expires", "approved_by"})
        if unknown_exc:
            _fail("{} unknown key(s): {}. Valid: cookie, rule, reason, expires, approved_by".format(
                where, ", ".join(unknown_exc)))
        cookie = item.get("cookie")
        if not isinstance(cookie, str) or not cookie.strip():
            _fail("{} 'cookie' is required (name or glob pattern, e.g. 'session*')".format(where))
        rule = item.get("rule")
        if not isinstance(rule, str) or rule not in names:
            _fail("{} 'rule' must name an existing rule. Known rules: {}".format(where, ", ".join(sorted(names))))
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            _fail("{} 'reason' is required and must explain WHY this exception exists".format(where))
        expires_raw = item.get("expires")
        # PyYAML auto-parses ISO dates into datetime.date — accept and normalize those.
        if hasattr(expires_raw, "isoformat") and not isinstance(expires_raw, str):
            try:
                expires = date.fromisoformat(str(expires_raw)[:10])
            except ValueError:
                _fail("{} 'expires' {!r} is not a valid ISO date (YYYY-MM-DD)".format(where, expires_raw))
            item["expires"] = expires.isoformat()
            expires_raw = expires.isoformat()
        if not isinstance(expires_raw, str):
            _fail("{} 'expires' is required and must be an ISO date, e.g. \"2026-12-31\"".format(where))
        try:
            expires = date.fromisoformat(expires_raw.strip())
        except ValueError:
            _fail("{} 'expires' {!r} is not a valid ISO date (YYYY-MM-DD)".format(where, expires_raw))
        approved_by = item.get("approved_by")
        if approved_by is not None and not isinstance(approved_by, str):
            _fail("{} 'approved_by' must be a string".format(where))
        exceptions.append({
            "cookie": cookie.strip(),
            "rule": rule,
            "reason": reason.strip(),
            "expires": expires.isoformat(),
            "approved_by": approved_by.strip() if isinstance(approved_by, str) else None,
        })

    return {
        "version": POLICY_VERSION,
        "source": source,
        "description": raw.get("description") if isinstance(raw.get("description"), str) else None,
        "rules": rules,
        "exceptions": exceptions,
    }


def _effective_max_age_seconds(ck: Dict[str, Any]) -> Optional[float]:
    """Persistent lifetime in seconds; 0 for session cookies; None if unknown."""
    if ck.get("max_age") is not None:
        return float(max(0, ck["max_age"]))
    if ck.get("session_cookie"):
        return 0.0
    expires = ck.get("expires_date")
    if expires:
        try:
            delta = date.fromisoformat(str(expires)) - _today()
        except ValueError:
            return None
        return float(max(0, delta.days) * 24 * 3600)
    return 0.0


def _match_patterns(patterns: Optional[List[str]], name: str) -> bool:
    if patterns is None:
        return True
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _exception_state(exc: Dict[str, Any], today: date) -> str:
    try:
        expires = date.fromisoformat(exc["expires"])
    except ValueError:
        return "invalid"
    return "valid" if expires >= today else "expired"


def evaluate_policy(cookies: List[Dict[str, Any]], policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate a parsed policy against parsed cookie records (never raises)."""
    rules = policy.get("rules", [])
    exceptions = policy.get("exceptions", [])
    today = _today()

    violations: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    expired_exceptions: List[Dict[str, Any]] = []
    applied_rule_names = set()

    for ck in cookies:
        name = str(ck.get("name", "") or "")
        for rule in rules:
            if not _match_patterns(rule.get("match"), name):
                continue
            applied_rule_names.add(rule["name"])
            for requirement, expected in rule["require"].items():
                actual, ok = _check_requirement(ck, requirement, expected)
                if ok:
                    continue
                violation = {
                    "cookie": name,
                    "rule": rule["name"],
                    "requirement": requirement,
                    "expected": _stringify(expected),
                    "actual": _stringify(actual),
                    "severity": rule["severity"],
                    "detail": "rule {!r} requires {}={} but cookie {!r} has {}={}".format(
                        rule["name"], requirement, _stringify(expected), name, requirement, _stringify(actual)),
                }
                matching_exception = next(
                    (exc for exc in exceptions
                     if exc["rule"] == rule["name"] and fnmatch.fnmatchcase(name, exc["cookie"])),
                    None)
                if matching_exception is not None:
                    state = _exception_state(matching_exception, today)
                    if state == "valid":
                        suppressed.append({**violation, "reason": matching_exception["reason"],
                                           "expires": matching_exception["expires"]})
                        continue
                    violation["expired_exception"] = {
                        "reason": matching_exception["reason"],
                        "expires": matching_exception["expires"],
                    }
                    expired_exceptions.append({
                        "cookie": name,
                        "rule": rule["name"],
                        "expires": matching_exception["expires"],
                        "reason": matching_exception["reason"],
                    })
                violations.append(violation)

    for exc in exceptions:
        state = _exception_state(exc, today)
        if state == "expired" and all(
                not (e["cookie"] == exc["cookie"] and e["rule"] == exc["rule"]) for e in expired_exceptions):
            # An expired exception that suppressed nothing (e.g. cookie is now compliant) —
            # still surface it so the rule exception does not linger unnoticed.
            if any(exc["rule"] == rule["name"] for rule in rules):
                expired_exceptions.append({
                    "cookie": exc["cookie"],
                    "rule": exc["rule"],
                    "expires": exc["expires"],
                    "reason": exc["reason"],
                })

    return {
        "source": policy.get("source", "<policy>"),
        "rule_count": len(rules),
        "rules_applied": sorted(applied_rule_names),
        "violations": violations,
        "suppressed": suppressed,
        "expired_exceptions": expired_exceptions,
        "summary": {
            "total_violations": len(violations),
            "cookies_with_violations": len({v["cookie"] for v in violations}),
            "suppressed": len(suppressed),
            "expired_exceptions": len(expired_exceptions),
        },
    }


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[{}]".format(", ".join(str(v) for v in value))
    return str(value)


def _check_requirement(ck: Dict[str, Any], requirement: str, expected: Any):
    if requirement == "secure":
        actual = bool(ck.get("secure"))
        return actual, actual == expected
    if requirement == "httponly":
        actual = bool(ck.get("httponly"))
        return actual, actual == expected
    if requirement == "host_only":
        actual = bool(ck.get("host_only"))
        return actual, actual == expected
    if requirement == "partitioned":
        actual = bool(ck.get("partitioned"))
        return actual, actual == expected
    if requirement == "samesite":
        actual = ck.get("samesite")
        return actual, actual in expected
    if requirement == "max_age_seconds":
        actual = _effective_max_age_seconds(ck)
        if actual is None:
            return "unknown", True  # unparseable lifetime already flagged by the linter
        return int(actual), actual <= expected
    if requirement == "path":
        actual = ck.get("path")
        if actual is None:
            return "(missing)", False
        return actual, actual == expected
    if requirement == "prefix":
        actual = ck.get("prefix") or "none"
        return actual, str(actual).lower() == str(expected).lower()
    return "unknown", True


POLICY_TEMPLATE = {
    "version": 1,
    "description": "Example policy — customize for your application(s).",
    "rules": [
        {
            "name": "session cookies must be hardened",
            "match": ["session*", "*_session", "sess*"],
            "require": {"secure": True, "httponly": True, "samesite": ["Lax", "Strict"],
                        "max_age_seconds": 86400},
            "severity": "high",
            "description": "Session identifiers must be Secure, HttpOnly, SameSite-scoped and rotate daily.",
        },
        {
            "name": "host-only cookies must not leak to subdomains",
            "match": ["__Host-*"],
            "require": {"secure": True, "prefix": "__Host-", "path": "/", "host_only": True},
            "severity": "high",
        },
        {
            "name": "all cookies are Secure",
            "require": {"secure": True},
            "severity": "medium",
        },
    ],
    "exceptions": [
        {
            "cookie": "prefs",
            "rule": "all cookies are Secure",
            "reason": "UI preference experiment on HTTP staging; tracked in TICKET-1234",
            "expires": "2099-12-31",
        },
    ],
}


def example_policy_json() -> str:
    return json.dumps(POLICY_TEMPLATE, indent=2)
