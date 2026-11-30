"""Audit profiles (basic/standard/strict) and JSON configuration files.

Precedence: built-in defaults < profile < config file < explicit CLI flags
(for flags that can force things ON, e.g. --json; numeric flags fall back
config -> profile/default when not explicitly passed).
"""
from __future__ import annotations

import json
from typing import Any, Dict, Optional, Tuple

from .meta import __tool_name__  # noqa: F401  (kept for error messages)
from .parsing import ALL_CHECKS, default_checks

PROFILES: Dict[str, Dict[str, Any]] = {
    "basic": {
        "description": "Fast triage: only Secure, HttpOnly and SameSite are checked.",
        "checks": {name: (name in ("secure", "httponly", "samesite")) for name in ALL_CHECKS},
        "long_lifetime_days": 365,
        "promote_context": False,
        "fail_levels": ["high", "medium", "low"],
        "security_headers": False,
    },
    "standard": {
        "description": "The recommended default: every check enabled with documented thresholds.",
        "checks": default_checks(),
        "long_lifetime_days": 365,
        "promote_context": False,
        "fail_levels": ["high", "medium", "low"],
        "security_headers": True,
    },
    "strict": {
        "description": "Paranoid mode: all checks, context recommendations count as failures, "
                       "and persistent cookies are flagged after 30 days.",
        "checks": default_checks(),
        "long_lifetime_days": 30,
        "promote_context": True,
        "fail_levels": ["high", "medium", "low"],
        "security_headers": True,
    },
}

VALID_LEVELS = ("high", "medium", "low", "informational")

# top-level config keys -> (kind, help)
_CONFIG_KEYS = {
    "profile": "str — one of: basic, standard, strict",
    "timeout": "number — network timeout in seconds (> 0)",
    "max_redirects": "int — max redirect hops to follow (>= 0)",
    "threads": "int — batch worker threads (>= 1)",
    "long_lifetime_days": "int — flag persistent cookies older than this (>= 1)",
    "same_host_only": "bool — never follow cross-host redirects",
    "color": "bool — force ANSI colour on (off still yields to --no-color)",
    "fail_levels": "list — levels that trigger exit 3 with --fail-on-findings",
    "checks": "object — per-check on/off toggles",
}


class ConfigError(ValueError):
    """Raised for invalid configuration files; message is user-safe."""


def _type_name(value: Any) -> str:
    return type(value).__name__


def load_config(path: str) -> Dict[str, Any]:
    """Load and validate a JSON config file. Raises ConfigError on any problem."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        raise ConfigError("config file not found: {}".format(path)) from None
    except json.JSONDecodeError as exc:
        raise ConfigError("config file {} is not valid JSON: {}".format(path, exc)) from exc
    except OSError as exc:
        raise ConfigError("could not read config file {}: {}".format(path, exc)) from exc

    if not isinstance(raw, dict):
        raise ConfigError("config file {} must contain a JSON object, got {}".format(path, _type_name(raw)))

    unknown = sorted(set(raw) - set(_CONFIG_KEYS))
    if unknown:
        raise ConfigError(
            "unknown config key(s): {}. Valid keys: {}".format(
                ", ".join(unknown), ", ".join(sorted(_CONFIG_KEYS))))

    cfg: Dict[str, Any] = {}

    if "profile" in raw:
        value = raw["profile"]
        if not isinstance(value, str) or value not in PROFILES:
            raise ConfigError("profile must be one of: {} (got {!r})".format(
                ", ".join(sorted(PROFILES)), value))
        cfg["profile"] = value

    def number(key: str, minimum: float) -> Optional[float]:
        if key not in raw:
            return None
        value = raw[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError("{} must be a number, got {}".format(key, _type_name(value)))
        if value < minimum:
            raise ConfigError("{} must be >= {}, got {}".format(key, minimum, value))
        return value

    if (value := number("timeout", 0.001)) is not None:
        cfg["timeout"] = float(value)
    if (value := number("max_redirects", 0)) is not None:
        cfg["max_redirects"] = int(value)
    if (value := number("threads", 1)) is not None:
        cfg["threads"] = int(value)
    if (value := number("long_lifetime_days", 1)) is not None:
        cfg["long_lifetime_days"] = int(value)

    for key in ("same_host_only", "color"):
        if key in raw:
            value = raw[key]
            if not isinstance(value, bool):
                raise ConfigError("{} must be a boolean, got {}".format(key, _type_name(value)))
            cfg[key] = value

    if "fail_levels" in raw:
        value = raw["fail_levels"]
        if (not isinstance(value, list) or not value
                or any(not isinstance(v, str) for v in value)):
            raise ConfigError("fail_levels must be a non-empty list of level names: "
                              "high, medium, low, informational")
        bad = [v for v in value if v not in VALID_LEVELS]
        if bad:
            raise ConfigError("fail_levels contains invalid level(s): {}. Valid: {}".format(
                ", ".join(bad), ", ".join(VALID_LEVELS)))
        cfg["fail_levels"] = list(dict.fromkeys(value))

    if "checks" in raw:
        value = raw["checks"]
        if not isinstance(value, dict):
            raise ConfigError("checks must be an object with boolean values, got {}".format(_type_name(value)))
        unknown_checks = sorted(set(value) - set(ALL_CHECKS))
        if unknown_checks:
            raise ConfigError(
                "unknown check(s): {}. Valid checks: {}".format(
                    ", ".join(unknown_checks), ", ".join(ALL_CHECKS)))
        for key, enabled in value.items():
            if not isinstance(enabled, bool):
                raise ConfigError("checks.{} must be a boolean, got {}".format(key, _type_name(enabled)))
        cfg["checks"] = dict(value)

    return cfg


def resolve_options(cli_profile: Optional[str], config_path: Optional[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Merge defaults < profile < config file.

    Returns (runtime, audit_opts):
      runtime    — timeout/max_redirects/threads/same_host_only/color/fail_levels/profile
      audit_opts — checks/long_lifetime_days/promote_context/profile/security_headers
    """
    cfg = load_config(config_path) if config_path else {}
    profile = cli_profile or cfg.get("profile") or "standard"
    base = PROFILES[profile]

    checks = dict(base["checks"])
    checks.update(cfg.get("checks", {}))

    long_lifetime_days = int(cfg.get("long_lifetime_days", base["long_lifetime_days"]))
    fail_levels = list(cfg.get("fail_levels", base["fail_levels"]))

    runtime = {
        "profile": profile,
        "profile_description": base["description"],
        "timeout": cfg.get("timeout", 10.0),
        "max_redirects": cfg.get("max_redirects", 10),
        "threads": cfg.get("threads", 8),
        "same_host_only": cfg.get("same_host_only", False),
        "color": cfg.get("color", None),  # None = auto
        "fail_levels": fail_levels,
    }
    audit_opts = {
        "profile": profile,
        "checks": checks,
        "long_lifetime_days": long_lifetime_days,
        "promote_context": bool(base["promote_context"]),
        "security_headers": bool(base.get("security_headers", True)),
    }
    return runtime, audit_opts


def example_config() -> str:
    return json.dumps({
        "profile": "standard",
        "timeout": 10,
        "max_redirects": 10,
        "threads": 8,
        "long_lifetime_days": 365,
        "same_host_only": False,
        "fail_levels": ["high", "medium", "low"],
        "checks": dict.fromkeys(ALL_CHECKS, True),
    }, indent=2)
