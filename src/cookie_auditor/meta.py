"""Shared constants for Cookie Security Auditor."""

__version__ = "1.3.0"
__tool_name__ = "Cookie Security Auditor"

BANNER = """Cookie Security Auditor
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro"""

ONE_YEAR_SECONDS = 365 * 24 * 3600
ONE_DAY_SECONDS = 24 * 3600

GRADE_BANDS = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))

DEFAULT_HEADERS = {
    "User-Agent": "CookieSecurityAuditor/{} (+https://github.com/mrdineshpathro)".format(__version__),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "close",
}
