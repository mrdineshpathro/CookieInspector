#!/usr/bin/env python3
"""Cookie Security Auditor — thin launcher shim.

The implementation lives in the installable package under src/cookie_auditor/.
This shim lets you run it straight from the repository:

    python cookie_auditor.py https://example.com

The public package API is re-exported here as well, so older imports
(`from cookie_auditor import audit_one, ...`) keep working:

    python -c "import cookie_auditor; print(cookie_auditor.__version__)"
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from cookie_auditor import *  # noqa: F401,F403  (re-exported convenience API)
from cookie_auditor import main
from cookie_auditor import meta as _meta  # noqa: F401  (module attribute access)

if __name__ == "__main__":
    sys.exit(main())
