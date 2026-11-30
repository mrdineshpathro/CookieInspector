"""Shared test bootstrap: make src/cookie_auditor importable."""
import os
import sys

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
# Always force src/ to the FRONT. An editable install can pre-place src/ at the
# end of sys.path; the repo-root cookie_auditor.py shim would otherwise shadow
# the src/cookie_auditor package on CWD.
while SRC in sys.path:
    sys.path.remove(SRC)
sys.path.insert(0, SRC)
