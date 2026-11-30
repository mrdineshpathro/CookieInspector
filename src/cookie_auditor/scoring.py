"""Grade bands and score helpers."""
from typing import Optional

from .meta import GRADE_BANDS


def grade_for_score(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    for threshold, letter in GRADE_BANDS:
        if score >= threshold:
            return letter
    return "F"
