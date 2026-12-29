"""Turn findings into per-category scores, an overall score and a letter grade."""

from __future__ import annotations

from .findings import CATEGORIES, SEVERITIES, Finding

PENALTY = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
CATEGORY_WEIGHT = {"security": 0.6, "privacy": 0.25, "hygiene": 0.15}
# One leaked live key matters more than ten perfect headers: cap the overall
# score so a critical finding can never be averaged into a passing grade.
CAP_WITH_CRITICAL = 40
CAP_WITH_HIGH = 70


def grade(score: int) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (55, "D")):
        if score >= threshold:
            return letter
    return "F"


def score(findings: list[Finding], *, not_checked: list[str] = ()) -> dict:
    """Categories in `not_checked` get no score and don't count: not looking isn't a perfect result."""
    categories = {}
    for cat in CATEGORIES:
        in_cat = [f for f in findings if f.category == cat]
        penalty = sum(PENALTY[f.severity] for f in in_cat)
        categories[cat] = {
            "score": None if cat in not_checked else max(0, 100 - penalty),
            "counts": {s: sum(1 for f in in_cat if f.severity == s) for s in SEVERITIES},
        }
    weights = {c: w for c, w in CATEGORY_WEIGHT.items() if c not in not_checked}
    overall = round(sum(categories[c]["score"] * w for c, w in weights.items()) / sum(weights.values()))
    if any(f.severity == "critical" for f in findings):
        overall = min(overall, CAP_WITH_CRITICAL)
    elif any(f.severity == "high" for f in findings):
        overall = min(overall, CAP_WITH_HIGH)
    return {"overall_score": overall, "grade": grade(overall), "categories": categories}
