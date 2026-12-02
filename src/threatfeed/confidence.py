"""Explainable confidence for an indicator: how many feeds agree and how fresh they are."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

FRESH_DAYS = 7
RECENT_DAYS = 30
FRESH_BONUS = 10
RECENT_BONUS = 5
HIGH_THRESHOLD = 80
# 60, not 50: a single operator caps at 50 even when fresh, so "medium" and "high" can only
# mean that independent operators agree. Measured on 2026-12-01 (docs/analysis): 99.74 % of
# indicators have one listed source, so a 50 threshold made "medium" mean "recent".
MEDIUM_THRESHOLD = 60
MANY_SOURCES_SCORE = 90

# Who publishes each feed. Agreement is priced across operators, not feeds: the abuse.ch feeds
# share methodology and blind spots, so two of them are one voice. Keep in sync with the
# registry in `threatfeed.ingest.runner`; a test enforces it. Unknown feeds count as their own
# operator, which is the conservative reading of an unregistered source.
OPERATORS = {
    "urlhaus": "abuse.ch",
    "threatfox": "abuse.ch",
    "blocklist_de": "blocklist.de",
    "phishtank": "phishtank",
    "certpl": "cert.pl",
}


@dataclass(frozen=True)
class SourceEvidence:
    """The minimum a source needs to contribute to the score."""

    feed: str
    last_seen: datetime
    listed: bool = True


@dataclass(frozen=True)
class Confidence:
    score: int
    level: str
    reasons: tuple[str, ...]


def score_confidence(
    sources: Iterable[SourceEvidence], *, now: datetime | None = None
) -> Confidence:
    """Score 0-100 from the operators that still list the indicator, plus their freshness.

    Only listed sources count: a feed that dropped the indicator no longer vouches for it. The
    base comes from distinct *operators* (see `OPERATORS`), so 40/70/90 mean one/two/three
    independent voices, and levels at 60/80 reserve "medium" and "high" for cross-operator
    agreement. With 99.7 % of the store single-source, anything else would sell recency as
    corroboration; freshness is priced inside the level instead.
    """
    evidence = list(sources)
    current = now or datetime.now(UTC)
    if not evidence:
        return Confidence(score=0, level="low", reasons=("no sources",))

    listed = [source for source in evidence if source.listed]
    if not listed:
        return Confidence(score=0, level="low", reasons=("no feed lists it anymore",))

    operators = {OPERATORS.get(source.feed, source.feed) for source in listed}
    count = len(operators)

    base = {1: 40, 2: 70}.get(count, MANY_SOURCES_SCORE)
    reasons = ["1 operator" if count == 1 else f"{count} operators agree"]

    latest = max(source.last_seen for source in listed)
    age_days = max(0, (current - latest).days)
    if age_days <= FRESH_DAYS:
        bonus = FRESH_BONUS
        reasons.append(_freshness_reason(age_days))
    elif age_days <= RECENT_DAYS:
        bonus = RECENT_BONUS
        reasons.append(_freshness_reason(age_days))
    else:
        bonus = 0
        reasons.append(f"stale: last seen {age_days} days ago")

    unlisted = len(evidence) - len(listed)
    if unlisted:
        reasons.append(f"{unlisted} no longer listed")

    score = min(100, base + bonus)
    return Confidence(score=score, level=_level(score), reasons=tuple(reasons))


def _freshness_reason(age_days: int) -> str:
    if age_days == 0:
        return "seen today"
    if age_days == 1:
        return "seen yesterday"
    return f"seen {age_days} days ago"


def _level(score: int) -> str:
    if score >= HIGH_THRESHOLD:
        return "high"
    if score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"
