"""Explainable confidence for an indicator: how many feeds agree and how fresh they are."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

FRESH_DAYS = 7
RECENT_DAYS = 30
FRESH_BONUS = 10
RECENT_BONUS = 5
HIGH_THRESHOLD = 80
MEDIUM_THRESHOLD = 50
MANY_SOURCES_SCORE = 90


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
    """Score 0-100 from the feeds that still list the indicator, plus their freshness.

    Only listed sources count: a feed that dropped the indicator no longer vouches for it.
    Counting feeds, not providers, is a deliberate v1 choice; Blocklist.de is independent of
    abuse.ch, so cross-feed agreement already means cross-operator agreement for many rows.
    """
    evidence = list(sources)
    current = now or datetime.now(UTC)
    if not evidence:
        return Confidence(score=0, level="low", reasons=("no sources",))

    listed = [source for source in evidence if source.listed]
    if not listed:
        return Confidence(score=0, level="low", reasons=("no feed lists it anymore",))

    count = len({source.feed for source in listed})

    base = {1: 40, 2: 70}.get(count, MANY_SOURCES_SCORE)
    reasons = ["1 source" if count == 1 else f"{count} sources agree"]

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
