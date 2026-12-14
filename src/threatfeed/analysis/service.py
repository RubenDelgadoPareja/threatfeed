"""Listing survival per feed, from `listing_events`.

The log records real transitions only: a `listed` event when a feed started listing an
indicator and an `unlisted` event when it stopped. A cycle is one such claim, from the
`listed` event to the next `unlisted` event for the same (indicator, feed); relistings are
independent cycles. Claims still open at the cutoff are **censored**, not closed: their
duration is only known to be at least the observed span, so they are counted separately and
never mixed into the medians. Delistings with no listing in the log (indicators that were
listed before the log existed) are counted as unmatched rather than measured.

Run against the hosted store with the environment overrides from docs/deploy.md.
"""

import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.models import ListingEvent


@dataclass(frozen=True)
class FeedSurvival:
    """One feed's listing durations, closed and censored kept strictly apart."""

    feed: str
    closed: int
    median_hours: float
    p90_hours: float
    survive_48h: float
    survive_7d: float
    censored: int
    censored_min_hours: float
    unmatched_delistings: int


def summarize(session: Session, *, now: datetime | None = None) -> list[FeedSurvival]:
    """Listing survival per feed, sorted by feed name. Empty log, empty summary."""
    current = now or datetime.now(UTC)

    rows = session.execute(
        select(
            ListingEvent.indicator_id,
            ListingEvent.feed,
            ListingEvent.listed,
            ListingEvent.occurred_at,
        ).order_by(ListingEvent.occurred_at, ListingEvent.id)
    ).all()

    # (indicator, feed) -> the cycle currently open, or None
    open_cycles: dict[tuple, datetime | None] = defaultdict(lambda: None)
    durations: dict[str, list[float]] = defaultdict(list)
    censored: dict[str, list[float]] = defaultdict(list)
    unmatched: dict[str, int] = defaultdict(int)

    for indicator_id, feed, listed, occurred_at in rows:
        key = (indicator_id, feed)
        if listed:
            # A second listing while one is open cannot happen with well-formed flips;
            # if it ever does, the open claim is censored at this point rather than lost.
            if open_cycles[key] is not None:
                censored[feed].append((occurred_at - open_cycles[key]).total_seconds() / 3600)
            open_cycles[key] = occurred_at
            continue

        started = open_cycles.pop(key, None)
        if started is None:
            unmatched[feed] += 1
            continue
        durations[feed].append((occurred_at - started).total_seconds() / 3600)

    for (_indicator_id, feed), started in open_cycles.items():
        if started is not None:
            censored[feed].append((current - started).total_seconds() / 3600)

    summary = []
    for feed in sorted(set(durations) | set(censored) | set(unmatched)):
        closed = sorted(durations[feed])
        entry = FeedSurvival(
            feed=feed,
            closed=len(closed),
            median_hours=median(closed) if closed else 0.0,
            p90_hours=_percentile(closed, 0.9),
            survive_48h=_share_above(closed, 48),
            survive_7d=_share_above(closed, 24 * 7),
            censored=len(censored[feed]),
            censored_min_hours=min(censored[feed]) if censored[feed] else 0.0,
            unmatched_delistings=unmatched[feed],
        )
        summary.append(entry)
    return summary


def _percentile(sorted_values: list[float], fraction: float) -> float:
    """Nearest-rank percentile; 0.0 when there is nothing to measure."""
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(len(sorted_values) * fraction))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def _share_above(sorted_values: list[float], hours: float) -> float:
    """Fraction of closed cycles lasting strictly more than `hours`."""
    if not sorted_values:
        return 0.0
    above = sum(1 for value in sorted_values if value > hours)
    return above / len(sorted_values)
