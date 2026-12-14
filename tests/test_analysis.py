"""Listing survival: how long each feed's claim lasts, from the transition log."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.analysis.service import summarize
from threatfeed.models import Indicator, IndicatorType, ListingEvent

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def _indicator(db_session: Session, value: str = "1.2.3.4") -> Indicator:
    indicator = Indicator(
        type=IndicatorType.IP,
        value=value,
        first_seen=NOW,
        last_seen=NOW,
        raw={},
    )
    db_session.add(indicator)
    db_session.flush()
    return indicator


def _event(
    db_session: Session,
    indicator_id,
    feed: str,
    listed: bool,
    hours_before_now: float,
) -> None:
    db_session.add(
        ListingEvent(
            indicator_id=indicator_id,
            feed=feed,
            listed=listed,
            occurred_at=NOW - timedelta(hours=hours_before_now),
        )
    )


def _feed(summary, feed: str):
    return next(entry for entry in summary if entry.feed == feed)


def test_a_closed_cycle_measures_from_listing_to_delisting(db_session: Session) -> None:
    indicator = _indicator(db_session)
    _event(db_session, indicator.id, "blocklist_de", listed=True, hours_before_now=10)
    _event(db_session, indicator.id, "blocklist_de", listed=False, hours_before_now=7)

    summary = summarize(db_session, now=NOW)

    entry = _feed(summary, "blocklist_de")
    assert entry.closed == 1
    assert entry.median_hours == 3
    assert entry.censored == 0


def test_relistings_are_independent_cycles(db_session: Session) -> None:
    indicator = _indicator(db_session)
    _event(db_session, indicator.id, "feed_a", listed=True, hours_before_now=20)
    _event(db_session, indicator.id, "feed_a", listed=False, hours_before_now=18)
    _event(db_session, indicator.id, "feed_a", listed=True, hours_before_now=10)
    _event(db_session, indicator.id, "feed_a", listed=False, hours_before_now=2)

    summary = summarize(db_session, now=NOW)

    entry = _feed(summary, "feed_a")
    assert entry.closed == 2
    assert entry.median_hours == 5  # durations 2h and 8h
    assert entry.p90_hours == 8


def test_still_listed_indicators_are_censored_not_closed(db_session: Session) -> None:
    indicator = _indicator(db_session)
    _event(db_session, indicator.id, "feed_a", listed=True, hours_before_now=30)

    summary = summarize(db_session, now=NOW)

    entry = _feed(summary, "feed_a")
    assert entry.closed == 0
    assert entry.censored == 1
    assert entry.censored_min_hours == 30


def test_unmatched_delistings_are_counted_not_measured(db_session: Session) -> None:
    indicator = _indicator(db_session)
    # A delisting with no listing in the log: the indicator was listed before the log existed.
    _event(db_session, indicator.id, "feed_a", listed=False, hours_before_now=5)

    summary = summarize(db_session, now=NOW)

    entry = _feed(summary, "feed_a")
    assert entry.closed == 0
    assert entry.unmatched_delistings == 1


def test_feeds_never_mix(db_session: Session) -> None:
    indicator = _indicator(db_session)
    _event(db_session, indicator.id, "feed_a", listed=True, hours_before_now=10)
    _event(db_session, indicator.id, "feed_b", listed=False, hours_before_now=5)

    summary = summarize(db_session, now=NOW)

    a = _feed(summary, "feed_a")
    b = _feed(summary, "feed_b")
    assert a.censored == 1 and a.closed == 0
    assert b.unmatched_delistings == 1 and b.closed == 0


def test_survival_thresholds_are_percentages_of_closed_cycles(db_session: Session) -> None:
    # Cycles must not overlap in time (an indicator is either listed or not), so the
    # windows are disjoint: durations 1h, 58h and 20h.
    indicator = _indicator(db_session)
    for end, start in [(99, 100), (22, 80), (0, 20)]:
        _event(db_session, indicator.id, "feed_a", listed=True, hours_before_now=start)
        _event(db_session, indicator.id, "feed_a", listed=False, hours_before_now=end)

    summary = summarize(db_session, now=NOW)

    entry = _feed(summary, "feed_a")
    assert entry.closed == 3
    assert entry.median_hours == 20
    assert entry.p90_hours == 58
    assert entry.survive_48h == pytest.approx(1 / 3)
    assert entry.survive_7d == 0


def test_the_summary_only_reads_listing_events(db_session: Session) -> None:
    # An empty log is a valid input: every feed simply has nothing to report yet.
    summary = summarize(db_session, now=NOW)

    assert summary == []
    assert db_session.scalars(select(ListingEvent)).all() == []
