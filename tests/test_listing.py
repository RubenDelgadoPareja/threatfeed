"""Whether a feed still lists an indicator, and what that means for its confidence."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from io import StringIO

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from threatfeed.confidence import SourceEvidence, score_confidence
from threatfeed.config import Settings
from threatfeed.ingest.base import BaseIngestor, ParsedIndicator
from threatfeed.ingest.errors import IngestError
from threatfeed.models import Indicator, IndicatorSource, IndicatorType, ListingEvent

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


class StubFeed(BaseIngestor):
    """A feed whose next download is whatever the test puts in `rows`."""

    feed = "stub"
    required_columns = {"ip"}
    rows = ""

    @contextmanager
    def open_rows(self) -> Iterator[StringIO]:
        yield StringIO(type(self).rows)

    def parse_row(self, row: dict[str, str | None], now: datetime) -> ParsedIndicator:
        return ParsedIndicator(
            type=IndicatorType.IP,
            value=row["ip"] or "",
            first_seen=now,
            last_seen=now,
            raw={},
        )


def _run(db_session: Session, rows: str, *, limit: int | None = None) -> None:
    StubFeed.rows = rows
    StubFeed(db_session, Settings(_env_file=None)).run(limit=limit)


def _listing(db_session: Session) -> dict[str, bool]:
    sources = db_session.scalars(select(IndicatorSource).where(IndicatorSource.feed == "stub"))
    return {source.indicator.value: source.listed for source in sources}


def test_a_successful_run_unlists_what_left_the_feed(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n5.6.7.8\n')
    _run(db_session, '"ip"\n1.2.3.4\n')

    assert _listing(db_session) == {"1.2.3.4": True, "5.6.7.8": False}


def test_a_failed_run_changes_nothing(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n5.6.7.8\n')

    with pytest.raises(IngestError):
        _run(db_session, "")

    assert _listing(db_session) == {"1.2.3.4": True, "5.6.7.8": True}


def test_a_limited_run_is_not_a_full_export(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n5.6.7.8\n')

    _run(db_session, '"ip"\n1.2.3.4\n', limit=1)

    assert _listing(db_session) == {"1.2.3.4": True, "5.6.7.8": True}


def test_one_feed_does_not_unlist_another(db_session: Session) -> None:
    indicator = Indicator(
        type=IndicatorType.IP,
        value="9.9.9.9",
        first_seen=NOW,
        last_seen=NOW,
        raw={},
        sources=[IndicatorSource(feed="threatfox", first_seen=NOW, last_seen=NOW)],
    )
    db_session.add(indicator)
    db_session.commit()

    _run(db_session, '"ip"\n1.2.3.4\n')

    other = db_session.scalar(select(IndicatorSource).where(IndicatorSource.feed == "threatfox"))
    assert other is not None
    assert other.listed is True


def test_listing_flips_are_recorded_as_events(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n5.6.7.8\n')

    first = db_session.scalars(select(ListingEvent).order_by(ListingEvent.id)).all()
    assert [(event.feed, event.listed) for event in first] == [("stub", True), ("stub", True)]
    assert all(event.run_id is not None for event in first)

    _run(db_session, '"ip"\n1.2.3.4\n')

    events = db_session.scalars(select(ListingEvent).order_by(ListingEvent.id)).all()
    dropped = db_session.scalar(select(Indicator).where(Indicator.value == "5.6.7.8"))
    assert dropped is not None
    assert [(event.feed, event.listed) for event in events] == [
        ("stub", True),
        ("stub", True),
        ("stub", False),
    ]
    assert events[-1].indicator_id == dropped.id


def test_no_flip_no_event(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n')
    _run(db_session, '"ip"\n1.2.3.4\n')

    assert db_session.scalar(select(func.count()).select_from(ListingEvent)) == 1


def test_a_failed_run_records_no_events(db_session: Session) -> None:
    _run(db_session, '"ip"\n1.2.3.4\n')

    with pytest.raises(IngestError):
        _run(db_session, "")

    assert db_session.scalar(select(func.count()).select_from(ListingEvent)) == 1


def test_unlisted_sources_do_not_count_as_agreement() -> None:
    evidence = [
        SourceEvidence(feed="urlhaus", last_seen=NOW, listed=True),
        SourceEvidence(feed="threatfox", last_seen=NOW, listed=False),
    ]

    result = score_confidence(evidence, now=NOW)

    assert result.score == 50
    assert result.reasons[0] == "1 operator"


def test_nothing_listed_scores_zero() -> None:
    evidence = [SourceEvidence(feed="urlhaus", last_seen=NOW, listed=False)]

    result = score_confidence(evidence, now=NOW)

    assert result.score == 0
    assert result.level == "low"
    assert result.reasons == ("no feed lists it anymore",)


def test_evidence_defaults_to_listed() -> None:
    evidence = [
        SourceEvidence(feed="urlhaus", last_seen=NOW - timedelta(days=1)),
        SourceEvidence(feed="blocklist_de", last_seen=NOW - timedelta(days=1)),
    ]

    assert score_confidence(evidence, now=NOW).score == 80


def test_check_reports_listing_per_source(api_client, db_session: Session) -> None:
    # Dates are "now", not a fixed day: this test is about reporting per source, and a
    # hardcoded timestamp would drift out of the freshness window and change the score.
    today = datetime.now(UTC)
    indicator = Indicator(
        type=IndicatorType.IP,
        value="9.9.9.9",
        first_seen=today,
        last_seen=today,
        raw={},
        sources=[
            IndicatorSource(feed="urlhaus", first_seen=today, last_seen=today, listed=True),
            IndicatorSource(feed="threatfox", first_seen=today, last_seen=today, listed=False),
        ],
    )
    db_session.add(indicator)
    db_session.commit()

    body = api_client.get("/check", params={"value": "9.9.9.9"}).json()

    assert body["listed"] is True
    assert {source["feed"]: source["listed"] for source in body["sources"]} == {
        "urlhaus": True,
        "threatfox": False,
    }
    assert body["confidence"]["score"] == 50


def test_check_on_a_delisted_indicator(api_client, db_session: Session) -> None:
    indicator = Indicator(
        type=IndicatorType.IP,
        value="8.8.4.4",
        first_seen=NOW,
        last_seen=NOW,
        raw={},
        sources=[IndicatorSource(feed="blocklist_de", first_seen=NOW, last_seen=NOW, listed=False)],
    )
    db_session.add(indicator)
    db_session.commit()

    response = api_client.get("/check", params={"value": "8.8.4.4"})
    body = response.json()

    assert response.status_code == 200
    assert body["listed"] is False
    assert body["confidence"] == {
        "score": 0,
        "level": "low",
        "reasons": ["no feed lists it anymore"],
    }


def _indicator(db_session: Session, value: str, *sources: tuple[str, bool]) -> None:
    indicator = Indicator(
        type=IndicatorType.IP,
        value=value,
        first_seen=NOW,
        last_seen=NOW,
        raw={},
        sources=[
            IndicatorSource(feed=feed, first_seen=NOW, last_seen=NOW, listed=listed)
            for feed, listed in sources
        ],
    )
    db_session.add(indicator)
    db_session.commit()


def test_indicators_can_be_filtered_by_listing(api_client, db_session: Session) -> None:
    _indicator(db_session, "1.1.1.1", ("urlhaus", True))
    _indicator(db_session, "2.2.2.2", ("blocklist_de", False))
    _indicator(db_session, "3.3.3.3", ("urlhaus", False), ("threatfox", True))

    everything = api_client.get("/indicators").json()
    assert everything["total"] == 3

    listed = api_client.get("/indicators", params={"listed": "true"}).json()
    assert listed["total"] == 2
    assert {item["value"] for item in listed["items"]} == {"1.1.1.1", "3.3.3.3"}

    unlisted = api_client.get("/indicators", params={"listed": "false"}).json()
    assert unlisted["total"] == 1
    assert unlisted["items"][0]["value"] == "2.2.2.2"


def test_the_filter_applies_to_the_total_and_the_page(api_client, db_session: Session) -> None:
    for n in range(3):
        _indicator(db_session, f"10.0.0.{n}", ("urlhaus", True))
    _indicator(db_session, "10.0.0.9", ("blocklist_de", False))

    page = api_client.get("/indicators", params={"listed": "true", "limit": 2, "offset": 2}).json()

    assert page["total"] == 3
    assert (page["limit"], page["offset"]) == (2, 2)
    assert len(page["items"]) == 1


def test_stats_report_listing_per_type(api_client, db_session: Session) -> None:
    _indicator(db_session, "1.1.1.1", ("urlhaus", True))
    _indicator(db_session, "2.2.2.2", ("blocklist_de", False))
    url = Indicator(
        type=IndicatorType.URL,
        value="http://u.example/a",
        first_seen=NOW,
        last_seen=NOW,
        raw={},
        sources=[IndicatorSource(feed="phishtank", first_seen=NOW, last_seen=NOW, listed=False)],
    )
    db_session.add(url)
    db_session.commit()

    body = api_client.get("/stats").json()

    assert body["listed_by_type"] == {
        "ip": 1,
        "domain": 0,
        "url": 0,
        "hash_sha256": 0,
        "hash_md5": 0,
    }
    assert body["by_type"]["ip"] == 2
    assert body["by_type"]["url"] == 1


def test_stats_separate_listed_indicators_from_listed_sources(
    api_client, db_session: Session
) -> None:
    _indicator(db_session, "1.1.1.1", ("urlhaus", True), ("threatfox", False))
    _indicator(db_session, "2.2.2.2", ("urlhaus", False))
    _indicator(db_session, "3.3.3.3", ("blocklist_de", True))

    body = api_client.get("/stats").json()

    assert body["total"] == 3
    assert body["listed"] == 2
    assert body["listed_by_source"] == {"urlhaus": 1, "blocklist_de": 1, "threatfox": 0}
    assert body["by_source"] == {"urlhaus": 2, "threatfox": 1, "blocklist_de": 1}
