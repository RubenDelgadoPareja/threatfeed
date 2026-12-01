"""Whether a feed still lists an indicator, and what that means for its confidence."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from io import StringIO

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.confidence import SourceEvidence, score_confidence
from threatfeed.config import Settings
from threatfeed.ingest.base import BaseIngestor, ParsedIndicator
from threatfeed.ingest.errors import IngestError
from threatfeed.models import Indicator, IndicatorSource, IndicatorType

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


def test_unlisted_sources_do_not_count_as_agreement() -> None:
    evidence = [
        SourceEvidence(feed="urlhaus", last_seen=NOW, listed=True),
        SourceEvidence(feed="threatfox", last_seen=NOW, listed=False),
    ]

    result = score_confidence(evidence, now=NOW)

    assert result.score == 50
    assert result.reasons[0] == "1 source"


def test_nothing_listed_scores_zero() -> None:
    evidence = [SourceEvidence(feed="urlhaus", last_seen=NOW, listed=False)]

    result = score_confidence(evidence, now=NOW)

    assert result.score == 0
    assert result.level == "low"
    assert result.reasons == ("no feed lists it anymore",)


def test_evidence_defaults_to_listed() -> None:
    evidence = [
        SourceEvidence(feed="urlhaus", last_seen=NOW - timedelta(days=1)),
        SourceEvidence(feed="threatfox", last_seen=NOW - timedelta(days=1)),
    ]

    assert score_confidence(evidence, now=NOW).score == 80


def test_check_reports_listing_per_source(api_client, db_session: Session) -> None:
    indicator = Indicator(
        type=IndicatorType.IP,
        value="9.9.9.9",
        first_seen=NOW,
        last_seen=NOW,
        raw={},
        sources=[
            IndicatorSource(feed="urlhaus", first_seen=NOW, last_seen=NOW, listed=True),
            IndicatorSource(feed="threatfox", first_seen=NOW, last_seen=NOW, listed=False),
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
