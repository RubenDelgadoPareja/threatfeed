"""CERT Polska's phishing domain registry: parsing, dates and the shared ingestion flow."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.config import Settings
from threatfeed.ingest.certpl import REQUIRED_COLUMNS, CertPlIngestor, csv_lines, parse_indicator
from threatfeed.ingest.csv import iter_rows
from threatfeed.ingest.errors import InvalidRow
from threatfeed.ingest.run import track_run
from threatfeed.models import Indicator, IndicatorSource, IndicatorType

FIXTURE = Path(__file__).parent / "fixtures" / "certpl_domains.csv"
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def _lines() -> list[str]:
    with FIXTURE.open(encoding="utf-8") as stream:
        return list(csv_lines(stream))


def _rows() -> list[dict[str, str | None]]:
    return list(iter_rows(_lines(), REQUIRED_COLUMNS))


def test_the_registry_header_and_deregistered_rows_are_dropped() -> None:
    rows = _rows()

    assert [row["domain"] for row in rows] == [
        "0-ilxrc-w285.p9bckp.sbs",
        "00045040492.surf",
        "Example-Phish.COM",
        "future.example",
    ]


def test_parse_maps_the_registry_entry_date() -> None:
    parsed = parse_indicator(_rows()[0], NOW)

    assert parsed.type is IndicatorType.DOMAIN
    assert parsed.value == "0-ilxrc-w285.p9bckp.sbs"
    assert parsed.first_seen == datetime(2026, 8, 12, 12, 22, 21, tzinfo=UTC)
    assert parsed.last_seen == NOW
    assert parsed.raw["registry_id"] == "665069"


def test_parse_normalizes_the_domain() -> None:
    parsed = parse_indicator(_rows()[2], NOW)

    assert parsed.value == "example-phish.com"


def test_future_entry_dates_are_clamped_to_now() -> None:
    parsed = parse_indicator(_rows()[3], NOW)

    assert parsed.first_seen == NOW
    assert parsed.last_seen == NOW


def test_non_domains_are_rejected() -> None:
    with pytest.raises(InvalidRow, match="not a domain"):
        parse_indicator({"domain": "http://example.com/a", "first_seen": "2026-01-01"}, NOW)

    with pytest.raises(InvalidRow, match="unparseable"):
        parse_indicator({"domain": "evil.example", "first_seen": "not-a-date"}, NOW)


def test_ingestion_keeps_the_registry_date_and_advances_presence(
    db_session: Session,
) -> None:
    ingestor = CertPlIngestor(db_session, Settings(_env_file=None))
    text = FIXTURE.read_text(encoding="utf-8")

    with track_run(db_session, ingestor.feed) as first:
        ingestor.ingest_rows(csv_lines(text.splitlines(keepends=True)), first)
    assert first.rows_read == 4
    indicator = db_session.scalar(select(Indicator))
    assert indicator is not None
    registered_at = indicator.first_seen

    with track_run(db_session, ingestor.feed) as second:
        ingestor.ingest_rows(csv_lines(text.splitlines(keepends=True)), second)

    db_session.refresh(indicator)
    assert second.indicators_updated == 4
    assert indicator.first_seen == registered_at
    assert indicator.last_seen >= registered_at
    source = db_session.scalar(select(IndicatorSource))
    assert source is not None
    assert source.feed == "certpl"


def test_run_reads_the_downloaded_registry_and_lists_every_row(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    ingestor = CertPlIngestor(db_session, Settings(_env_file=None))

    @contextmanager
    def fake_download(url: str, path: Path) -> Iterator[Path]:
        yield FIXTURE

    monkeypatch.setattr("threatfeed.ingest.certpl.download_text", fake_download)

    ingestor.run()

    sources = db_session.scalars(
        select(IndicatorSource).where(IndicatorSource.feed == "certpl")
    ).all()
    assert len(sources) == 4
    assert all(source.listed for source in sources)
    assert all(source.last_listed_run_id is not None for source in sources)
