"""Blocklist.de plain-text IP list: parsing, dates and the shared ingestion flow."""

from datetime import UTC, datetime
from io import StringIO
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.config import Settings
from threatfeed.ingest.blocklist_de import (
    REQUIRED_COLUMNS,
    BlocklistDeIngestor,
    csv_lines,
    parse_indicator,
)
from threatfeed.ingest.csv import iter_rows
from threatfeed.ingest.errors import InvalidRow
from threatfeed.ingest.run import track_run
from threatfeed.models import Indicator, IndicatorType

FIXTURE = Path(__file__).parent / "fixtures" / "blocklist_de_all.txt"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _rows() -> list[dict[str, str | None]]:
    with FIXTURE.open(encoding="utf-8") as stream:
        return list(iter_rows(csv_lines(stream), REQUIRED_COLUMNS))


def test_the_plain_list_is_wrapped_as_a_one_column_csv() -> None:
    assert list(csv_lines(["1.2.3.4", "", "  "])) == ['"ip"', "1.2.3.4"]


def test_the_fixture_reads_every_ip_and_skips_blank_lines() -> None:
    rows = _rows()

    assert len(rows) == 6
    assert rows[0]["ip"] == "1.1.220.166"


def test_comments_are_ignored() -> None:
    rows = list(iter_rows(csv_lines(["# a comment", "1.2.3.4"]), REQUIRED_COLUMNS))

    assert [row["ip"] for row in rows] == ["1.2.3.4"]


def test_parse_records_the_ingestion_as_both_dates() -> None:
    parsed = parse_indicator(_rows()[0], NOW)

    assert parsed.type is IndicatorType.IP
    assert parsed.value == "1.1.220.166"
    assert parsed.first_seen == NOW
    assert parsed.last_seen == NOW
    assert parsed.raw["window_hours"] == 48
    assert parsed.raw["list"] == "all"


def test_ipv6_addresses_are_normalized() -> None:
    parsed = parse_indicator(_rows()[3], NOW)

    assert parsed.value == "2001:41d0:33d:9200::403"


def test_non_ip_lines_are_malformed() -> None:
    with pytest.raises(InvalidRow, match="invalid ip"):
        parse_indicator({"ip": "not-an-ip"}, NOW)


def test_ingestion_is_idempotent_and_keeps_the_first_sighting(db_session: Session) -> None:
    ingestor = BlocklistDeIngestor(db_session, Settings(_env_file=None))
    text = FIXTURE.read_text(encoding="utf-8")

    with track_run(db_session, ingestor.feed) as first:
        ingestor.ingest_rows(csv_lines(StringIO(text)), first)
    indicator = db_session.scalar(select(Indicator).limit(1))
    assert indicator is not None
    first_seen, last_seen = indicator.first_seen, indicator.last_seen

    with track_run(db_session, ingestor.feed) as second:
        ingestor.ingest_rows(csv_lines(StringIO(text)), second)

    db_session.refresh(indicator)
    assert (first.indicators_new, second.indicators_new) == (6, 0)
    assert second.indicators_updated == 6
    assert indicator.first_seen == first_seen
    assert indicator.last_seen >= last_seen


def test_a_malformed_line_is_counted_not_stored(db_session: Session) -> None:
    ingestor = BlocklistDeIngestor(db_session, Settings(_env_file=None))
    valid = [f"10.0.0.{n}" for n in range(1, 15)] + ["2001:db8::1"]
    text = "\n".join([*valid, "not-an-ip"])

    with track_run(db_session, ingestor.feed) as run:
        ingestor.ingest_rows(csv_lines(StringIO(text)), run)

    assert (run.rows_read, run.rows_skipped) == (16, 1)
    values = set(db_session.scalars(select(Indicator.value)))
    assert values == set(valid)
