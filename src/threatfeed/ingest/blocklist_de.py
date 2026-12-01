"""Blocklist.de `all.txt` ingestor.

Blocklist.de lists IPs that attacked one of its partners in the last 48 hours, operated
independently of abuse.ch. The list is plain text, one address per line, with no dates at all:
`first_seen` is when we first ingested the address and `last_seen` advances while it stays
listed. A 48-hour start time would be invented data, so nothing like that is stored.
"""

import ipaddress
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime

from threatfeed.ingest.base import BaseIngestor, ParsedIndicator
from threatfeed.ingest.errors import InvalidRow
from threatfeed.ingest.http import download_lines
from threatfeed.models import IndicatorType

FEED = "blocklist_de"
EXPORT_URL = "https://lists.blocklist.de/lists/all.txt"
REQUIRED_COLUMNS = {"ip"}
WINDOW_HOURS = 48


def csv_lines(lines: Iterable[str]) -> Iterator[str]:
    """Wrap the one-IP-per-line list as a one-column CSV for the shared ingestor."""
    yield '"ip"'
    for line in lines:
        if line.strip():
            yield line


def parse_indicator(row: dict[str, str | None], now: datetime) -> ParsedIndicator:
    raw_ip = (row.get("ip") or "").strip()
    if not raw_ip:
        raise InvalidRow("missing ip")
    try:
        value = str(ipaddress.ip_address(raw_ip))
    except ValueError as exc:
        raise InvalidRow(f"invalid ip: {raw_ip!r}") from exc

    return ParsedIndicator(
        type=IndicatorType.IP,
        value=value,
        first_seen=now,
        last_seen=now,
        raw={"list": "all", "window_hours": WINDOW_HOURS},
    )


class BlocklistDeIngestor(BaseIngestor):
    """Consume Blocklist.de's list of addresses that attacked in the last 48 hours."""

    feed = FEED
    required_columns = REQUIRED_COLUMNS

    def describe_source(self) -> str:
        return EXPORT_URL

    @contextmanager
    def open_rows(self) -> Iterator[Iterable[str]]:
        with download_lines(EXPORT_URL) as lines:
            yield csv_lines(lines)

    def parse_row(self, row: dict[str, str | None], now: datetime) -> ParsedIndicator | None:
        return parse_indicator(row, now)
