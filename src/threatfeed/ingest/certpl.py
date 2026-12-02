"""CERT Polska phishing domain registry ingestor.

Hole-cert publishes the registry of domains used for phishing in Poland: TAB-separated, one row
per domain, with the registration date (`DataWpisu`) and, for domains already struck out, the
deregistration date (`DataWykreslenia`). Only active rows are ingested: a domain CERT.pl itself
has struck out is not something to store as malicious today, and when a stored domain disappears
from the registry the usual presence semantics unlist it.

The registry asserts membership, not activity: `first_seen` is the real registration date and
`last_seen` is the ingestion time while the row stays present. The raw payload keeps the
registry position and dates so the mapping can be reprocessed.
"""

import csv
import io
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from threatfeed.classification import InvalidIndicator, classify_indicator
from threatfeed.ingest.base import BaseIngestor, ParsedIndicator
from threatfeed.ingest.dates import parse_iso8601
from threatfeed.ingest.errors import InvalidRow
from threatfeed.ingest.http import download_text
from threatfeed.models import IndicatorType

FEED = "certpl"
EXPORT_URL = "https://hole.cert.pl/domains/v2/domains.csv"
# Downloaded completely before parsing: upserting 128k rows keeps a streamed response open
# for minutes, and the registry server drops long-lived chunked connections.
CACHE_PATH = Path(".cache") / "threatfeed" / "certpl-domains.csv"
REQUIRED_COLUMNS = {"domain", "first_seen"}

# Column order of the registry TSV: position, domain, registration date, deregistration date.
REGISTRY_HEADER = "PozycjaRejestru"
DOMAIN_AT = 1
REGISTERED_AT = 2
DEREGISTERED_AT = 3


def _csv_row(*values: str) -> str:
    buffer = io.StringIO()
    csv.writer(buffer).writerow(values)
    return buffer.getvalue().rstrip("\r\n")


def csv_lines(lines: Iterable[str]) -> Iterator[str]:
    """Re-emit the active registry rows as a three-column CSV for the shared ingestor."""
    yield '"registry_id","domain","first_seen"'
    for line in lines:
        stripped = line.lstrip("\ufeff").strip("\r\n")
        if not stripped or stripped.startswith("#"):
            continue

        fields = stripped.split("\t")
        if fields[0].strip() == REGISTRY_HEADER:
            continue
        if len(fields) > DEREGISTERED_AT and fields[DEREGISTERED_AT].strip():
            # Struck out of the registry: not active, and CERT.pl's own decision not to ingest.
            continue

        yield _csv_row(
            fields[0].strip(),
            fields[DOMAIN_AT].strip() if len(fields) > DOMAIN_AT else "",
            fields[REGISTERED_AT].strip() if len(fields) > REGISTERED_AT else "",
        )


def parse_indicator(row: dict[str, str | None], now: datetime) -> ParsedIndicator:
    """Map one registry row, with classification as the guard against non-domain values."""
    raw_domain = (row.get("domain") or "").strip()
    if not raw_domain:
        raise InvalidRow("missing domain")
    try:
        indicator_type, value = classify_indicator(raw_domain)
    except InvalidIndicator as exc:
        raise InvalidRow(str(exc)) from exc
    if indicator_type is not IndicatorType.DOMAIN:
        raise InvalidRow(f"registry row contains a {indicator_type.value}, not a domain")

    first_seen = min(parse_iso8601(row.get("first_seen") or ""), now)

    return ParsedIndicator(
        type=IndicatorType.DOMAIN,
        value=value,
        first_seen=first_seen,
        last_seen=now,
        raw=dict(row),
    )


class CertPlIngestor(BaseIngestor):
    """Consume CERT Polska's phishing domain registry into the store."""

    feed = FEED
    required_columns = REQUIRED_COLUMNS

    def describe_source(self) -> str:
        return EXPORT_URL

    @contextmanager
    def open_rows(self) -> Iterator[Iterable[str]]:
        with download_text(EXPORT_URL, CACHE_PATH) as path, path.open(encoding="utf-8") as stream:
            yield csv_lines(stream)

    def parse_row(self, row: dict[str, str | None], now: datetime) -> ParsedIndicator | None:
        return parse_indicator(row, now)
