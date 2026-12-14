"""Shared ingestion flow: download hook, row parsing, batches, counters and upsert."""

import logging
import uuid
from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import func, insert, literal_column, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from threatfeed.classification import MAX_VALUE_LENGTH
from threatfeed.config import Settings
from threatfeed.geoip import GeoLookup
from threatfeed.ingest.csv import iter_rows
from threatfeed.ingest.errors import IngestError
from threatfeed.ingest.run import track_run
from threatfeed.models import (
    Indicator,
    IndicatorSource,
    IndicatorType,
    IngestRun,
    IPEnrichment,
    ListingEvent,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ParsedIndicator:
    type: IndicatorType
    value: str
    first_seen: datetime
    last_seen: datetime
    raw: dict[str, Any]


def _collapse(batch: list[ParsedIndicator]) -> list[ParsedIndicator]:
    """Merge duplicate indicators within one batch.

    PostgreSQL refuses an ON CONFLICT DO UPDATE that would affect the same row twice, so
    a batch must not carry the same (type, value) twice. The merge keeps the earliest
    first_seen, the latest last_seen and the last raw payload — the same outcome that
    consecutive per-row upserts produced.
    """
    merged: dict[tuple[IndicatorType, str], ParsedIndicator] = {}
    for item in batch:
        key = (item.type, item.value)
        current = merged.get(key)
        if current is None:
            merged[key] = item
            continue
        merged[key] = replace(
            current,
            first_seen=min(current.first_seen, item.first_seen),
            last_seen=max(current.last_seen, item.last_seen),
            raw=item.raw,
        )
    return list(merged.values())


class BaseIngestor:
    """One feed. Subclasses provide the download and the row-to-indicator mapping.

    Everything else — comment-prefixed CSV header, batching, idempotent upsert, counters,
    provenance and the skip-ratio guard — is identical across feeds and lives here.
    """

    feed: ClassVar[str]
    required_columns: ClassVar[set[str]]
    batch_size: ClassVar[int] = 500
    max_unexpected_ratio: ClassVar[float] = 0.10
    skip_sample_size: ClassVar[int] = 10

    def __init__(
        self, session: Session, settings: Settings, geoip: GeoLookup | None = None
    ) -> None:
        self.session = session
        self.settings = settings
        self.geoip = geoip

    def validate(self) -> None:
        """Fail before opening a run when the feed cannot be consumed (e.g. missing key)."""

    def describe_source(self) -> str:
        """What to log as the source; must be safe to print (no keys)."""
        return self.feed

    def open_rows(self) -> AbstractContextManager[Iterable[str]]:
        raise NotImplementedError

    def parse_row(self, row: dict[str, str | None], now: datetime) -> ParsedIndicator | None:
        """Return an indicator, or None to skip the row (e.g. an unsupported IOC type)."""
        raise NotImplementedError

    def run(self, *, limit: int | None = None) -> None:
        self.validate()
        logger.info("reading %s", self.describe_source())

        with track_run(self.session, self.feed) as run, self.open_rows() as rows:
            self.ingest_rows(rows, run, limit=limit)
            if limit is None:
                self._refresh_listing(run)

        logger.info(
            "ingested %s: %d read, %d skipped, %d new, %d updated",
            self.feed,
            run.rows_read,
            run.rows_skipped,
            run.indicators_new,
            run.indicators_updated,
        )

    def ingest_rows(
        self, stream: Iterable[str], run: IngestRun, *, limit: int | None = None
    ) -> None:
        now = datetime.now(UTC)
        batch: list[ParsedIndicator] = []
        skipped_samples = 0
        unexpected_skips = 0

        for row_number, row in enumerate(iter_rows(stream, self.required_columns), start=1):
            if limit is not None and row_number > limit:
                break
            run.rows_read += 1

            reason = "unsupported row"
            try:
                item = self.parse_row(row, now)
            except ValueError as exc:
                item = None
                unexpected_skips += 1
                reason = str(exc)
            else:
                reason = "unsupported indicator type"
                if item is not None and len(item.value) > MAX_VALUE_LENGTH:
                    item = None
                    unexpected_skips += 1
                    reason = f"value exceeds {MAX_VALUE_LENGTH} characters"

            if item is None:
                run.rows_skipped += 1
                if skipped_samples < self.skip_sample_size:
                    skipped_samples += 1
                    logger.warning("skipping row %d: %s", row_number, reason)
            else:
                batch.append(item)

            if len(batch) >= self.batch_size:
                self._store(run, batch)
                batch.clear()
                self._check_unexpected_ratio(run, unexpected_skips)

        if batch:
            self._store(run, batch)

        if run.rows_read == 0:
            raise IngestError("feed has no data rows")
        self._check_unexpected_ratio(run, unexpected_skips)

    def _store(self, run: IngestRun, batch: list[ParsedIndicator]) -> None:
        """Store one batch with a fixed number of statements, not one per row.

        Over a WAN to a hosted database the per-row roundtrips dominated: two sequential
        upserts per row at 40-100 ms of latency capped ingestion at 6-12 rows a second.
        The batch is deduplicated, sent as multi-row VALUES upserts, and the source rows
        are built from the returned ids, so a batch costs two statements (three when IPs
        need GeoIP enrichment) whatever its size.
        """
        rows = _collapse(batch)
        if not rows:
            self.session.commit()
            return

        insert = pg_insert(Indicator).values(
            [
                {
                    "type": item.type,
                    "value": item.value,
                    "first_seen": item.first_seen,
                    "last_seen": item.last_seen,
                    "raw": item.raw,
                }
                for item in rows
            ]
        )
        stored = self.session.execute(
            insert.on_conflict_do_update(
                index_elements=[Indicator.type, Indicator.value],
                set_={
                    # LEAST/GREATEST keep the earliest first_seen and the latest last_seen.
                    "first_seen": func.least(Indicator.first_seen, insert.excluded.first_seen),
                    "last_seen": func.greatest(Indicator.last_seen, insert.excluded.last_seen),
                    "raw": insert.excluded.raw,
                },
            )
            # (xmax = 0) marks the rows this very statement inserted.
            .returning(
                Indicator.id,
                Indicator.type,
                Indicator.value,
                literal_column("(xmax = 0)").label("inserted"),
            )
        ).all()
        ids = {(type_, value_): (id_, inserted) for id_, type_, value_, inserted in stored}
        inserted_count = sum(1 for _, inserted in ids.values() if inserted)
        run.indicators_new += inserted_count
        run.indicators_updated += len(rows) - inserted_count

        source_insert = pg_insert(IndicatorSource).values(
            [
                {
                    "indicator_id": ids[(item.type, item.value)][0],
                    "feed": self.feed,
                    "first_seen": item.first_seen,
                    "last_seen": item.last_seen,
                    # A new row is not listed until the run that saw it finishes successfully.
                    "last_listed_run_id": run.id,
                    "listed": False,
                }
                for item in rows
            ]
        )
        self.session.execute(
            source_insert.on_conflict_do_update(
                index_elements=[IndicatorSource.indicator_id, IndicatorSource.feed],
                set_={
                    "first_seen": func.least(
                        IndicatorSource.first_seen, source_insert.excluded.first_seen
                    ),
                    "last_seen": func.greatest(
                        IndicatorSource.last_seen, source_insert.excluded.last_seen
                    ),
                    # Keep the current `listed` value until the run completes; only its id moves.
                    "last_listed_run_id": run.id,
                },
            )
        )

        self._store_enrichments(rows, ids)
        self.session.commit()

    def _store_enrichments(
        self,
        rows: list[ParsedIndicator],
        ids: dict[tuple[IndicatorType, str], tuple[uuid.UUID, bool]],
    ) -> None:
        """One statement for the whole batch's GeoIP rows; absent when none apply."""
        if self.geoip is None:
            return

        enrichments = []
        for item in rows:
            if item.type is not IndicatorType.IP:
                continue
            info = self.geoip.lookup(item.value)
            if info is None:
                continue
            enrichments.append(
                {
                    "indicator_id": ids[(item.type, item.value)][0],
                    "country_code": info.country_code,
                    "country_name": info.country_name,
                    "asn": info.asn,
                    "as_org": info.as_org,
                    "enriched_at": func.now(),
                }
            )
        if not enrichments:
            return

        insert = pg_insert(IPEnrichment).values(enrichments)
        self.session.execute(
            insert.on_conflict_do_update(
                index_elements=[IPEnrichment.indicator_id],
                set_={key: value for key, value in enrichments[0].items() if key != "indicator_id"},
            )
        )

    def _refresh_listing(self, run: IngestRun) -> None:
        """Mark which of this feed's sources appeared in the export that just finished.

        Only a complete, successful run may delist anything: a limited run is not the whole
        export, and a failed one proves nothing about the rows it never reached. Rows whose
        value does not change are not touched, and every real flip is recorded in
        `listing_events` in the same transaction, so the state and its history cannot disagree.
        """
        is_current = IndicatorSource.last_listed_run_id == run.id
        flipped = self.session.execute(
            update(IndicatorSource)
            .where(
                IndicatorSource.feed == self.feed,
                IndicatorSource.listed.is_distinct_from(is_current),
            )
            .values(listed=is_current)
            .returning(IndicatorSource.indicator_id, is_current.label("listed"))
        ).all()
        if flipped:
            self.session.execute(
                insert(ListingEvent),
                [
                    {
                        "indicator_id": indicator_id,
                        "feed": self.feed,
                        "listed": listed,
                        "run_id": run.id,
                    }
                    for indicator_id, listed in flipped
                ],
            )
        self.session.commit()

    def _check_unexpected_ratio(self, run: IngestRun, unexpected: int) -> None:
        """Known unsupported types may be skipped; malformed rows signal a format change."""
        if unexpected > run.rows_read * self.max_unexpected_ratio:
            raise IngestError(
                f"discarded {unexpected} malformed rows of {run.rows_read} "
                f"(more than {self.max_unexpected_ratio:.0%}); "
                "the feed format probably changed"
            )
