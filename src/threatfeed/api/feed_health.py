"""Operational health of the ingestion pipeline. Public like `/health`: it exposes cadences and
dates, never indicators, so an external probe can check it without an API key.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.db.session import get_db
from threatfeed.ingest.schedule import expected_intervals
from threatfeed.models import IngestRun, IngestStatus
from threatfeed.schemas.feed_health import FeedHealthOut, FeedHealthPage

router = APIRouter()

# A feed is stale when it has missed several of its own cadences, not after a fixed 24 h:
# URLhaus runs hourly and ThreatFox daily, so one threshold would be wrong for both.
STALE_FACTOR = 3
# Real ingestions take minutes. A "running" row older than this is a dead worker's row.
STALLED_AFTER = timedelta(hours=2)


def _latest(db: Session, feed: str, status: IngestStatus | None = None) -> IngestRun | None:
    filters = [IngestRun.feed == feed]
    if status is not None:
        filters.append(IngestRun.status == status)
    order = (
        IngestRun.finished_at.desc()
        if status is IngestStatus.SUCCEEDED
        else IngestRun.started_at.desc()
    )
    return db.scalar(select(IngestRun).where(*filters).order_by(order).limit(1))


@router.get("/health/feeds", response_model=FeedHealthPage)
def feed_health(db: Annotated[Session, Depends(get_db)]) -> FeedHealthPage:
    now = datetime.now(UTC)
    entries = []
    for feed, interval in sorted(expected_intervals().items()):
        success = _latest(db, feed, IngestStatus.SUCCEEDED)
        attempt = _latest(db, feed)
        running = _latest(db, feed, IngestStatus.RUNNING)

        success_at = success.finished_at if success else None
        stale_after = timedelta(minutes=interval * STALE_FACTOR)
        entries.append(
            FeedHealthOut(
                feed=feed,
                expected_interval_minutes=interval,
                stale_after_minutes=interval * STALE_FACTOR,
                last_success_at=success_at,
                last_attempt_at=attempt.started_at if attempt else None,
                last_status=attempt.status.value if attempt else None,
                rows_read=success.rows_read if success else (attempt.rows_read if attempt else 0),
                age_seconds=int((now - success_at).total_seconds()) if success_at else None,
                running_since=running.started_at if running else None,
                stalled=bool(running and now - running.started_at > STALLED_AFTER),
                stale=success_at is None or now - success_at > stale_after,
            )
        )
    return FeedHealthPage(feeds=entries)
