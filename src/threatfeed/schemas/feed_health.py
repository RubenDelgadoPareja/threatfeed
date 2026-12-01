"""Per-feed operational health returned by `/health/feeds`."""

from datetime import datetime

from pydantic import BaseModel


class FeedHealthOut(BaseModel):
    feed: str
    expected_interval_minutes: int
    stale_after_minutes: int
    last_success_at: datetime | None
    last_attempt_at: datetime | None
    last_status: str | None
    rows_read: int
    age_seconds: int | None
    running_since: datetime | None
    # A run that has been "running" for hours is dead evidence, not a live one. It is reported,
    # never rewritten: the model keeps that row as the signal of a worker that died mid-run.
    stalled: bool
    stale: bool


class FeedHealthPage(BaseModel):
    feeds: list[FeedHealthOut]
