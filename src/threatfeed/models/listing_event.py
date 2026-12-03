"""History of listing transitions: append-only evidence for the persistence study.

`indicator_sources.listed` is current state; these rows are its past. They start accumulating
the day the table exists, because earlier transitions are unrecoverable and inventing them
would corrupt the study the table exists to support.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from threatfeed.db.base import Base


class ListingEvent(Base):
    """One real transition: a feed started or stopped listing an indicator."""

    __tablename__ = "listing_events"
    __table_args__ = (
        Index("ix_listing_events_feed_occurred_at", "feed", "occurred_at"),
        Index("ix_listing_events_indicator_id", "indicator_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False
    )
    feed: Mapped[str] = mapped_column(String(64), nullable=False)
    # True = the feed listed the indicator again; False = it stopped listing it.
    listed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    # The successful, complete run whose refresh produced the transition.
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ingest_runs.id"), nullable=True
    )
