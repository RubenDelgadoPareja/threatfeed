"""IoC storage: one row per unique `(type, value)`, with per-feed provenance."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from threatfeed.db.base import Base
from threatfeed.models.enums import IndicatorType

# `values_callable` makes PostgreSQL store `ip`, not the Python member name `IP`.
IndicatorTypeEnum = Enum(
    IndicatorType,
    name="indicator_type",
    values_callable=lambda enum: [member.value for member in enum],
    validate_strings=True,
)


class Indicator(Base):
    """A normalized observable. `(type, value)` is its identity across every feed."""

    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("type", "value", name="uq_indicators_type_value"),
        CheckConstraint("value <> ''", name="ck_indicators_value_not_empty"),
        # Serves `/indicators?type=` with a stable order: last_seen DESC, id DESC. PostgreSQL
        # can scan this ascending index backwards, so no DESC is needed in the definition.
        Index("ix_indicators_type_last_seen_id", "type", "last_seen", "id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("uuidv7()")
    )
    type: Mapped[IndicatorType] = mapped_column(IndicatorTypeEnum, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    # Feed timestamps when the row carries them, clamped to now() on the way in. Never derived
    # from ingestion time unless the feed has no date at all.
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Latest payload for this indicator, kept so a parser bug can be fixed and reprocessed.
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)

    sources: Mapped[list["IndicatorSource"]] = relationship(
        back_populates="indicator",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="IndicatorSource.feed",
    )
    geo: Mapped["IPEnrichment | None"] = relationship(
        back_populates="indicator",
        cascade="all, delete-orphan",
        passive_deletes=True,
        uselist=False,
    )


class IndicatorSource(Base):
    """Provenance per feed, with its own freshness.

    Rows are upserted when a feed reports the indicator and never deleted implicitly: a
    truncated download must not wipe provenance. `last_seen` is the feed's own activity date;
    `listed` answers a different question, whether the indicator appeared in the latest
    successful export of that feed.
    """

    __tablename__ = "indicator_sources"
    __table_args__ = (Index("ix_indicator_sources_feed", "feed"),)

    indicator_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("indicators.id", ondelete="CASCADE"),
        primary_key=True,
    )
    feed: Mapped[str] = mapped_column(String(64), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Presence in the latest *successful* export of this feed, recomputed when a full run
    # finishes. A feed that expires its indicators (Blocklist.de after 48 h) therefore stops
    # listing them, while a cumulative export keeps listing them, which is the truth.
    listed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    # Which run last saw it, so a failed or limited run cannot delist anything.
    last_listed_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ingest_runs.id"), nullable=True
    )

    indicator: Mapped[Indicator] = relationship(back_populates="sources")


class IPEnrichment(Base):
    """GeoIP and ASN data for an IP indicator, filled at ingestion or by the backfill command.

    A separate table keeps the four nullable columns out of the 190k non-IP indicators.
    """

    __tablename__ = "ip_enrichment"

    indicator_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("indicators.id", ondelete="CASCADE"),
        primary_key=True,
    )
    country_code: Mapped[str | None] = mapped_column(String(2), nullable=True)
    country_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    asn: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    as_org: Mapped[str | None] = mapped_column(Text, nullable=True)
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    indicator: Mapped[Indicator] = relationship(back_populates="geo")
