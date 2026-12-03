"""Aggregate counts."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from threatfeed.api.auth import default_rate_limit
from threatfeed.db.session import get_db
from threatfeed.models import Indicator, IndicatorSource, IndicatorType
from threatfeed.schemas.stats import StatsOut

router = APIRouter(dependencies=[Depends(default_rate_limit)])


@router.get("/stats", response_model=StatsOut)
def get_stats(db: Annotated[Session, Depends(get_db)]) -> StatsOut:
    """Totals per indicator type and per feed."""
    total = db.scalar(select(func.count()).select_from(Indicator)) or 0

    by_type = {member.value: 0 for member in IndicatorType}
    type_counts = db.execute(select(Indicator.type, func.count()).group_by(Indicator.type))
    for indicator_type, count in type_counts:
        by_type[indicator_type.value] = count

    source_counts = db.execute(
        select(IndicatorSource.feed, func.count()).group_by(IndicatorSource.feed)
    )
    by_source = {feed: count for feed, count in source_counts}

    # `by_source` counts provenance rows; `listed` counts indicators, and `listed_by_source`
    # only the rows where that feed still lists them. Feeds with nothing listed report zero.
    # Counting distinct ids on the sources side avoids joining 280k indicators for a total.
    listed = (
        db.scalar(
            select(func.count(func.distinct(IndicatorSource.indicator_id))).where(
                IndicatorSource.listed.is_(True)
            )
        )
        or 0
    )
    listed_counts = db.execute(
        select(IndicatorSource.feed, func.count())
        .where(IndicatorSource.listed.is_(True))
        .group_by(IndicatorSource.feed)
    )
    listed_by_source = dict.fromkeys(by_source, 0)
    listed_by_source.update(dict(listed_counts.all()))

    # Per type, the indicators some feed still lists. The correlated EXISTS is the same shape
    # `/indicators?listed=true` uses, measured under a second on the full store.
    listed_source = select(IndicatorSource.indicator_id).where(
        IndicatorSource.indicator_id == Indicator.id,
        IndicatorSource.listed.is_(True),
    )
    listed_by_type = dict.fromkeys(by_type, 0)
    listed_type_counts = db.execute(
        select(Indicator.type, func.count()).where(listed_source.exists()).group_by(Indicator.type)
    )
    listed_by_type.update(
        {indicator_type.value: count for indicator_type, count in listed_type_counts}
    )

    return StatsOut(
        total=total,
        listed=listed,
        by_type=by_type,
        by_source=by_source,
        listed_by_source=listed_by_source,
        listed_by_type=listed_by_type,
    )
