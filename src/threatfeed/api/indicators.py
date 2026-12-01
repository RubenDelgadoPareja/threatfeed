"""Lookup and listing endpoints.

Plain `def` endpoints run in FastAPI's threadpool, so the synchronous SQLAlchemy session never
blocks the event loop. `get_db` opens one session per request and always closes it.
"""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from threatfeed.api.auth import default_rate_limit
from threatfeed.cache import CheckCache, get_check_cache
from threatfeed.classification import MAX_VALUE_LENGTH, InvalidIndicator, classify_indicator
from threatfeed.db.session import get_db
from threatfeed.models import Indicator, IndicatorSource, IndicatorType
from threatfeed.schemas.indicator import IndicatorOut, IndicatorPage

logger = logging.getLogger(__name__)

router = APIRouter(dependencies=[Depends(default_rate_limit)])


@router.get(
    "/check",
    response_model=IndicatorOut,
    responses={404: {"description": "Indicator not found"}},
)
def check_indicator(
    value: Annotated[str, Query(min_length=1, max_length=MAX_VALUE_LENGTH)],
    db: Annotated[Session, Depends(get_db)],
    cache: Annotated[CheckCache, Depends(get_check_cache)],
) -> IndicatorOut:
    """Is this IP, domain, URL or hash known? Returns type, provenance and dates."""
    try:
        indicator_type, normalized = classify_indicator(value)
    except InvalidIndicator as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    cached = cache.get(indicator_type, normalized)
    if cached.hit:
        if cached.payload is None:
            raise HTTPException(status_code=404, detail="indicator not found")
        try:
            return IndicatorOut.model_validate(cached.payload)
        except ValidationError:
            logger.warning("discarding an incompatible cached payload for %s", normalized)

    indicator = db.scalar(
        select(Indicator)
        .options(selectinload(Indicator.sources), selectinload(Indicator.geo))
        .where(Indicator.type == indicator_type, Indicator.value == normalized)
    )
    if indicator is None:
        cache.set(indicator_type, normalized, None)
        raise HTTPException(status_code=404, detail="indicator not found")

    result = IndicatorOut.model_validate(indicator)
    cache.set(indicator_type, normalized, result.model_dump(mode="json"))
    return result


@router.get("/indicators", response_model=IndicatorPage)
def list_indicators(
    db: Annotated[Session, Depends(get_db)],
    indicator_type: Annotated[IndicatorType | None, Query(alias="type")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    listed: Annotated[bool | None, Query()] = None,
) -> IndicatorPage:
    """Paginated listing, newest first, optionally filtered by type and by listing.

    `listed=true` keeps indicators some feed still lists; `false` keeps those every feed has
    dropped. Omitting it returns everything, so existing callers see no change.
    """
    filters = [] if indicator_type is None else [Indicator.type == indicator_type]
    if listed is not None:
        # EXISTS / NOT EXISTS, not IN / NOT IN: on 280k indicators PostgreSQL evaluates the
        # NOT IN subquery per row, while the correlated form is answered by the source PK.
        listed_source = select(IndicatorSource.indicator_id).where(
            IndicatorSource.indicator_id == Indicator.id,
            IndicatorSource.listed.is_(True),
        )
        filters.append(listed_source.exists() if listed else ~listed_source.exists())

    total = db.scalar(select(func.count()).select_from(Indicator).where(*filters)) or 0
    items = db.scalars(
        select(Indicator)
        .options(selectinload(Indicator.sources), selectinload(Indicator.geo))
        .where(*filters)
        .order_by(Indicator.last_seen.desc(), Indicator.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()

    return IndicatorPage(items=list(items), total=total, limit=limit, offset=offset)
