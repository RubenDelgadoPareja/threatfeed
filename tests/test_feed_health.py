"""Operational health of the ingestion pipeline, exposed without credentials."""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threatfeed.models import IngestRun, IngestStatus

NOW = datetime.now(UTC)


def _run(
    db_session: Session,
    feed: str,
    status: IngestStatus,
    *,
    started: datetime,
    finished: datetime | None = None,
    rows: int = 10,
) -> IngestRun:
    run = IngestRun(
        feed=feed,
        status=status,
        started_at=started,
        finished_at=finished,
        rows_read=rows,
    )
    db_session.add(run)
    db_session.commit()
    return run


def _feeds(client: TestClient) -> dict[str, dict]:
    response = client.get("/health/feeds")
    assert response.status_code == 200
    return {entry["feed"]: entry for entry in response.json()["feeds"]}


def test_a_feed_inside_its_cadence_is_not_stale(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(
        db_session,
        "urlhaus",
        IngestStatus.SUCCEEDED,
        started=NOW - timedelta(minutes=30),
        finished=NOW - timedelta(minutes=29),
        rows=1234,
    )

    feeds = _feeds(anonymous_client)

    entry = feeds["urlhaus"]
    assert entry["stale"] is False
    assert entry["expected_interval_minutes"] == 60
    assert entry["stale_after_minutes"] == 180
    assert entry["rows_read"] == 1234
    assert entry["last_status"] == "succeeded"
    assert entry["last_success_at"] is not None


def test_a_feed_that_missed_several_cadences_is_stale(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(
        db_session,
        "urlhaus",
        IngestStatus.SUCCEEDED,
        started=NOW - timedelta(days=4),
        finished=NOW - timedelta(days=4),
    )

    entry = _feeds(anonymous_client)["urlhaus"]

    assert entry["stale"] is True
    assert entry["age_seconds"] > 3 * 24 * 3600


def test_a_feed_without_successful_runs_is_stale(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(db_session, "threatfox", IngestStatus.FAILED, started=NOW - timedelta(hours=1))

    entry = _feeds(anonymous_client)["threatfox"]

    assert entry["stale"] is True
    assert entry["last_success_at"] is None
    assert entry["last_status"] == "failed"
    assert entry["expected_interval_minutes"] == 1440


def test_an_old_running_row_is_stalled_but_not_rewritten(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(
        db_session,
        "threatfox",
        IngestStatus.SUCCEEDED,
        started=NOW - timedelta(days=1),
        finished=NOW - timedelta(days=1),
    )
    stalled = _run(db_session, "threatfox", IngestStatus.RUNNING, started=NOW - timedelta(days=5))

    entry = _feeds(anonymous_client)["threatfox"]

    assert entry["stalled"] is True
    assert entry["running_since"] is not None
    db_session.refresh(stalled)
    assert stalled.status is IngestStatus.RUNNING
    assert stalled.finished_at is None


def test_a_recent_running_row_is_not_stalled(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(db_session, "urlhaus", IngestStatus.RUNNING, started=NOW - timedelta(minutes=5))

    entry = _feeds(anonymous_client)["urlhaus"]

    assert entry["stalled"] is False
    assert entry["running_since"] is not None


def test_the_endpoint_needs_no_api_key(db_session: Session, client: TestClient) -> None:
    # `client` has no dependency overrides at all: a 401 would mean the endpoint is protected.
    response = client.get("/health/feeds")

    assert response.status_code == 200
    assert isinstance(response.json()["feeds"], list)


def test_the_cadence_comes_from_the_beat_schedule() -> None:
    from threatfeed.config import Settings
    from threatfeed.ingest.schedule import expected_intervals

    intervals = expected_intervals(Settings(_env_file=None))

    assert intervals["urlhaus"] == 60
    assert intervals["blocklist_de"] == 60
    assert intervals["phishtank"] == 360
    assert intervals["certpl"] == 360
    assert intervals["threatfox"] == 1440


def test_runs_of_one_feed_do_not_change_another(
    anonymous_client: TestClient, db_session: Session
) -> None:
    _run(
        db_session,
        "urlhaus",
        IngestStatus.SUCCEEDED,
        started=NOW - timedelta(minutes=5),
        finished=NOW - timedelta(minutes=4),
    )
    _run(
        db_session,
        "blocklist_de",
        IngestStatus.SUCCEEDED,
        started=NOW - timedelta(days=4),
        finished=NOW - timedelta(days=4),
    )

    feeds = _feeds(anonymous_client)

    assert feeds["urlhaus"]["stale"] is False
    assert feeds["blocklist_de"]["stale"] is True
    assert db_session.scalars(select(IngestRun)).all() is not None
