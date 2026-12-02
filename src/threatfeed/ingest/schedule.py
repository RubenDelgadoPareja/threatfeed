"""Beat schedule as data, so the scheduler and the health endpoint share one cadence."""

from datetime import timedelta

from celery.schedules import crontab

from threatfeed.config import Settings, get_settings

# crontab entries in this project run once a day; interval-based ones carry their own period.
DAILY_MINUTES = 24 * 60


def build_beat_schedule(settings: Settings) -> dict:
    return {
        "urlhaus": {
            "task": "threatfeed.ingest_feed",
            "schedule": timedelta(minutes=settings.urlhaus_interval_minutes),
            "args": ("urlhaus",),
        },
        "threatfox": {
            "task": "threatfeed.ingest_feed",
            "schedule": crontab(
                hour=settings.threatfox_schedule_hour,
                minute=settings.threatfox_schedule_minute,
            ),
            "args": ("threatfox",),
        },
        "phishtank": {
            "task": "threatfeed.ingest_feed",
            "schedule": timedelta(hours=settings.phishtank_interval_hours),
            "args": ("phishtank",),
        },
        "certpl": {
            "task": "threatfeed.ingest_feed",
            "schedule": timedelta(hours=settings.certpl_interval_hours),
            "args": ("certpl",),
        },
        "blocklist_de": {
            "task": "threatfeed.ingest_feed",
            "schedule": timedelta(minutes=settings.blocklist_de_interval_minutes),
            "args": ("blocklist_de",),
        },
    }


def expected_intervals(settings: Settings | None = None) -> dict[str, int]:
    """Minutes each feed is expected to be ingested, keyed by feed name."""
    intervals: dict[str, int] = {}
    for entry in build_beat_schedule(settings or get_settings()).values():
        schedule = entry["schedule"]
        minutes = (
            int(schedule.total_seconds() // 60)
            if isinstance(schedule, timedelta)
            else DAILY_MINUTES
        )
        intervals[entry["args"][0]] = minutes
    return intervals
