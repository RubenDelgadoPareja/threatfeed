"""Celery application and Beat schedule."""

from celery import Celery

from threatfeed.config import get_settings
from threatfeed.ingest.schedule import build_beat_schedule

settings = get_settings()

app = Celery("threatfeed", broker=settings.redis_url, include=["threatfeed.tasks"])
app.conf.update(
    task_ignore_result=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    # A full ThreatFox run takes minutes; do not let Redis redeliver it mid-run.
    broker_transport_options={"visibility_timeout": 7200},
    timezone="UTC",
    enable_utc=True,
    beat_schedule=build_beat_schedule(settings),
)
