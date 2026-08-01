"""Cron-based scheduling of certificate runs (APScheduler)."""

import logging

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

import certbot_runner
import store

log = logging.getLogger("scheduler")

_scheduler = None


def _job(cert_id):
    log.info("Scheduled run for certificate %s", cert_id)
    try:
        certbot_runner.run_certificate(cert_id, trigger="schedule")
    except Exception:  # noqa: BLE001  - never let a job crash the scheduler
        log.exception("Scheduled run for %s failed", cert_id)


def start():
    global _scheduler
    settings = store.load_config().get("settings", {})
    tz = settings.get("timezone") or "Europe/Berlin"
    _scheduler = BackgroundScheduler(timezone=tz)
    _scheduler.start()
    reload_jobs()
    return _scheduler


def reload_jobs():
    """Rebuild all cron jobs from the persisted schedules."""
    if _scheduler is None:
        return []
    _scheduler.remove_all_jobs()
    loaded = []
    for sched in store.list_items("schedules"):
        if not sched.get("enabled", True):
            continue
        cron = (sched.get("cron") or "").strip()
        cert_id = sched.get("cert_id")
        if not cron or not cert_id:
            continue
        try:
            trigger = CronTrigger.from_crontab(
                cron, timezone=store.load_config()["settings"].get("timezone", "Europe/Berlin")
            )
        except ValueError as exc:
            log.error("Invalid cron '%s' for schedule %s: %s", cron, sched.get("id"), exc)
            continue
        _scheduler.add_job(
            _job,
            trigger=trigger,
            args=[cert_id],
            id=sched["id"],
            replace_existing=True,
            misfire_grace_time=3600,
            coalesce=True,
        )
        loaded.append(sched["id"])
    log.info("Loaded %d schedule(s)", len(loaded))
    return loaded


def next_run_times():
    """Return {schedule_id: iso-next-fire-time} for the UI."""
    out = {}
    if _scheduler is None:
        return out
    for job in _scheduler.get_jobs():
        out[job.id] = job.next_run_time.isoformat() if job.next_run_time else None
    return out
