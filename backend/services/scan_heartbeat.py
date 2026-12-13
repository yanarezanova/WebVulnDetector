"""Expire unfinished checks after their application worker stops updating them."""

import asyncio
from datetime import datetime, timedelta
import logging

from sqlalchemy import func, or_
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from database import SessionLocal
from models import Scan, ScanStatus
from services.upload_retention import purge_finished_uploads

HEARTBEAT_SECONDS = 10
STALE_SECONDS = 60
ACTIVE_STATES = (ScanStatus.PENDING, ScanStatus.RUNNING)
active_scan_ids: set[str] = set()
logger = logging.getLogger(__name__)


def synchronize_scan_states(active_ids: tuple[str, ...] = ()) -> int:
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=STALE_SECONDS)
    with SessionLocal.begin() as db:
        active = db.query(Scan).filter(Scan.status.in_(ACTIVE_STATES))
        if active_ids:
            active.filter(Scan.id.in_(active_ids)).update(
                {Scan.heartbeat_at: now}, synchronize_session=False,
            )
        last_seen = func.coalesce(Scan.heartbeat_at, Scan.started_at, Scan.uploaded_at)
        return active.filter(or_(last_seen.is_(None), last_seen <= cutoff)).update(
            {Scan.status: ScanStatus.INTERRUPTED, Scan.finished_at: now}, synchronize_session=False,
        )


async def monitor_scan_states() -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        try:
            interrupted = await run_in_threadpool(synchronize_scan_states, tuple(active_scan_ids))
            if interrupted:
                logger.info("Marked %d inactive scans as interrupted", interrupted)
            await run_in_threadpool(purge_finished_uploads)
        except SQLAlchemyError:
            logger.exception("Unable to synchronize scan states and upload retention")
