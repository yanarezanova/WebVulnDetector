"""Remove temporary project copies after analysis while keeping findings."""

import logging
from pathlib import Path
import shutil
from uuid import UUID

from database import SessionLocal
from models import Scan, ScanStatus

TERMINAL_STATES = (
    ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.INTERRUPTED,
)
logger = logging.getLogger(__name__)


def _managed_upload_directory(scan_id: str, file_path: str) -> Path:
    root = Path("uploads").resolve()
    relative = Path(file_path)
    if (str(UUID(scan_id)) != scan_id
            or len(relative.parts) != 3
            or relative.parts[:2] != ("uploads", scan_id)
            or relative.suffix.lower() not in (".py", ".zip")):
        raise ValueError("Unexpected upload path")
    directory = root / scan_id
    if directory.is_symlink() or directory.resolve() != directory:
        raise ValueError("Upload directory is outside its expected path")
    return directory


def purge_finished_uploads(scan_id: str | None = None) -> int:
    """Delete new, terminal job folders. Failed removals can be retried."""
    purged = 0
    with SessionLocal.begin() as db:
        query = db.query(Scan).filter(
            Scan.discard_upload.is_(True),
            Scan.file_path.is_not(None),
            Scan.status.in_(TERMINAL_STATES),
        )
        if scan_id is not None:
            query = query.filter(Scan.id == scan_id)
        jobs = query.order_by(Scan.finished_at, Scan.id).limit(25).with_for_update(skip_locked=True).all()
        for scan in jobs:
            try:
                directory = _managed_upload_directory(scan.id, scan.file_path)
                try:
                    shutil.rmtree(directory)
                except FileNotFoundError:
                    if directory.exists():
                        raise
            except (OSError, ValueError):
                logger.warning("Could not remove the upload directory for scan %s", scan.id)
                continue
            scan.file_path = None
            purged += 1
    return purged
