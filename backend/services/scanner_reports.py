"""Registry entries for completed batches of scanner findings."""

from hashlib import sha256

from sqlalchemy.orm import Session

from models import ScannerReport


def register_report(
    db: Session, scan_id: str, scanner: str, count: int, *, raw: bytes | None = None,
) -> ScannerReport:
    # Import callers hold the scan lock for registry and finding writes.
    digest = sha256(raw).hexdigest() if raw is not None else None
    if digest is not None:
        existing = db.query(ScannerReport).filter_by(
            scan_id=scan_id, scanner=scanner, input_sha256=digest,
        ).one_or_none()
        if existing:
            return existing
    report = ScannerReport(
        scan_id=scan_id, scanner=scanner, input_sha256=digest,
        origin="imported" if raw is not None else "generated", received_count=count,
    )
    db.add(report)
    db.flush()
    return report
