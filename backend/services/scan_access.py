"""Session ownership for results on the local WebVulnDetector stand."""

from hashlib import sha256

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from config import REQUIRE_HTTPS
from models import Scan, ScanStatus
from services.user_access import TOKEN_PATTERN

SESSION_COOKIE = "webvuln_session"


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if origin != expected and (origin or REQUIRE_HTTPS):
        raise HTTPException(status_code=403, detail="Запрос с другого адреса запрещён.")


def legacy_session_hash(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE, "")
    return sha256(token.encode("ascii")).hexdigest() if TOKEN_PATTERN.fullmatch(token) else None


def require_owned_scan(db: Session, scan_id: str, user_id: str, *, lock: bool = False) -> Scan:
    query = db.query(Scan).filter_by(id=scan_id, owner_user_id=user_id)
    scan = (query.with_for_update() if lock else query).one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan



def require_scan_results(db: Session, scan_id: str, user_id: str, *, lock: bool = False) -> Scan:
    scan = require_owned_scan(db, scan_id, user_id, lock=lock)
    if scan.status == ScanStatus.FAILED:
        raise HTTPException(status_code=409, detail="Проверка завершилась с ошибкой.")
    if scan.status == ScanStatus.INTERRUPTED:
        raise HTTPException(status_code=409, detail="Проверка была прервана. Запустите её заново.")
    if scan.status not in (ScanStatus.COMPLETED, ScanStatus.PARTIAL):
        raise HTTPException(status_code=409, detail="Обработка результатов ещё не завершена.")
    return scan
