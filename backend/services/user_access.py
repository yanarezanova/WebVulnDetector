"""Account credentials and server-side login sessions."""

from datetime import datetime, timedelta
from hashlib import pbkdf2_hmac, sha256
from hmac import compare_digest
import re
from secrets import token_bytes, token_urlsafe

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from database import SessionLocal
from models import AuditEvent, User, UserSession

ACCOUNT_COOKIE = "webvuln_account"
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]{2,63}", re.ASCII)
PBKDF2_ITERATIONS = 600_000
SESSION_TTL = timedelta(hours=12)


def normalize_username(username: str) -> str:
    return username.strip().lower()


def password_hash(password: str) -> str:
    salt = token_bytes(16)
    digest = pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    if stored_hash is None:
        pbkdf2_hmac("sha256", password.encode("utf-8"), bytes(16), PBKDF2_ITERATIONS)
        return False
    algorithm, iterations, salt, digest = stored_hash.split("$")
    if algorithm != "pbkdf2_sha256":
        return False
    candidate = pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations))
    return compare_digest(candidate.hex(), digest)


def account_token_hash(request: Request) -> str | None:
    token = request.cookies.get(ACCOUNT_COOKIE, "")
    return sha256(token.encode("ascii")).hexdigest() if TOKEN_PATTERN.fullmatch(token) else None


def issue_session(db: Session, request: Request, response: Response, user_id: str) -> None:
    previous_hash = account_token_hash(request)
    if previous_hash:
        db.query(UserSession).filter_by(token_hash=previous_hash).delete(synchronize_session=False)
    db.query(UserSession).filter(
        UserSession.user_id == user_id, UserSession.expires_at <= datetime.utcnow(),
    ).delete(synchronize_session=False)
    token = token_urlsafe(32)
    db.add(UserSession(
        token_hash=sha256(token.encode("ascii")).hexdigest(),
        user_id=user_id,
        expires_at=datetime.utcnow() + SESSION_TTL,
    ))
    response.set_cookie(
        ACCOUNT_COOKIE, token, max_age=int(SESSION_TTL.total_seconds()),
        path="/api", httponly=True, samesite="strict", secure=request.url.scheme == "https",
    )


def current_user(request: Request) -> User | None:
    token_hash = account_token_hash(request)
    if not token_hash:
        return None
    with SessionLocal() as db:
        return db.query(User).join(UserSession, UserSession.user_id == User.id).filter(
            UserSession.token_hash == token_hash,
            UserSession.expires_at > datetime.utcnow(),
            User.is_active.is_(True),
        ).one_or_none()


def require_user(request: Request) -> User:
    user = current_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Войдите в учётную запись.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Требуются права администратора.")
    return user


def record_audit(
    db: Session, action: str, actor_user_id: str | None = None,
    *, target_user_id: str | None = None, scan_id: str | None = None, outcome: str = "success",
) -> None:
    db.add(AuditEvent(
        action=action, actor_user_id=actor_user_id,
        target_user_id=target_user_id, scan_id=scan_id, outcome=outcome,
    ))
