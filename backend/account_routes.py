"""Account, history migration, and administration endpoints."""

from datetime import datetime, timedelta
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased

from database import SessionLocal
from models import AuditEvent, Scan, User, UserSession
from services.scan_access import legacy_session_hash, require_same_origin
from services.user_access import (
    ACCOUNT_COOKIE, USERNAME_PATTERN, account_token_hash, current_user, issue_session,
    normalize_username, password_hash, record_audit, require_admin, require_user, verify_password,
)

router = APIRouter(prefix="/api")
CHECK_ORIGIN = [Depends(require_same_origin)]
FAILED_LOGIN_LIMIT = 5
LOCK_TIME = timedelta(minutes=5)
EMAIL_PATTERN = re.compile(
    r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+",
    re.ASCII,
)


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(max_length=254)
    password: SecretStr


class Registration(Credentials):
    email: str = Field(max_length=254)


class ContactEmail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(max_length=254)
    password: SecretStr


class AccountState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool


def _account(user: User) -> dict:
    return {
        "id": user.id, "username": user.username, "email": user.email, "role": user.role,
        "is_active": user.is_active, "created_at": user.created_at,
    }


def _validated_email(value: str) -> str:
    email = value.strip().lower()
    if not EMAIL_PATTERN.fullmatch(email) or len(email.partition("@")[0]) > 64:
        raise HTTPException(status_code=422, detail="Укажите email в формате имя@домен.")
    return email


@router.post("/auth/register", status_code=201, dependencies=CHECK_ORIGIN)
def register(payload: Registration, request: Request, response: Response):
    username = normalize_username(payload.username)
    email = _validated_email(payload.email)
    password = payload.password.get_secret_value()
    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(status_code=422, detail="Логин — от 3 до 64 латинских букв, цифр, точек, дефисов или подчёркиваний.")
    if not 12 <= len(password) <= 128:
        raise HTTPException(status_code=422, detail="Пароль должен содержать от 12 до 128 символов.")
    user = User(username=username, email=email, password_hash=password_hash(password), role="user")
    try:
        with SessionLocal.begin() as db:
            db.add(user)
            db.flush()
            issue_session(db, request, response, user.id)
            record_audit(db, "account_registered", user.id)
            result = _account(user)
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Этот логин или email уже используется.") from exc
    return result


@router.post("/auth/login", dependencies=CHECK_ORIGIN)
def login(payload: Credentials, request: Request, response: Response):
    now = datetime.utcnow()
    password = payload.password.get_secret_value()
    identifier = normalize_username(payload.username)
    with SessionLocal.begin() as db:
        field = User.email if "@" in identifier else User.username
        user = db.query(User).filter(field == identifier).with_for_update().one_or_none()
        locked = bool(user and user.blocked_until and user.blocked_until > now)
        verified = len(password) <= 128 and verify_password(password, user.password_hash if user else None)
        if user is not None and user.is_active and not locked:
            if verified:
                user.failed_logins = 0
                user.blocked_until = None
                issue_session(db, request, response, user.id)
                record_audit(db, "login", user.id)
                return _account(user)
            if user.blocked_until is not None:
                user.failed_logins = 0
                user.blocked_until = None
            user.failed_logins += 1
            if user.failed_logins >= FAILED_LOGIN_LIMIT:
                user.blocked_until = now + LOCK_TIME
            record_audit(db, "login", target_user_id=user.id, outcome="denied")
    raise HTTPException(status_code=401, detail="Вход не выполнен. Проверьте логин и пароль или повторите попытку позже.")


@router.get("/auth/me")
def me(user: User = Depends(require_user)):
    return _account(user)


@router.patch("/auth/email", dependencies=CHECK_ORIGIN)
def add_email(payload: ContactEmail, user: User = Depends(require_user)):
    email = _validated_email(payload.email)
    password = payload.password.get_secret_value()
    try:
        with SessionLocal.begin() as db:
            account = db.query(User).filter_by(id=user.id, is_active=True).with_for_update().one_or_none()
            if account is None or len(password) > 128 or not verify_password(password, account.password_hash):
                raise HTTPException(status_code=403, detail="Проверьте текущий пароль.")
            if account.email is not None:
                raise HTTPException(status_code=409, detail="Email уже указан в учётной записи.")
            account.email = email
            db.flush()
            record_audit(db, "account_email_added", user.id)
            return _account(account)
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Этот email уже используется.") from exc


@router.get("/scans/legacy-count")
def legacy_count(request: Request, user: User = Depends(require_user)):
    owner_hash = legacy_session_hash(request)
    with SessionLocal() as db:
        legacy_count = db.query(Scan).filter_by(
            owner_user_id=None, owner_session_hash=owner_hash,
        ).count() if owner_hash else 0
    return {"legacy_scans": legacy_count}


@router.post("/auth/logout", status_code=204, dependencies=CHECK_ORIGIN)
def logout(request: Request):
    token_hash = account_token_hash(request)
    user = current_user(request)
    if token_hash:
        with SessionLocal.begin() as db:
            db.query(UserSession).filter_by(token_hash=token_hash).delete(synchronize_session=False)
            if user:
                record_audit(db, "logout", user.id)
    response = Response(status_code=204)
    response.delete_cookie(ACCOUNT_COOKIE, path="/api", httponly=True, samesite="strict",
                           secure=request.url.scheme == "https")
    return response


@router.post("/scans/claim-legacy", dependencies=CHECK_ORIGIN)
def claim_legacy_scans(request: Request, user: User = Depends(require_user)):
    owner_hash = legacy_session_hash(request)
    if not owner_hash:
        return {"claimed": 0}
    with SessionLocal.begin() as db:
        claimed = db.query(Scan).filter_by(owner_user_id=None, owner_session_hash=owner_hash).update(
            {Scan.owner_user_id: user.id, Scan.owner_session_hash: None}, synchronize_session=False,
        )
        if claimed:
            record_audit(db, "legacy_history_claimed", user.id)
    return {"claimed": claimed}


@router.get("/admin/users")
def list_users(admin: User = Depends(require_admin), page: int = Query(1, ge=1, le=100000)):
    page_size = 30
    with SessionLocal() as db:
        query = db.query(User)
        users = query.order_by(User.created_at.desc(), User.id).offset((page - 1) * page_size).limit(page_size).all()
        return {"users": [_account(user) for user in users], "total": query.count(), "page_size": page_size}


@router.patch("/admin/users/{user_id}", dependencies=CHECK_ORIGIN)
def update_user(user_id: str, state: AccountState, admin: User = Depends(require_admin)):
    with SessionLocal.begin() as db:
        user = db.query(User).filter_by(id=user_id).with_for_update().one_or_none()
        if user is None:
            raise HTTPException(status_code=404, detail="Учётная запись не найдена.")
        if user.role != "user":
            raise HTTPException(status_code=403, detail="Эта операция применяется к обычным пользователям.")
        if user.is_active != state.is_active:
            user.is_active = state.is_active
            if not state.is_active:
                db.query(UserSession).filter_by(user_id=user.id).delete(synchronize_session=False)
            else:
                user.failed_logins = 0
                user.blocked_until = None
            action = "account_enabled" if state.is_active else "account_disabled"
            record_audit(db, action, admin.id, target_user_id=user.id)
        return _account(user)


@router.get("/admin/audit")
def list_audit(admin: User = Depends(require_admin)):
    actor = aliased(User)
    target = aliased(User)
    with SessionLocal() as db:
        events = db.query(AuditEvent, actor.username, target.username).outerjoin(
            actor, AuditEvent.actor_user_id == actor.id,
        ).outerjoin(target, AuditEvent.target_user_id == target.id).order_by(
            AuditEvent.created_at.desc(), AuditEvent.id.desc(),
        ).limit(50).all()
        counts = dict(db.query(Scan.status, func.count(Scan.id)).group_by(Scan.status).all())
        return {
            "events": [{
                "action": event.action, "actor": actor_name, "target": target_name,
                "scan_id": event.scan_id, "outcome": event.outcome, "created_at": event.created_at,
            } for event, actor_name, target_name in events],
            "scan_statuses": counts,
        }
