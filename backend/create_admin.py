"""Provision an administrator from a trusted local console."""

import getpass

from sqlalchemy.exc import IntegrityError

from database import SessionLocal, init_db
from models import User
from services.user_access import USERNAME_PATTERN, normalize_username, password_hash, record_audit


def main() -> None:
    username = normalize_username(input("Логин администратора: "))
    if not USERNAME_PATTERN.fullmatch(username):
        raise SystemExit("Логин должен содержать от 3 до 64 латинских букв, цифр, точек, дефисов или подчёркиваний.")
    password = getpass.getpass("Пароль администратора: ")
    if not 12 <= len(password) <= 128:
        raise SystemExit("Пароль должен содержать от 12 до 128 символов.")
    if password != getpass.getpass("Повторите пароль: "):
        raise SystemExit("Пароли не совпадают.")
    init_db()
    try:
        with SessionLocal.begin() as db:
            user = User(username=username, password_hash=password_hash(password), role="admin")
            db.add(user)
            db.flush()
            record_audit(db, "administrator_created", target_user_id=user.id)
    except IntegrityError as exc:
        raise SystemExit("Этот логин уже занят. Выберите отдельный логин администратора.") from exc
    print("Учётная запись администратора создана.")


if __name__ == "__main__":
    main()
