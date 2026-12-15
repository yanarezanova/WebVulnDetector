"""Database connection and session management"""
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from config import DATABASE_URL
from models import Base
from scanner_report_migration import migrate_scanner_reports

# создаём engine
engine = create_engine(
    DATABASE_URL,
    echo=False,       # True — если захочешь видеть SQL в логах
    pool_pre_ping=True,
)

# фабрика сессий
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """Создаёт таблицы и обновляет существующую схему PostgreSQL."""
    with engine.begin() as connection:
        # Сериализуем инициализацию, если приложение запущено в нескольких процессах.
        connection.execute(text("SELECT pg_advisory_xact_lock(810148366124)"))
        Base.metadata.create_all(bind=connection)
        connection.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(254)"))
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users (email)"))
        connection.execute(text(
            "ALTER TABLE scans ADD COLUMN IF NOT EXISTS owner_session_hash VARCHAR(64)"
        ))
        connection.execute(text(
            "ALTER TABLE scans ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMP"
        ))
        connection.execute(text(
            "ALTER TABLE scans ADD COLUMN IF NOT EXISTS discard_upload BOOLEAN NOT NULL DEFAULT FALSE"
        ))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_scans_owner_session_hash ON scans (owner_session_hash)"
        ))
        connection.execute(text(
            "ALTER TABLE scans ADD COLUMN IF NOT EXISTS owner_user_id VARCHAR REFERENCES users(id)"
        ))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_scans_owner_user_id ON scans (owner_user_id)"
        ))

        existing_columns = {
            column["name"]: column["type"]
            for column in inspect(connection).get_columns("vulnerabilities")
        }
        changes = [
            f"ADD COLUMN {name} TEXT"
            for name in (
                "scanner_title", "scanner_rule_id", "category", "classification_method",
                "imported_from", "scanner_result_id",
            )
            if name not in existing_columns
        ]
        if "scanner_severity_score" not in existing_columns:
            changes.append("ADD COLUMN scanner_severity_score DOUBLE PRECISION")
        if existing_columns["vuln_type"].length is not None:
            changes.append("ALTER COLUMN vuln_type TYPE TEXT")
        if changes:
            connection.execute(text("ALTER TABLE vulnerabilities " + ", ".join(changes)))
        connection.execute(text(
            "ALTER TABLE semgrep_finding_details ADD COLUMN IF NOT EXISTS cwe_ids JSON"
        ))
        connection.execute(text(
            "ALTER TABLE scans "
            "ADD COLUMN IF NOT EXISTS greenbone_task_id VARCHAR(36), "
            "ADD COLUMN IF NOT EXISTS greenbone_task_name VARCHAR(255), "
            "ADD COLUMN IF NOT EXISTS greenbone_status VARCHAR(32), "
            "ADD COLUMN IF NOT EXISTS greenbone_report_id VARCHAR(36)"
        ))
        connection.execute(text(
            "ALTER TABLE zap_finding_details ADD COLUMN IF NOT EXISTS solution TEXT"
        ))
        migrate_scanner_reports(connection)


def get_db():
    """Dependency для FastAPI — выдаёт сессию БД"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
