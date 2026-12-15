
from sqlalchemy import (
    Boolean, CheckConstraint, Column, DateTime, Float, ForeignKey, ForeignKeyConstraint,
    Integer, JSON, String, Text, UniqueConstraint, false,
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime
import enum
import uuid

Base = declarative_base()


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('user', 'admin')", name="ck_users_role"),)

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(64), nullable=False, unique=True)
    email = Column(String(254), nullable=True, unique=True, index=True)
    password_hash = Column(String(180), nullable=False)
    role = Column(String(12), nullable=False, default="user", server_default="user")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    failed_logins = Column(Integer, nullable=False, default=0)
    blocked_until = Column(DateTime, nullable=True)


class UserSession(Base):
    __tablename__ = "user_sessions"

    token_hash = Column(String(64), primary_key=True)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_name = Column(String(255), nullable=False)
    status = Column(String, default=ScanStatus.PENDING)
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime)
    heartbeat_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    file_path = Column(String(500))
    discard_upload = Column(Boolean, nullable=False, server_default=false())
    owner_session_hash = Column(String(64), nullable=True, index=True)
    owner_user_id = Column(String, ForeignKey("users.id"), nullable=True, index=True)

    greenbone_task_id = Column(String(36))
    greenbone_task_name = Column(String(255))
    greenbone_status = Column(String(32))
    greenbone_report_id = Column(String(36))

    # Relations
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )
    wazuh_logs = relationship(
        "WazuhLog", back_populates="scan", cascade="all, delete-orphan"
    )

    def __repr__(self):
        return f"<Scan {self.id}: {self.project_name}>"


class ScannerReport(Base):
    __tablename__ = "scanner_reports"
    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_scanner_report_scan"),
        UniqueConstraint("scan_id", "scanner", "input_sha256", name="uq_scanner_report_input"),
        CheckConstraint("scanner IN ('bandit', 'semgrep', 'zap', 'openvas')", name="ck_scanner_report_source"),
        CheckConstraint("origin IN ('generated', 'imported', 'legacy')", name="ck_scanner_report_origin"),
    )

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    scanner = Column(String(16), nullable=False)
    origin = Column(String(16), nullable=False)
    input_sha256 = Column(String(64), nullable=True)
    received_count = Column(Integer, nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        ForeignKeyConstraint(
            ("scanner_report_id", "scan_id"), ("scanner_reports.id", "scanner_reports.scan_id"),
            name="fk_vulnerabilities_scanner_report",
        ),
    )

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    scanner_report_id = Column(String, nullable=True, index=True)

    vuln_type = Column(Text, nullable=False)
    scanner_title = Column(Text)
    scanner_rule_id = Column(Text)
    scanner_result_id = Column(Text)
    scanner_severity_score = Column(Float)
    category = Column(Text)
    classification_method = Column(Text)
    imported_from = Column(Text)
    severity = Column(String(20), nullable=False)     # Critical, High, Medium, Low
    cvss_score = Column(Float, nullable=True)
    cwe_id = Column(String(50), nullable=True)        # CWE-89, CWE-79 и т.п.

    description = Column(Text)
    affected_file = Column(String(500))
    line_number = Column(Integer, nullable=True)
    source = Column(String(50))                       # SAST, DAST, ML
    confidence_score = Column(Float, default=1.0)
    remediation = Column(Text)
    risk_score = Column(Float, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relations
    scan = relationship("Scan", back_populates="vulnerabilities")
    bandit_detail = relationship("BanditFindingDetail", uselist=False, cascade="all, delete-orphan")
    semgrep_detail = relationship("SemgrepFindingDetail", uselist=False, cascade="all, delete-orphan")
    zap_detail = relationship("ZapFindingDetail", uselist=False, cascade="all, delete-orphan")
    openvas_detail = relationship("OpenvasFindingDetail", uselist=False, cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Vulnerability {self.vuln_type}: {self.severity}>"


class BanditFindingDetail(Base):
    __tablename__ = "bandit_finding_details"

    finding_id = Column(String, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    file_path = Column(String(500))
    line_number = Column(Integer)
    confidence_score = Column(Float)


class SemgrepFindingDetail(Base):
    __tablename__ = "semgrep_finding_details"

    finding_id = Column(String, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    end_line = Column(Integer, nullable=False)
    start_column = Column(Integer, nullable=False)
    end_column = Column(Integer, nullable=False)
    cwe_ids = Column(JSON, nullable=True)


class ZapFindingDetail(Base):
    __tablename__ = "zap_finding_details"

    finding_id = Column(String, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    resource_url = Column(String(500))
    alert_ref = Column(Text)
    http_method = Column(String(20))
    parameter = Column(String(180))
    solution = Column(Text)


class OpenvasFindingDetail(Base):
    __tablename__ = "openvas_finding_details"

    finding_id = Column(String, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    host = Column(String(255))
    service = Column(String(100))
    port = Column(Integer)
    protocol = Column(String(20))
    severity_score = Column(Float)


class WazuhLog(Base):
    __tablename__ = "wazuh_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"), nullable=True)

    event_type = Column(String(100), nullable=False)  # scan_started, vulnerability_found и т.п.
    severity = Column(String(20))                     # critical, error, warning, informational
    message = Column(Text)
    event_data = Column(Text)                         # JSON

    timestamp = Column(DateTime, default=datetime.utcnow)

    # Relations
    scan = relationship("Scan", back_populates="wazuh_logs")

    def __repr__(self):
        return f"<WazuhLog {self.event_type}: {self.severity}>"


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    actor_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    target_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(50), nullable=False)
    outcome = Column(String(20), nullable=False, default="success")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)


class FindingLabel(Base):
    __tablename__ = "finding_review_labels"

    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    group_key = Column(String(64), primary_key=True)
    category = Column(String(120), nullable=False)
    training_text = Column(Text, nullable=False)


class FindingReviewModel(Base):
    __tablename__ = "finding_review_models"

    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    version = Column(Integer, nullable=False)
    snapshot = Column(JSON, nullable=False)
