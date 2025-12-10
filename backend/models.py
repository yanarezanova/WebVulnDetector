"""Database models using SQLAlchemy"""
from sqlalchemy import Column, String, DateTime, Integer, Float, Enum, ForeignKey, Text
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
    FAILED = "failed"


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_name = Column(String(255), nullable=False)
    status = Column(String, default=ScanStatus.PENDING)
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime)
    finished_at = Column(DateTime, nullable=True)
    file_path = Column(String(500))

    # Relations
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )
    wazuh_logs = relationship(
        "WazuhLog", back_populates="scan", cascade="all, delete-orphan"
    )

    def __repr__(self):
        return f"<Scan {self.id}: {self.project_name}>"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)

    vuln_type = Column(String(100), nullable=False)   # SQL_INJECTION, XSS и т.п.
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

    def __repr__(self):
        return f"<Vulnerability {self.vuln_type}: {self.severity}>"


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
