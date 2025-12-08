"""
Pseudo Wazuh SIEM Logger
Пока что логирует события в консоль, позже заменим на отправку в Wazuh.
"""

from datetime import datetime
from typing import Dict, Any, Optional
from database import SessionLocal
from models import WazuhLog


class WazuhLogger:
    """Логгер событий сканирования"""

    def __init__(self, source: str = "WebVulnDetector"):
        self.source = source

    def _save_log(
        self,
        event_type: str,
        severity: str,
        message: str,
        scan_id: Optional[str] = None,
        event_data: Optional[Dict[str, Any]] = None,
    ):
        """Сохранение события в БД + вывод в консоль"""
        ts = datetime.utcnow().isoformat()
        print(f"[{ts}] [{severity.upper()}] {event_type}: {message}")

        db = SessionLocal()
        try:
            log = WazuhLog(
                scan_id=scan_id,
                event_type=event_type,
                severity=severity,
                message=message,
                event_data=str(event_data) if event_data else None,
            )
            db.add(log)
            db.commit()
        except Exception as e:
            print(f"[LOGGER ERROR] {e}")
            db.rollback()
        finally:
            db.close()

    def log_system_event(self, event_type: str, message: str, severity: str = "info"):
        self._save_log(event_type, severity, message)

    def log_scan_started(self, scan_id: str, project_name: str):
        self._save_log(
            "scan_started",
            "info",
            f"Scan {scan_id} for project {project_name} started",
            scan_id=scan_id,
            event_data={"project_name": project_name},
        )

    def log_scan_completed(self, scan_id: str, total_vulns: int):
        self._save_log(
            "scan_completed",
            "info",
            f"Scan {scan_id} completed with {total_vulns} vulns",
            scan_id=scan_id,
            event_data={"total_vulnerabilities": total_vulns},
        )

    def log_scan_error(self, scan_id: str, error_message: str):
        self._save_log(
            "scan_error",
            "error",
            f"Scan {scan_id} failed: {error_message}",
            scan_id=scan_id,
        )


wazuh_logger = WazuhLogger()
