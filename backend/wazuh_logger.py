"""
Pseudo Wazuh SIEM Logger
Логирует события в консоль, БД и локальный файл.
"""

import os
from datetime import datetime
from typing import Dict, Any, Optional

from database import SessionLocal
from models import WazuhLog


class WazuhLogger:
    """Логгер событий сканирования"""

    def __init__(
        self,
        source: str = "WebVulnDetector",
        log_dir: str = "logs",
        log_file_name: str = "wazuh_events.log",
    ):
        self.source = source
        self.log_dir = log_dir
        self.log_file_name = log_file_name

        # Готовим директорию для логов
        os.makedirs(self.log_dir, exist_ok=True)
        self.log_file_path = os.path.join(self.log_dir, self.log_file_name)

    def _write_to_file(self, line: str) -> None:
        """Дополнительная запись события в локальный файл (одна строка)."""
        try:
            with open(self.log_file_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception as e:
            # Не роняем приложение из‑за проблем с файловым логированием
            print(f"[LOGGER FILE ERROR] {e}")

    def _save_log(
        self,
        event_type: str,
        severity: str,
        message: str,
        scan_id: Optional[str] = None,
        event_data: Optional[Dict[str, Any]] = None,
    ):
        """
        Сохранение события:
        - в консоль,
        - в локальный файл logs/wazuh_events.log,
        - в таблицу wazuh_logs в БД.
        """
        ts = datetime.utcnow().isoformat()

        # Строка для консоли / файла
        line = f"[{ts}] [{severity.upper()}] {event_type}: {message}"

        # Консоль
        print(line)

        # Файл
        self._write_to_file(line)

        # БД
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
            print(f"[LOGGER DB ERROR] {e}")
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
