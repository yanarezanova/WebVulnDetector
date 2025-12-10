# backend/services/analysis_orchestrator.py

from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session
from database import SessionLocal
from models import Scan
from security_sast import run_bandit_on_path, save_bandit_results
from security_dast import save_zap_alerts
from services.ml_classifier import enrich_vulnerabilities_with_ml
from services.cve_service import enrich_with_cve
from wazuh_logger import wazuh_logger
import httpx
from pathlib import Path
from zipfile import ZipFile
import os

ZAP_API_BASE = "http://zap:8080"

def _prepare_sast_target(scan: Scan) -> Path:
    """
    Возвращает путь, по которому нужно запускать Bandit для этого скана.
    - Если загружен .zip — распаковываем его в uploads/<scan_id>/ и сканируем директорию.
    - Если загружен одиночный .py — сканируем только этот файл.
    """
    file_path = Path(scan.file_path)

    # ZIP-проект
    if file_path.suffix.lower() == ".zip":
        extract_dir = Path("uploads") / scan.id
        extract_dir.mkdir(parents=True, exist_ok=True)
        with ZipFile(file_path, "r") as zf:
            zf.extractall(path=extract_dir)
        return extract_dir

    # Обычный одиночный файл (как сейчас dangerous_code2.py)
    return file_path

async def run_analysis(scan_id: str, target_url: Optional[str] = None):
    """
    Полный цикл анализа:
    1) SAST (Bandit)
    2) DAST (OWASP ZAP), если target_url указан
    3) ML-обогащение (категории, risk_score, CVSS)
    4) CVE-обогащение (remediation, CVSS из кэша)
    5) Обновление статуса скана и логирование в Wazuh.
    """
    db: Session = SessionLocal()
    try:
        scan: Scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            wazuh_logger.log_scan_error(scan_id, "Scan not found in DB")
            return

        # Обновляем статус -> running
        scan.status = "running"
        db.commit()

        wazuh_logger.log_system_event(
            event_type="analysis_started",
            message=f"Analysis started for scan {scan_id}",
            severity="info",
        )

        total_vulns = 0

        # 1. SAST (Bandit) — только код конкретного скана
        target_path = _prepare_sast_target(scan)
        issues = run_bandit_on_path(target_path)
        total_vulns += save_bandit_results(scan_id, issues)

        # 2. DAST (опционально)
        if target_url:
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    # Spider
                    spider_resp = await client.get(
                        f"{ZAP_API_BASE}/JSON/spider/action/scan/",
                        params={"url": target_url, "maxChildren": 10},
                    )
                    spider_resp.raise_for_status()
                    spider_id = spider_resp.json().get("scan")

                    # Active scan
                    ascan_resp = await client.get(
                        f"{ZAP_API_BASE}/JSON/ascan/action/scan/",
                        params={"url": target_url},
                    )
                    ascan_resp.raise_for_status()
                    ascan_id = ascan_resp.json().get("scan")

                    # Alerts
                    alerts_resp = await client.get(
                        f"{ZAP_API_BASE}/JSON/alert/view/alerts/",
                        params={"baseurl": target_url},
                    )
                    alerts_resp.raise_for_status()
                    alerts = alerts_resp.json().get("alerts", [])
                    total_vulns += save_zap_alerts(scan_id, alerts)

                    wazuh_logger.log_system_event(
                        event_type="dast_completed",
                        message=f"DAST completed for scan {scan_id}, "
                                f"spider_id={spider_id}, ascan_id={ascan_id}",
                        severity="info",
                    )
            except Exception as e:
                wazuh_logger.log_system_event(
                    event_type="dast_error",
                    message=f"DAST error for scan {scan_id}: {e}",
                    severity="error",
                )

        # 3. ML-обогащение
        updated_ml = enrich_vulnerabilities_with_ml(db, scan_id)

        # 4. CVE-обогащение
        updated_cve = enrich_with_cve(db, scan_id)

        # Обновляем статус -> completed
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "completed"
            db.commit()

        wazuh_logger.log_scan_completed(scan_id, total_vulns=total_vulns)
        wazuh_logger.log_system_event(
            event_type="analysis_completed",
            message=(
                f"Analysis completed for scan {scan_id}: "
                f"total_vulns={total_vulns}, "
                f"ml_updated={updated_ml}, cve_updated={updated_cve}"
            ),
            severity="info",
        )

    except Exception as e:
        # В случае ошибки помечаем скан как failed
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.status = "failed"
                db.commit()
        except Exception:
            pass

        wazuh_logger.log_scan_error(scan_id, str(e))
    finally:
        db.close()
