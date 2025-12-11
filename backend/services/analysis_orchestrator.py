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
import httpx
import asyncio
import time
from httpx import ConnectError, ReadTimeout

ZAP_API_BASE = "http://zap:8080"
DAST_DEADLINE_SECONDS = 120      # общий дедлайн на DAST ~3 минут
DAST_STATUS_POLL_INTERVAL = 5        # опрос статуса каждые 5 секунд
DAST_MAX_STATUS_CHECKS = 20          # максимум 20 опросов ascan/status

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
        # 2. DAST (опционально)
        # внутри run_analysis, в блоке "if target_url:"

        if target_url:
            dast_timeout = False
            dast_start_ts = time.time()

            try:
                timeout = httpx.Timeout(connect=3.0, read=20.0, write=10.0, pool=20.0)
                async with httpx.AsyncClient(timeout=timeout) as client:
                    # 2.0 Полностью отключаем все сканеры и включаем только лёгкие (SQLi + XSS)
                    try:
                        # Выключить все активные правила
                        await client.get(
                            f"{ZAP_API_BASE}/JSON/ascan/action/disableAllScanners/",
                        )

                        # Включить только нужные ID:
                        # 40018 — SQL Injection (generic) [web:49][web:58]
                        # 40012 — Reflected XSS [web:50][web:58]
                        light_scanners = "40018,40012"
                        await client.get(
                            f"{ZAP_API_BASE}/JSON/ascan/action/enableScanners/",
                            params={"ids": light_scanners},
                        )
                    except Exception as e:
                        wazuh_logger.log_system_event(
                            event_type="dast_config_warning",
                            message=f"ZAP scanner tuning failed: {e}",
                            severity="warning",
                        )

                    # 2.1 Spider (тоже под общим дедлайном)
                    spider_resp = await client.get(
                        f"{ZAP_API_BASE}/JSON/spider/action/scan/",
                        params={"url": target_url, "maxChildren": 10},
                    )
                    spider_resp.raise_for_status()
                    spider_id = spider_resp.json().get("scan")

                    while True:
                        if time.time() - dast_start_ts > DAST_DEADLINE_SECONDS:
                            dast_timeout = True
                            wazuh_logger.log_system_event(
                                event_type="dast_timeout",
                                message=f"DAST spider deadline reached for scan {scan_id}",
                                severity="warning",
                            )
                            break

                        status_resp = await client.get(
                            f"{ZAP_API_BASE}/JSON/spider/view/status/",
                            params={"scanId": spider_id},
                        )
                        status_resp.raise_for_status()
                        status = int(status_resp.json().get("status", "0"))
                        if status >= 100:
                            break
                        await asyncio.sleep(DAST_STATUS_POLL_INTERVAL)

                    # 2.2 Active scan – очень короткий
                    if not dast_timeout:
                        ascan_resp = await client.get(
                            f"{ZAP_API_BASE}/JSON/ascan/action/scan/",
                            params={
                                "url": target_url,
                                "recurse": True,
                                "inScopeOnly": False,
                                "maxDuration": 2,  # примерно до 2 минут максимум
                            },
                        )
                        ascan_resp.raise_for_status()
                        ascan_id = ascan_resp.json().get("scan")

                        checks = 0
                        while True:
                            if time.time() - dast_start_ts > DAST_DEADLINE_SECONDS:
                                dast_timeout = True
                                # Пытаемся аккуратно остановить скан
                                try:
                                    await client.get(
                                        f"{ZAP_API_BASE}/JSON/ascan/action/stop/",
                                        params={"scanId": ascan_id},
                                    )
                                except Exception:
                                    pass

                                wazuh_logger.log_system_event(
                                    event_type="dast_timeout",
                                    message=(
                                        f"DAST ascan deadline reached for scan {scan_id}, "
                                        f"scanId={ascan_id}"
                                    ),
                                    severity="warning",
                                )
                                break

                            ascan_status_resp = await client.get(
                                f"{ZAP_API_BASE}/JSON/ascan/view/status/",
                                params={"scanId": ascan_id},
                            )
                            ascan_status_resp.raise_for_status()
                            status = int(ascan_status_resp.json().get("status", "0"))
                            if status >= 100:
                                break

                            checks += 1
                            if checks >= DAST_MAX_STATUS_CHECKS:
                                dast_timeout = True
                                try:
                                    await client.get(
                                        f"{ZAP_API_BASE}/JSON/ascan/action/stop/",
                                        params={"scanId": ascan_id},
                                    )
                                except Exception:
                                    pass
                                wazuh_logger.log_system_event(
                                    event_type="dast_timeout",
                                    message=(
                                        f"DAST ascan max_checks reached for scan {scan_id}, "
                                        f"scanId={ascan_id}, last_status={status}"
                                    ),
                                    severity="warning",
                                )
                                break

                            await asyncio.sleep(DAST_STATUS_POLL_INTERVAL)

                    # 2.3 Забираем алерты (они будут и от пассивного скана)
                    alerts_resp = await client.get(
                        f"{ZAP_API_BASE}/JSON/alert/view/alerts/",
                        params={"baseurl": target_url},
                    )
                    alerts_resp.raise_for_status()
                    all_alerts = alerts_resp.json().get("alerts", [])

                    alerts = [
                        a for a in all_alerts
                        if (a.get("url") or "").startswith(target_url)
                    ]
                    saved = save_zap_alerts(scan_id, alerts)
                    total_vulns += saved

                    wazuh_logger.log_system_event(
                        event_type="dast_completed" if not dast_timeout else "dast_partial",
                        message=(
                            f"DAST finished for scan {scan_id}, "
                            f"alerts_total={len(all_alerts)}, alerts_saved={saved}, "
                            f"timeout={dast_timeout}"
                        ),
                        severity="info" if not dast_timeout else "warning",
                    )

            except (ConnectError, ReadTimeout) as e:
                wazuh_logger.log_system_event(
                    event_type="dast_zap_unreachable",
                    message=f"DAST error for scan {scan_id}: {e}",
                    severity="error",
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
