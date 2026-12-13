# backend/services/analysis_orchestrator.py

from datetime import datetime
import logging
from pathlib import Path
from typing import Optional

from anyio import CapacityLimiter
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from database import SessionLocal
from models import Scan, ScanStatus
from security_sast import run_bandit_on_path, save_bandit_results
from security_semgrep import run_semgrep_on_path, save_semgrep_results
from security_dast import save_zap_alerts
from services.ml_classifier import enrich_vulnerabilities_with_ml
from services.cve_service import enrich_with_cve
from services.project_upload import bandit_target
from services.scan_heartbeat import ACTIVE_STATES, active_scan_ids
from services.upload_retention import purge_finished_uploads
from wazuh_logger import wazuh_logger
import httpx
import asyncio
import time
from httpx import ConnectError, ReadTimeout

ZAP_API_BASE = "http://zap:8080"
DAST_DEADLINE_SECONDS = 120      # общий дедлайн на DAST ~3 минут
DAST_STATUS_POLL_INTERVAL = 5        # опрос статуса каждые 5 секунд
DAST_MAX_STATUS_CHECKS = 20          # максимум 20 опросов ascan/status
STATIC_ANALYSIS_LIMITER = CapacityLimiter(2)
logger = logging.getLogger(__name__)


def _scan_source(path: Path, analyze_bandit: bool, analyze_semgrep: bool) -> dict[str, list[dict]]:
    results = {}
    with bandit_target(path) as target_path:
        if analyze_bandit:
            try:
                issues = run_bandit_on_path(target_path)
                for issue in issues:
                    if issue.get("filename"):
                        filename = Path(issue["filename"])
                        issue["filename"] = (
                            str(filename.relative_to(target_path)) if target_path.is_dir() else filename.name
                        )
                results["bandit"] = issues
            except (OSError, ValueError, RuntimeError):
                logger.warning("Bandit did not complete", exc_info=True)
        if analyze_semgrep:
            try:
                results["semgrep"] = run_semgrep_on_path(target_path)
            except (OSError, ValueError, KeyError, RuntimeError):
                logger.warning("Semgrep did not complete", exc_info=True)
    return results


async def run_analysis(
    scan_id: str, target_url: Optional[str] = None, *, classify_findings: bool = True,
    analyze_bandit: bool = True, analyze_semgrep: bool = False,
):
    """
    Полный цикл анализа:
    1) SAST (Bandit и/или Semgrep)
    2) DAST (OWASP ZAP), если target_url указан
    3) Категоризация и расчёт внутреннего приоритета
    4) Рекомендации из локального справочника CWE
    5) Обновление статуса скана и логирование в Wazuh.
    """
    db: Session = SessionLocal()
    active_scan_ids.add(scan_id)
    try:
        # Ожидающие задания остаются pending, пока не освободится место для Bandit.
        async with STATIC_ANALYSIS_LIMITER:
            scan_rows = db.query(Scan).filter(Scan.id == scan_id)
            now = datetime.utcnow()
            claimed = scan_rows.filter(Scan.status == ScanStatus.PENDING).update(
                {Scan.status: ScanStatus.RUNNING, Scan.started_at: now, Scan.heartbeat_at: now},
                synchronize_session=False,
            )
            if not claimed:
                db.rollback()
                return
            source_path = Path(scan_rows.one().file_path)
            db.commit()
            wazuh_logger.log_system_event(
                event_type="analysis_started",
                message=f"Analysis started for scan {scan_id}",
                severity="info",
            )
            results = await run_in_threadpool(_scan_source, source_path, analyze_bandit, analyze_semgrep)
            if (analyze_bandit or analyze_semgrep) and not results and not target_url:
                raise RuntimeError("The selected static analysis tools did not complete")

        if not db.query(Scan.id).filter_by(id=scan_id, status=ScanStatus.RUNNING).first():
            return
        db.commit()
        total_vulns = 0
        if "bandit" in results:
            total_vulns += save_bandit_results(scan_id, results["bandit"])
        if "semgrep" in results:
            total_vulns += save_semgrep_results(scan_id, results["semgrep"])
        partial_result = len(results) < int(analyze_bandit) + int(analyze_semgrep)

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

                    partial_result = partial_result or dast_timeout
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
                partial_result = True
                wazuh_logger.log_system_event(
                    event_type="dast_zap_unreachable",
                    message=f"DAST error for scan {scan_id}: {e}",
                    severity="error",
                )
            except Exception as e:
                partial_result = True
                wazuh_logger.log_system_event(
                    event_type="dast_error",
                    message=f"DAST error for scan {scan_id}: {e}",
                    severity="error",
                )

        # 3. Приоритет и, при выборе пользователя, категория.
        processed = enrich_vulnerabilities_with_ml(db, scan_id, classify_findings=classify_findings)

        # 4. Рекомендации по CWE.
        updated_cve = enrich_with_cve(db, scan_id)

        final_status = ScanStatus.PARTIAL if partial_result else ScanStatus.COMPLETED
        finished = db.query(Scan).filter_by(id=scan_id, status=ScanStatus.RUNNING).update(
            {Scan.status: final_status, Scan.finished_at: datetime.utcnow()}, synchronize_session=False,
        )
        db.commit()
        if not finished:
            return

        if not partial_result:
            wazuh_logger.log_scan_completed(scan_id, total_vulns=total_vulns)
        wazuh_logger.log_system_event(
            event_type="analysis_partial" if partial_result else "analysis_completed",
            message=(
                f"Analysis finished for scan {scan_id}: "
                f"total_vulns={total_vulns}, "
                f"findings_processed={processed}, classification_enabled={classify_findings}, cwe_guidance={updated_cve}"
            ),
            severity="info",
        )

    except asyncio.CancelledError:
        db.rollback()
        db.query(Scan).filter(Scan.id == scan_id, Scan.status.in_(ACTIVE_STATES)).update(
            {Scan.status: ScanStatus.INTERRUPTED, Scan.finished_at: datetime.utcnow()},
            synchronize_session=False,
        )
        db.commit()
        raise
    except Exception as e:
        db.rollback()
        try:
            db.query(Scan).filter(Scan.id == scan_id, Scan.status.in_(ACTIVE_STATES)).update(
                {Scan.status: ScanStatus.FAILED, Scan.finished_at: datetime.utcnow()},
                synchronize_session=False,
            )
            db.commit()
        except Exception:
            db.rollback()
        wazuh_logger.log_scan_error(scan_id, str(e))
    finally:
        active_scan_ids.discard(scan_id)
        db.close()
        try:
            await run_in_threadpool(purge_finished_uploads, scan_id)
        except SQLAlchemyError:
            logger.exception("Could not record upload cleanup for scan %s", scan_id)
