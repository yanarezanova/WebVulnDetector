

from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Form, Depends, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware
import asyncio
from contextlib import suppress
import shutil
import uuid
from uuid import UUID
from datetime import datetime
from typing import Optional
from pathlib import Path
from config import REQUIRE_HTTPS
from database import SessionLocal, init_db
from security_semgrep import semgrep_executable
from models import Scan, ScannerReport, User, Vulnerability
from sqlalchemy import func
from sqlalchemy.orm import selectinload
from account_routes import router as account_router
from finding_review_routes import router as finding_review_router
from services.finding_review import effective_category, label_map
from services.finding_localization import finding_text
from services.ml_classifier import enrich_vulnerabilities_with_ml
from services.cve_service import enrich_with_cve
from services.greenbone_reports import read_greenbone
from services.analysis_orchestrator import run_analysis
from services.report_generator import build_scan_report
from services.project_upload import InvalidProject, ProjectTooLarge, save_project
from services.scan_heartbeat import monitor_scan_states, synchronize_scan_states
from services.upload_retention import purge_finished_uploads
from services.static_scanner import scanner_configured
from services.topic_suggestion import compare_bandit_topics, suggest_bandit_topic
from services.openvas_report_import import (
    MAX_OPENVAS_REPORT_BYTES, InvalidOpenvasReport, add_openvas_report, parse_openvas_report,
)
from services.zap_report_import import MAX_ZAP_REPORT_BYTES, InvalidZapReport, add_zap_report, parse_zap_report
from services.scan_access import (
    require_owned_scan, require_same_origin, require_scan_results,
)

from services.user_access import record_audit, require_user


# Инициализация
app = FastAPI(
    title="WebVulnDetector",
    description="Vulnerability Detection System",
    version="0.1.0",
    docs_url=None if REQUIRE_HTTPS else "/docs",
    redoc_url=None if REQUIRE_HTTPS else "/redoc",
    openapi_url=None if REQUIRE_HTTPS else "/openapi.json",
)

if REQUIRE_HTTPS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "backend"])

app.include_router(account_router)
app.include_router(finding_review_router)


@app.middleware("http")
async def protect_web_responses(request: Request, call_next):
    if REQUIRE_HTTPS and request.url.scheme != "https":
        response = Response(status_code=400)
    else:
        response = await call_next(request)
    if REQUIRE_HTTPS:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Создаём папки если нет
Path("reports").mkdir(exist_ok=True)
Path("uploads").mkdir(exist_ok=True)


# ═══════════════════════════════════════════════════════════════════
# HEALTH CHECK
# ═══════════════════════════════════════════════════════════════════

@app.get("/health")
async def health_check():
    """Проверка здоровья приложения"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "0.1.0",
        "active_zap_enabled": not REQUIRE_HTTPS,
    }

from wazuh_logger import wazuh_logger

# ═══════════════════════════════════════════════════════════════════
# SCANS API
# ═══════════════════════════════════════════════════════════════════

@app.post("/api/scans/start", dependencies=[Depends(require_same_origin)])
async def start_scan(
        user: User = Depends(require_user),
        project_name: str = Form(...),
        code_file: UploadFile = File(...),
        analyze_sast: bool = True,
        analyze_semgrep: bool = False,
        analyze_dast: bool = False,
        analyze_ml: bool = True,
        target_url: Optional[str] = Form(None),
        background_tasks: BackgroundTasks = BackgroundTasks()
):
    """Запуск нового сканирования."""
    if analyze_dast and REQUIRE_HTTPS:
        raise HTTPException(
            status_code=403,
            detail="В защищённом режиме можно импортировать готовый отчёт ZAP.",
        )
    if not (analyze_sast or analyze_semgrep or analyze_dast):
        raise HTTPException(status_code=422, detail="Выберите хотя бы один вид проверки.")
    if (analyze_sast or analyze_semgrep) and REQUIRE_HTTPS and not scanner_configured():
        raise HTTPException(503, "Изолированный анализатор доступен при запуске защищённого Compose.")
    if analyze_semgrep and not scanner_configured() and not shutil.which(semgrep_executable()):
        raise HTTPException(status_code=503, detail="Semgrep не установлен на сервере приложения.")
    if analyze_dast and not (target_url and target_url.strip()):
        raise HTTPException(status_code=422, detail="Для динамической проверки нужен адрес.")

    try:
        scan_id = str(uuid.uuid4())
        path = await run_in_threadpool(save_project, code_file.file, code_file.filename, code_file.size, scan_id)
        upload_path = str(path)

        db = SessionLocal()
        try:
            db_scan = Scan(
                id=scan_id,
                project_name=project_name,
                status="pending",
                heartbeat_at=datetime.utcnow(),
                file_path=upload_path,
                discard_upload=True,
                owner_user_id=user.id,
            )
            db.add(db_scan)
            db.flush()
            record_audit(db, "scan_started", user.id, scan_id=scan_id)
            db.commit()
        except Exception:
            db.rollback()
            shutil.rmtree(path.parent)
            raise
        finally:
            db.close()

        wazuh_logger.log_scan_started(scan_id, project_name)

        background_tasks.add_task(
            run_analysis, scan_id, target_url.strip() if analyze_dast else None,
            classify_findings=analyze_ml, analyze_bandit=analyze_sast, analyze_semgrep=analyze_semgrep,
        )

        return {
            "scan_id": scan_id,
            "status": "started",
            "message": "Analysis started successfully",
        }

    except ProjectTooLarge as e:
        raise HTTPException(status_code=413, detail=str(e)) from e
    except InvalidProject as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        wazuh_logger.log_scan_error("unknown", str(e))
        raise HTTPException(status_code=500, detail="Не удалось запустить проверку.") from e


@app.get("/api/scans/{scan_id}/status")
async def get_scan_status(scan_id: str, user: User = Depends(require_user)):
    """Получить статус сканирования из БД"""
    db = SessionLocal()
    try:
        scan = require_owned_scan(db, scan_id, user.id)
        return {
            "id": scan.id,
            "project_name": scan.project_name,
            "status": scan.status,
            "uploaded_at": scan.uploaded_at,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
            "file_path": scan.file_path,
            "greenbone": _linked_greenbone_status(scan),
        }
    finally:
        db.close()



@app.get("/api/scans/{scan_id}/vulnerabilities")
async def get_vulnerabilities(scan_id: str, user: User = Depends(require_user)):
    """Получить найденные уязвимости из БД"""
    db = SessionLocal()
    try:
        require_scan_results(db, scan_id, user.id)

        vulns = (
            db.query(Vulnerability)
            .options(selectinload(Vulnerability.zap_detail))
            .filter(Vulnerability.scan_id == scan_id)
            .order_by(Vulnerability.created_at.asc())
            .all()
        )

        labels = label_map(db, user.id)
        return [
            {
                "id": v.id,
                "scan_id": v.scan_id,
                "vuln_type": v.vuln_type,
                "scanner_title": v.scanner_title,
                "scanner_rule_id": v.scanner_rule_id,
                "scanner_result_id": v.scanner_result_id,
                "scanner_report_id": v.scanner_report_id,
                "scanner_severity_score": v.scanner_severity_score,
                "category": category,
                "classification_method": method,
                "imported_from": v.imported_from,
                "severity": v.severity,
                "description": v.description,
                "affected_file": v.affected_file,
                "line_number": v.line_number,
                "http_method": v.zap_detail.http_method if v.zap_detail else None,
                "parameter": v.zap_detail.parameter if v.zap_detail else None,
                "source": v.source,
                "confidence_score": v.confidence_score,
                "cwe_id": v.cwe_id,
                "cvss_score": v.cvss_score,
                "cvss_source": "legacy_unverified" if v.cvss_score is not None else None,
                "risk_score": v.risk_score,
                "remediation": v.remediation,
                **finding_text(v),
                "created_at": v.created_at,
            }
            for v in vulns
            for category, method in [effective_category(v, labels)]
        ]
    finally:
        db.close()


@app.get("/api/scans/{scan_id}/scanner-reports")
def list_scanner_reports(scan_id: str, user: User = Depends(require_user)):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
        counts = db.query(
            Vulnerability.scanner_report_id.label("report_id"), func.count(Vulnerability.id).label("total"),
        ).filter(Vulnerability.scan_id == scan_id).group_by(Vulnerability.scanner_report_id).subquery()
        rows = db.query(ScannerReport, counts.c.total).outerjoin(
            counts, counts.c.report_id == ScannerReport.id,
        ).filter(ScannerReport.scan_id == scan_id).order_by(ScannerReport.created_at, ScannerReport.id).all()
        return [{
            "id": report.id, "scanner": report.scanner, "origin": report.origin,
            "received_count": report.received_count, "finding_count": count or 0, "created_at": report.created_at,
        } for report, count in rows]


@app.get("/api/scans/{scan_id}/vulnerabilities/{finding_id}/topic-suggestion")
def get_topic_suggestion(
    scan_id: str, finding_id: str, compare: bool = False, user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
        finding = db.query(Vulnerability).filter_by(id=finding_id, scan_id=scan_id, source="SAST").one_or_none()
        if finding is None:
            raise HTTPException(status_code=404, detail="Замечание Bandit не найдено.")
        description = finding.description or ""
    if compare:
        return compare_bandit_topics(description)
    try:
        return suggest_bandit_topic(description)
    except (OSError, ValueError, KeyError) as error:
        raise HTTPException(status_code=503, detail="Экспериментальная модель сейчас недоступна.") from error


@app.get("/api/scans/")
async def list_scans(user: User = Depends(require_user)):
    """Возвращает задания учётной записи."""
    db = SessionLocal()
    try:
        scans = (db.query(Scan).filter_by(owner_user_id=user.id)
                 .order_by(Scan.uploaded_at.desc(), Scan.id.desc()).all())
        return [
            {
                "id": s.id,
                "project_name": s.project_name,
                "status": s.status,
                "uploaded_at": s.uploaded_at,
                "started_at": s.started_at,
                "finished_at": s.finished_at,
            }
            for s in scans
        ]
    finally:
        db.close()



# ═══════════════════════════════════════════════════════════════════
# STARTUP / SHUTDOWN
# ═══════════════════════════════════════════════════════════════════

@app.on_event("startup")
async def startup_event():
    init_db()
    await run_in_threadpool(synchronize_scan_states)
    await run_in_threadpool(purge_finished_uploads)
    app.state.scan_monitor = asyncio.create_task(monitor_scan_states())
    print("\n🚀 WebVulnDetector Backend Starting...")
    if not REQUIRE_HTTPS:
        print("📍 Docs: http://localhost:8000/docs")
        print("📍 ReDoc: http://localhost:8000/redoc")
    print()
    wazuh_logger.log_system_event(
        event_type="application_started",
        message="WebVulnDetector backend started",
        severity="info",
    )



@app.on_event("shutdown")
async def shutdown_event():
    app.state.scan_monitor.cancel()
    with suppress(asyncio.CancelledError):
        await app.state.scan_monitor
    print("\n🛑 WebVulnDetector Backend Stopping...\n")


# ═══════════════════════════════════════════════════════════════════
# RUN
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="127.0.0.1",
        port=8000,
        reload=True
    )


@app.post("/api/scans/{scan_id}/ml/enrich", dependencies=[Depends(require_same_origin)])
async def ml_enrich_scan(scan_id: str, user: User = Depends(require_user)):
    """Обновляет категории замечаний и внутренний приоритет."""
    db = SessionLocal()
    try:
        require_scan_results(db, scan_id, user.id)

        updated = enrich_vulnerabilities_with_ml(db, scan_id)
        return {"scan_id": scan_id, "updated": updated}
    finally:
        db.close()


@app.post("/api/scans/{scan_id}/cve/enrich", dependencies=[Depends(require_same_origin)])
async def cve_enrich_scan(scan_id: str, user: User = Depends(require_user)):
    """Добавляет рекомендации из локального справочника CWE."""
    db = SessionLocal()
    try:
        require_scan_results(db, scan_id, user.id)

        updated = enrich_with_cve(db, scan_id)
        return {"scan_id": scan_id, "updated": updated}
    finally:
        db.close()



@app.post("/api/scans/{scan_id}/zap-report", dependencies=[Depends(require_same_origin)])
def import_zap_report(
    scan_id: str, report_file: UploadFile = File(...), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    if report_file.size is not None and report_file.size > MAX_ZAP_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Размер JSON-отчёта не должен превышать 5 МиБ.")
    data = report_file.file.read(MAX_ZAP_REPORT_BYTES + 1)
    if len(data) > MAX_ZAP_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Размер JSON-отчёта не должен превышать 5 МиБ.")
    try:
        alerts = parse_zap_report(data)
    except InvalidZapReport as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    with SessionLocal.begin() as db:
        require_scan_results(db, scan_id, user.id, lock=True)
        result = add_zap_report(db, scan_id, alerts, data)
        record_audit(db, "zap_report_imported", user.id, scan_id=scan_id)
        return result


@app.post("/api/scans/{scan_id}/openvas-report", dependencies=[Depends(require_same_origin)])
def import_openvas_report(
    scan_id: str, report_file: UploadFile = File(...), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    if report_file.size is not None and report_file.size > MAX_OPENVAS_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Размер XML-отчёта не должен превышать 5 МиБ.")
    data = report_file.file.read(MAX_OPENVAS_REPORT_BYTES + 1)
    if len(data) > MAX_OPENVAS_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Размер XML-отчёта не должен превышать 5 МиБ.")
    return _store_openvas_report(scan_id, user.id, data, "openvas_report_imported")


@app.post("/api/scans/{scan_id}/openvas/reports", dependencies=[Depends(require_same_origin)])
def list_openvas_reports(
    scan_id: str, username: str = Form(""), password: str = Form(""), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    data = read_greenbone(username, password)
    return {"reports": data.get("reports", [])}


def _linked_greenbone_status(scan: Scan) -> dict | None:
    if scan.greenbone_task_id is None:
        return None
    return {
        "id": scan.greenbone_task_id, "name": scan.greenbone_task_name,
        "status": scan.greenbone_status,
        "report_received": bool(scan.greenbone_report_id and scan.greenbone_status == "Done"),
    }


@app.post("/api/scans/{scan_id}/openvas/tasks", dependencies=[Depends(require_same_origin)])
def list_openvas_tasks(
    scan_id: str, username: str = Form(""), password: str = Form(""), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    data = read_greenbone(username, password, list_tasks=True)
    return {"tasks": data.get("tasks", [])}


@app.post("/api/scans/{scan_id}/openvas/link-task", dependencies=[Depends(require_same_origin)])
def link_openvas_task(
    scan_id: str, username: str = Form(""), password: str = Form(""), task_id: str = Form(""),
    user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    try:
        task_id = str(UUID(task_id))
    except ValueError as error:
        raise HTTPException(422, "Выберите задание OpenVAS.") from error
    task = read_greenbone(username, password, task_id=task_id)
    with SessionLocal.begin() as db:
        scan = require_scan_results(db, scan_id, user.id, lock=True)
        if scan.greenbone_task_id != task_id:
            scan.greenbone_report_id = None
        scan.greenbone_task_id = task_id
        scan.greenbone_task_name = task["name"][:255]
        scan.greenbone_status = task["status"][:32]
        record_audit(db, "openvas_task_linked", user.id, scan_id=scan_id)
        info = _linked_greenbone_status(scan)
        info["report_received"] = bool(task.get("report_id") and task["report_id"] == scan.greenbone_report_id)
        return info


@app.post("/api/scans/{scan_id}/openvas/sync", dependencies=[Depends(require_same_origin)])
def sync_openvas_task(
    scan_id: str, username: str = Form(""), password: str = Form(""), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        scan = require_scan_results(db, scan_id, user.id)
        task_id = scan.greenbone_task_id
        report_id = scan.greenbone_report_id
    if not task_id:
        raise HTTPException(409, "Сначала привяжите задание OpenVAS.")
    task = read_greenbone(username, password, task_id=task_id, fetch_result=True, last_report_id=report_id)
    xml = task.get("xml")
    data = _openvas_xml_bytes(xml) if xml is not None else None
    findings = _parse_openvas(data) if data is not None else None
    with SessionLocal.begin() as db:
        scan = require_scan_results(db, scan_id, user.id, lock=True)
        if scan.greenbone_task_id != task_id:
            raise HTTPException(409, "Привязка OpenVAS изменилась. Возобновите отслеживание.")
        scan.greenbone_task_name = task["name"][:255]
        scan.greenbone_status = task["status"][:32]
        imported = None
        if data is not None and task.get("report_id") != scan.greenbone_report_id:
            imported = add_openvas_report(db, scan_id, findings, data)
            scan.greenbone_report_id = task["report_id"]
            record_audit(db, "openvas_report_received", user.id, scan_id=scan_id)
        info = _linked_greenbone_status(scan)
        info["report_received"] = bool(task.get("report_id") and task["report_id"] == scan.greenbone_report_id)
        return {"task": info, "imported": imported}


@app.post("/api/scans/{scan_id}/openvas/pull-report", dependencies=[Depends(require_same_origin)])
def pull_openvas_report(
    scan_id: str, username: str = Form(""), password: str = Form(""), report_id: str = Form(""),
    user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    try:
        report_id = str(UUID(report_id))
    except ValueError as error:
        raise HTTPException(422, "Выберите завершённый отчёт OpenVAS.") from error
    report = read_greenbone(username, password, report_id)
    data = _openvas_xml_bytes(report.get("xml"))
    return _store_openvas_report(scan_id, user.id, data, "openvas_report_received")


def _openvas_xml_bytes(xml):
    if not isinstance(xml, str):
        raise HTTPException(502, "Greenbone не вернул XML.")
    data = xml.encode("utf-8")
    if len(data) > MAX_OPENVAS_REPORT_BYTES:
        raise HTTPException(413, "Ответ Greenbone превышает предел в 5 МиБ.")
    return data


def _parse_openvas(data: bytes):
    try:
        findings = parse_openvas_report(data)
    except InvalidOpenvasReport as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    return findings


def _store_openvas_report(scan_id: str, user_id: str, data: bytes, action: str) -> dict[str, int]:
    findings = _parse_openvas(data)
    with SessionLocal.begin() as db:
        require_scan_results(db, scan_id, user_id, lock=True)
        result = add_openvas_report(db, scan_id, findings, data)
        record_audit(db, action, user_id, scan_id=scan_id)
        return result


@app.get("/api/scans/{scan_id}/report")
def download_report(
    scan_id: str, topic_finding_id: str | None = None, user: User = Depends(require_user),
):
    """Формирует PDF из результатов задания владельца."""
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
    try:
        report = build_scan_report(scan_id, topic_finding_id)
    except LookupError as error:
        raise HTTPException(status_code=404, detail="Scan not found") from error
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error

    with SessionLocal.begin() as db:
        record_audit(db, "report_downloaded", user.id, scan_id=scan_id)

    return Response(
        report,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="report_{scan_id}.pdf"'},
    )
