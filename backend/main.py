"""
WebVulnDetector - Main FastAPI Application
День 1: Backend Infrastructure
"""

from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import os
import uuid
from datetime import datetime
from typing import Optional
from pathlib import Path
from security_sast import run_bandit_on_path, save_bandit_results
from database import SessionLocal
from models import Scan, Vulnerability
import httpx
from pydantic import BaseModel
from security_dast import save_zap_alerts
from services.ml_classifier import enrich_vulnerabilities_with_ml
from services.cve_service import enrich_with_cve
from services.analysis_orchestrator import run_analysis
from services.report_generator import build_scan_report
import os


class DastScanRequest(BaseModel):
    target_url: str

# Инициализация
app = FastAPI(
    title="WebVulnDetector",
    description="Vulnerability Detection System",
    version="0.1.0"
)

# CORS для фронтенда
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Временное хранилище (до БД)
scans_db = {}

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
        "version": "0.1.0"
    }

from wazuh_logger import wazuh_logger

# ═══════════════════════════════════════════════════════════════════
# SCANS API
# ═══════════════════════════════════════════════════════════════════

@app.post("/api/scans/start")
async def start_scan(
        project_name: str = Form(...),
        code_file: UploadFile = File(...),
        analyze_sast: bool = True,
        analyze_dast: bool = False,
        analyze_ml: bool = True,
        target_url: Optional[str] = Form(None),
        background_tasks: BackgroundTasks = BackgroundTasks()
):
    """Запуск нового сканирования"""

    try:
        scan_id = str(uuid.uuid4())


        upload_path = f"uploads/{scan_id}_{code_file.filename}"
        with open(upload_path, "wb") as f:
            content = await code_file.read()
            f.write(content)

        db = SessionLocal()
        try:
            db_scan = Scan(
                id=scan_id,
                project_name=project_name,
                status="pending",
                file_path=upload_path,
            )
            db.add(db_scan)
            db.commit()
        finally:
            db.close()

        wazuh_logger.log_scan_started(scan_id, project_name)

        scans_db[scan_id] = {
            "id": scan_id,
            "project_name": project_name,
            "status": "pending",
            "started_at": datetime.utcnow().isoformat(),
            "file_path": upload_path,
            "vulnerabilities": [],
            "analyze_sast": analyze_sast,
            "analyze_dast": analyze_dast,
            "analyze_ml": analyze_ml,
            "target_url": target_url,
        }

        # Запускаем асинхронный оркестратор в фоне
        if analyze_sast or analyze_dast or analyze_ml:
            background_tasks.add_task(run_analysis, scan_id, target_url if analyze_dast else None)

        return {
            "scan_id": scan_id,
            "status": "started",
            "message": "Analysis started successfully",
        }

    except Exception as e:
        wazuh_logger.log_scan_error("unknown", str(e))
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/scans/{scan_id}/status")
async def get_scan_status(scan_id: str):
    """Получить статус сканирования из БД"""
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {
            "id": scan.id,
            "project_name": scan.project_name,
            "status": scan.status,
            "uploaded_at": scan.uploaded_at,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
            "file_path": scan.file_path,
        }
    finally:
        db.close()



@app.get("/api/scans/{scan_id}/vulnerabilities")
async def get_vulnerabilities(scan_id: str):
    """Получить найденные уязвимости из БД"""
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.scan_id == scan_id)
            .order_by(Vulnerability.created_at.asc())
            .all()
        )

        return [
            {
                "id": v.id,
                "scan_id": v.scan_id,
                "vuln_type": v.vuln_type,
                "severity": v.severity,
                "description": v.description,
                "affected_file": v.affected_file,
                "line_number": v.line_number,
                "source": v.source,
                "confidence_score": v.confidence_score,
                "cwe_id": v.cwe_id,
                "cvss_score": v.cvss_score,
                "risk_score": v.risk_score,
                "remediation": v.remediation,
                "created_at": v.created_at,
            }
            for v in vulns
        ]
    finally:
        db.close()


@app.get("/api/scans/")
async def list_scans():
    """Список всех сканов из БД"""
    db = SessionLocal()
    try:
        scans = db.query(Scan).order_by(Scan.uploaded_at.desc()).all()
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
    print("\n🚀 WebVulnDetector Backend Starting...")
    print(f"📍 Docs: http://localhost:8000/docs")
    print(f"📍 ReDoc: http://localhost:8000/redoc")
    print()
    wazuh_logger.log_system_event(
        event_type="application_started",
        message="WebVulnDetector backend started",
        severity="info",
    )



@app.on_event("shutdown")
async def shutdown_event():
    print("\n🛑 WebVulnDetector Backend Stopping...\n")


# ═══════════════════════════════════════════════════════════════════
# RUN
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )


ZAP_API_BASE = "http://zap:8080"



@app.post("/api/dast/scan")
async def start_dast_scan(scan_id: str, target_url: str):
    """
    Запускает ZAP spider + active scan по URL и сохраняет алерты в БД.
    """
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            # spider + ожидание + active scan (как уже сделано)
            ...
            ascan_id = ascan_resp.json().get("scan")

            # Забираем алерты и сохраняем в БД
            alerts_resp = await client.get(
                f"{ZAP_API_BASE}/JSON/alert/view/alerts/",
                params={"baseurl": target_url},
            )
            alerts_resp.raise_for_status()
            alerts = alerts_resp.json().get("alerts", [])

            total_alerts = save_zap_alerts(scan_id, alerts)

            return {
                "scan_id": scan_id,
                "target_url": target_url,
                "spider_id": spider_id,
                "ascan_id": ascan_id,
                "saved_alerts": total_alerts,
                "message": "DAST scan started via ZAP and alerts saved",
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/dast/alerts")
async def get_dast_alerts(target_url: str):
    """
    Возвращает текущие алерты ZAP по указанному URL.
    target_url передаётся как query-параметр (?target_url=...).
    """
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{ZAP_API_BASE}/JSON/alert/view/alerts/",
                params={"baseurl": target_url},
            )
            resp.raise_for_status()
            return resp.json().get("alerts", [])
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/scans/{scan_id}/ml/enrich")
async def ml_enrich_scan(scan_id: str):
    """ML-обогащение уязвимостей (risk_score, категории, базовый CVSS)."""
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        updated = enrich_vulnerabilities_with_ml(db, scan_id)
        return {"scan_id": scan_id, "updated": updated}
    finally:
        db.close()


@app.post("/api/scans/{scan_id}/cve/enrich")
async def cve_enrich_scan(scan_id: str):
    """Обогащение уязвимостей из CVE/CWE-кэша (remediation, CVSS)."""
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        updated = enrich_with_cve(db, scan_id)
        return {"scan_id": scan_id, "updated": updated}
    finally:
        db.close()



@app.get("/api/scans/{scan_id}/report")
async def download_report(scan_id: str):
    """
    Генерация и скачивание PDF-отчёта по скану.
    Если файл ещё не создан, он будет сгенерирован.
    """
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
    finally:
        db.close()

    report_path = os.path.join("reports", f"report_{scan_id}.pdf")
    if not os.path.exists(report_path):
        report_path = build_scan_report(scan_id)

    if not os.path.exists(report_path):
        raise HTTPException(status_code=500, detail="Report generation failed")

    return FileResponse(
        report_path,
        media_type="application/pdf",
        filename=f"report_{scan_id}.pdf",
    )
