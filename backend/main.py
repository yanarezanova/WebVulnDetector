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
        background_tasks: BackgroundTasks = BackgroundTasks()
):
    """Запуск нового сканирования"""

    try:
        # Генерируем ID
        scan_id = str(uuid.uuid4())
        wazuh_logger.log_scan_started(scan_id, project_name)

        # Сохраняем файл
        upload_path = f"uploads/{scan_id}_{code_file.filename}"
        with open(upload_path, "wb") as f:
            content = await code_file.read()
            f.write(content)

        # Создаём запись о сканировании
        scans_db[scan_id] = {
            "id": scan_id,
            "project_name": project_name,
            "status": "pending",
            "started_at": datetime.utcnow().isoformat(),
            "file_path": upload_path,
            "vulnerabilities": [],
            "analyze_sast": analyze_sast,
            "analyze_dast": analyze_dast,
            "analyze_ml": analyze_ml
        }

        print(f"✓ Scan {scan_id} created for project: {project_name}")

        return {
            "scan_id": scan_id,
            "status": "started",
            "message": "Analysis started successfully"
        }


    except Exception as e:

        wazuh_logger.log_scan_error("unknown", str(e))
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/scans/{scan_id}/status")
async def get_scan_status(scan_id: str):
    """Получить статус сканирования"""

    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    return scans_db[scan_id]


@app.get("/api/scans/{scan_id}/vulnerabilities")
async def get_vulnerabilities(scan_id: str):
    """Получить найденные уязвимости"""

    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    return scans_db[scan_id].get("vulnerabilities", [])


@app.get("/api/scans/")
async def list_scans():
    """Список всех сканов"""
    return list(scans_db.values())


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
