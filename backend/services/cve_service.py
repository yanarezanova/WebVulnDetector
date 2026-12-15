# backend/services/cve_service.py

from typing import Dict, Any, List
from sqlalchemy.orm import Session
from models import Vulnerability

# Локальные рекомендации по типу слабости CWE.
CWE_GUIDANCE: Dict[str, Dict[str, Any]] = {
    "CWE-89": {
        "name": "SQL Injection",
        "description": "Improper neutralization of special elements used in an SQL command.",
        "remediation": (
            "Используйте параметризованные запросы (prepared statements), "
            "валидацию и экранирование входных данных, ORM, минимум привилегий "
            "для аккаунта БД."
        ),
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "description": "Improper neutralization of input during web page generation.",
        "remediation": (
            "Экранируйте вывод (output encoding), используйте CSP, "
            "валидацию и фильтрацию пользовательских данных, "
            "избегайте небезопасных конструктов вроде innerHTML."
        ),
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "description": "Cross-site request forgery (CSRF).",
        "remediation": (
            "Используйте CSRF‑токены, проверку Origin/Referer, SameSite‑cookies, "
            "двухфакторные действия для критичных операций."
        ),
    },
}


def enrich_with_cve(db: Session, scan_id: str) -> int:
    """Добавляет рекомендации по коду CWE из записи."""
    vulns: List[Vulnerability] = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.created_at.asc())
        .all()
    )

    updated = 0
    for v in vulns:
        if not v.cwe_id:
            continue

        data = CWE_GUIDANCE.get(v.cwe_id)
        if not data:
            continue

        # remediation, если пустой
        if not v.remediation and data.get("remediation"):
            v.remediation = data["remediation"]

        updated += 1

    db.commit()
    return updated
