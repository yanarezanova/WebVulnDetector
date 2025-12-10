# backend/services/cve_service.py

from typing import Dict, Any, List
from sqlalchemy.orm import Session
from models import Vulnerability

# Простейший кэш по CWE (можно расширить под курсовую)
CVE_CACHE: Dict[str, Dict[str, Any]] = {
    "CWE-89": {
        "name": "SQL Injection",
        "description": "Improper neutralization of special elements used in an SQL command.",
        "remediation": (
            "Используйте параметризованные запросы (prepared statements), "
            "валидацию и экранирование входных данных, ORM, минимум привилегий "
            "для аккаунта БД."
        ),
        "cvss": 9.0,
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "description": "Improper neutralization of input during web page generation.",
        "remediation": (
            "Экранируйте вывод (output encoding), используйте CSP, "
            "валидацию и фильтрацию пользовательских данных, "
            "избегайте небезопасных конструктов вроде innerHTML."
        ),
        "cvss": 7.5,
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "description": "Cross-site request forgery (CSRF).",
        "remediation": (
            "Используйте CSRF‑токены, проверку Origin/Referer, SameSite‑cookies, "
            "двухфакторные действия для критичных операций."
        ),
        "cvss": 7.0,
    },
}


def enrich_with_cve(db: Session, scan_id: str) -> int:
    """
    Обогащает уязвимости по cwe_id на основе CVE_CACHE:
    - заполняет remediation, если пусто,
    - при необходимости уточняет cvss_score.
    Возвращает количество обновлённых записей.
    """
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

        data = CVE_CACHE.get(v.cwe_id)
        if not data:
            continue

        # remediation, если пустой
        if not v.remediation and data.get("remediation"):
            v.remediation = data["remediation"]

        # cvss_score — берём из базы, если в БД 0 или None
        cache_cvss = data.get("cvss")
        if cache_cvss is not None:
            if v.cvss_score is None or v.cvss_score == 0.0:
                v.cvss_score = float(cache_cvss)

        updated += 1

    db.commit()
    return updated
