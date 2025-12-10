# backend/services/ml_classifier.py

from typing import List, Tuple
from sqlalchemy.orm import Session
from models import Vulnerability

# Базовые keywords по типам уязвимостей (можно расширять)
CATEGORY_KEYWORDS = {
    "SQL Injection": [
        "sql", "query", "select", "insert", "update", "delete",
        "union", "where", "or 1=1", "injection", "parameterized",
        "cursor", "execute", "exec", "nvarchar", "mysql", "postgresql"
    ],
    "XSS": [
        "xss", "script", "<script", "javascript:", "onerror",
        "onload", "alert(", "innerhtml", "document.cookie",
        "reflected xss", "stored xss", "dom xss"
    ],
    "CSRF": [
        "csrf", "cross-site request forgery", "anti-forgery",
        "csrf token", "xsrf", "origin check", "same-site"
    ],
    "Path Traversal": [
        "path traversal", "../", "..\\", "%2e%2e", "/etc/passwd",
        "file traversal", "directory traversal", "basename",
        "user-controlled path"
    ],
    "RCE": [
        "remote code execution", "rce", "os command", "command injection",
        "subprocess", "popen", "eval(", "exec(", "system(", "shell=True"
    ],
    "IDOR": [
        "idor", "insecure direct object reference", "object reference",
        "predictable id", "direct reference", "missing access control"
    ],
    "Auth/Access Control": [
        "authentication", "authorization", "access control",
        "broken access control", "privilege escalation",
        "role-based", "rbac", "jwt", "session fixation",
        "weak password", "no lockout", "missing auth"
    ],
    "Information Disclosure": [
        "information disclosure", "leak", "stack trace",
        "debug mode", "sensitive data exposure", "pii",
        "secret", "api key", "token in url", "error details"
    ],
}

CATEGORY_TO_CWE = {
    "SQL Injection": "CWE-89",        # SQL Injection [web:43][web:41]
    "XSS": "CWE-79",                  # Cross-Site Scripting [web:43][web:41]
    "CSRF": "CWE-352",                # Cross-Site Request Forgery [web:27][web:41]
    "Path Traversal": "CWE-22",       # Path Traversal / Directory Traversal [web:45][web:53]
    "RCE": "CWE-94",                  # Code Injection / Remote Code Execution (обобщённо) [web:42][web:41]
    "IDOR": "CWE-639",                # Insecure Direct Object Reference [web:44][web:50]
    "Auth/Access Control": "CWE-284", # Improper Access Control (общая категория) [web:42][web:49]
    "Information Disclosure": "CWE-200",  # Exposure of Sensitive Information [web:42][web:49]
}

DEFAULT_CATEGORY = "Other"


def _text_from_vuln(v: Vulnerability) -> str:
    """Формируем текст для анализа (тип + описание)."""
    parts: List[str] = []
    if v.vuln_type:
        parts.append(str(v.vuln_type))
    if v.description:
        parts.append(str(v.description))
    return " ".join(parts).lower()


def _classify_category(v: Vulnerability) -> str:
    """Эвристический классификатор по keywords."""
    text = _text_from_vuln(v)

    # Простой приоритет: сначала узкоспециализированные типы
    for category, keywords in CATEGORY_KEYWORDS.items():
        for kw in keywords:
            if kw in text:
                return category

    return DEFAULT_CATEGORY


def _severity_to_numeric(severity: str) -> float:
    """
    Перевод текстовой severity в числовой вес.
    Используется и для risk_score, и для базового CVSS.
    """
    if not severity:
        return 0.0
    s = severity.strip().lower()
    if s in ("critical",):
        return 10.0
    if s in ("high", "высокий"):
        return 8.0
    if s in ("medium", "средний"):
        return 5.0
    if s in ("low", "низкий"):
        return 2.0
    if s in ("info", "informational"):
        return 0.1
    return 0.0


def _compute_risk_score(v: Vulnerability) -> float:
    """
    Грубый risk_score:
    - базируется на severity,
    - учитывает источник (SAST/DAST),
    - масштабируется по confidence_score.
    """
    base = _severity_to_numeric(v.severity)

    # Небольшой буст для DAST (эксплойтабельно) и ML
    source = (v.source or "").upper()
    if source == "DAST":
        base *= 1.2
    elif source == "SAST":
        base *= 1.0
    elif source == "ML":
        base *= 0.9

    confidence = v.confidence_score or 1.0
    risk = base * confidence

    # Ограничим сверху 10.0
    return min(risk, 10.0)


def _ensure_cvss_score(v: Vulnerability) -> float:
    """
    Если cvss_score пустой, устанавливаем базовое значение
    по severity (по диапазонам CVSS v3.x).
    """
    if v.cvss_score is not None:
        return v.cvss_score

    sev_num = _severity_to_numeric(v.severity)
    if sev_num >= 9.0:      # Critical
        return 9.5
    if sev_num >= 7.0:      # High
        return 8.0
    if sev_num >= 4.0:      # Medium
        return 5.5
    if sev_num > 0.0:       # Low
        return 2.5
    return 0.0


def enrich_vulnerabilities_with_ml(db: Session, scan_id: str) -> int:
    """
    Обогащает уязвимости конкретного скана:
    - добавляет категорию к vuln_type (не теряя исходный test_id/alert),
    - считает/обновляет risk_score,
    - при необходимости заполняет cvss_score.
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
        category = _classify_category(v)

        # Не теряем исходный тип: "B104 -> SQL Injection"
        original_type = v.vuln_type or "VULN"
        if category != DEFAULT_CATEGORY and category not in original_type:
            v.vuln_type = f"{original_type} -> {category}"

        if not v.cwe_id:
            cwe = CATEGORY_TO_CWE.get(category)
            if cwe:
                v.cwe_id = cwe
        # CVSS
        v.cvss_score = _ensure_cvss_score(v)

        # Risk score
        v.risk_score = _compute_risk_score(v)

        updated += 1

    db.commit()
    return updated
