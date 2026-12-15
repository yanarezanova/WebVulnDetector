# backend/services/ml_classifier.py

from typing import List
from sqlalchemy.orm import Session
from models import Vulnerability
from services.openvas_report_import import OPENVAS_REPORT_ORIGIN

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

# Уточнения для правил Bandit из пилотной выборки. Категория описывает
# предмет предупреждения, а исходный CWE остаётся в отдельном поле.
BANDIT_RULE_CATEGORIES = {
    "B101": "Use of assert",
    "B104": "Network binding configuration",
    "B105": "Possible hardcoded credential",
    "B106": "Possible hardcoded credential",
    "B107": "Possible hardcoded credential",
    "B108": "Temporary path in source",
    "B110": "Exception handling",
    "B112": "Exception handling",
    "B113": "Network request without timeout",
    "B306": "Temporary file creation",
    "B308": "HTML escaping bypass",
    "B311": "Non-cryptographic random generator",
    "B314": "XML parsing",
    "B318": "XML parsing",
    "B319": "XML parsing",
    "B320": "XML parsing",
    "B404": "Process module import",
    "B405": "XML library import",
    "B406": "XML library import",
    "B407": "XML library import",
    "B408": "XML library import",
    "B409": "XML library import",
    "B410": "XML library import",
    "B411": "XML parsing",
    "B603": "External process arguments",
    "B613": "Bidirectional control characters",
    "B701": "Template autoescaping",
    "B703": "HTML escaping bypass",
}

# Опубликованные идентификаторы пассивных предупреждений ZAP.
ZAP_RULE_CATEGORIES = {
    "3": "Session token in URL",
    "10010": "Cookie protection",
    "10017": "External script dependency",
    "10011": "Cookie protection",
    "10015": "Response cache policy",
    "10054": "Cookie protection",
    "10055": "Content Security Policy",
    "10020-1": "Protective HTTP headers",
    "10021": "Protective HTTP headers",
    "10035-1": "Protective HTTP headers",
    "10038": "Content Security Policy",
    "10023": "Technical information disclosure",
    "10036-2": "Technical information disclosure",
    "10037": "Technical information disclosure",
    "10098": "Cross-origin resource sharing",
    "10109": "Application characteristics",
}

SCANNER_RULES = {
    "SAST": ("bandit_rule", BANDIT_RULE_CATEGORIES),
    "DAST": ("zap_rule", ZAP_RULE_CATEGORIES),
}

CWE_CATEGORIES = {
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "XSS",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-200": "Information Disclosure",
    "CWE-284": "Auth/Access Control",
    "CWE-327": "Weak Cryptography",
    "CWE-352": "CSRF",
    "CWE-502": "Unsafe Deserialization",
    "CWE-639": "IDOR",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-1021": "Clickjacking Protection",
}


def _text_from_vuln(v: Vulnerability) -> str:
    """Формируем текст для анализа (тип + описание)."""
    parts: List[str] = []
    if v.scanner_title:
        parts.append(v.scanner_title)
    if v.description:
        parts.append(str(v.description))
    return " ".join(parts).lower()


def _classify_category(v: Vulnerability) -> str | None:
    """Эвристический классификатор по keywords."""
    text = _text_from_vuln(v)

    # Простой приоритет: сначала узкоспециализированные типы
    for category, keywords in CATEGORY_KEYWORDS.items():
        for kw in keywords:
            if kw in text:
                return category

    return None


def _severity_to_numeric(severity: str) -> float:
    """
    Перевод текстовой severity в числовой вес.
    Используется для внутреннего приоритета.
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

    confidence = v.confidence_score if v.confidence_score is not None else 1.0
    risk = base * confidence

    # Ограничим сверху 10.0
    return min(risk, 10.0)


def summarize_finding(v: Vulnerability, *, classify_findings: bool = True) -> None:
    """Добавляет категорию по справочнику и внутренний приоритет."""
    # Старые записи могли содержать уже изменённый тип и вывод CWE.
    if not classify_findings:
        if not v.classification_method:
            v.classification_method = "disabled"
    elif v.source == "Semgrep" and (v.scanner_rule_id or "").startswith("python.webvulndetector.context."):
        v.classification_method = "review_required"
    elif v.scanner_title or v.scanner_rule_id:
        rule_method, rules = SCANNER_RULES.get(v.source, (None, {}))
        rule_id = v.scanner_rule_id
        rule_category = rules.get(rule_id)
        if rule_category is None and rule_method == "zap_rule" and rule_id:
            # ZAP alert references can add a subtype to the plugin ID.
            rule_category = rules.get(rule_id.partition("-")[0])
        if rule_category:
            v.category, method = rule_category, rule_method
        elif v.cwe_id:
            v.category, method = CWE_CATEGORIES.get(v.cwe_id), "scanner_cwe"
        else:
            v.category, method = _classify_category(v), "keywords"
        v.classification_method = method if v.category else "review_required"

    v.risk_score = _compute_risk_score(v)


def enrich_vulnerabilities_with_ml(db: Session, scan_id: str, *, classify_findings: bool = True) -> int:
    """Сохраняет категорию и оценки отдельно от сообщения анализатора."""
    vulns: List[Vulnerability] = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.created_at.asc())
        .all()
    )

    updated = 0
    for v in vulns:
        if v.imported_from == OPENVAS_REPORT_ORIGIN:
            continue
        summarize_finding(v, classify_findings=classify_findings)
        updated += 1

    db.commit()
    return updated
