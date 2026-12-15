# backend/security_dast.py

from typing import List, Dict, Any, Optional

from database import SessionLocal
from models import Vulnerability, ZapFindingDetail
from services.scanner_reports import register_report


def zap_finding(scan_id: str, alert: dict) -> Vulnerability:
    title = alert.get("alert") or alert.get("name")
    rule_id = alert.get("alertRef") or alert.get("pluginId")
    finding = Vulnerability(
        scan_id=scan_id,
        vuln_type=title or "ZAP_ALERT",
        scanner_title=title,
        scanner_rule_id=str(rule_id) if rule_id is not None else None,
        severity=(alert.get("risk") or "Info").title(),
        description=alert.get("description"),
        remediation=_label(alert.get("solution"), 4000),
        affected_file=alert.get("url"),
        line_number=None,
        source="DAST",
        confidence_score=1.0,
        cwe_id=_extract_cwe(alert),
    )
    finding.zap_detail = ZapFindingDetail(
        resource_url=finding.affected_file, alert_ref=finding.scanner_rule_id,
        http_method=_label(alert.get("method"), 20), parameter=_label(alert.get("param"), 180),
        solution=finding.remediation,
    )
    return finding


def save_zap_alerts(scan_id: str, alerts: List[Dict[str, Any]]) -> int:
    """Сохраняет сообщения ZAP, полученные от анализатора."""
    with SessionLocal.begin() as db:
        report = register_report(db, scan_id, "zap", len(alerts))
        for alert in alerts:
            finding = zap_finding(scan_id, alert)
            finding.scanner_report_id = report.id
            db.add(finding)
    return len(alerts)


def _label(value, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    return value.replace("\x00", "").strip()[:limit] or None


def _extract_cwe(alert: Dict[str, Any]) -> Optional[str]:
    # ZAP часто кладёт CWE и в поле cweid, и в tags (CWE-xxx)
    cwe_id = str(alert.get("cweid") or "").strip()
    if cwe_id.isdecimal() and int(cwe_id) > 0:
        return f"CWE-{cwe_id}"
    tags = alert.get("tags") or {}
    for k in tags.keys():
        value = k.removeprefix("CWE-")
        if k.startswith("CWE-") and value.isdecimal() and int(value) > 0:
            return k
    return None
