# backend/security_dast.py

from typing import List, Dict, Any, Optional

from database import SessionLocal
from models import Vulnerability


def save_zap_alerts(scan_id: str, alerts: List[Dict[str, Any]]) -> int:
    """
    Сохраняет алерты OWASP ZAP в таблицу vulnerabilities.
    """
    db = SessionLocal()
    created = 0
    try:
        for a in alerts:
            vuln = Vulnerability(
                scan_id=scan_id,
                vuln_type=a.get("alert", "ZAP_ALERT"),
                severity=(a.get("risk") or "Info").title(),
                description=a.get("description"),
                affected_file=a.get("url"),
                line_number=None,
                source="DAST",
                confidence_score=1.0,
                cwe_id=_extract_cwe(a),
            )
            db.add(vuln)
            created += 1

        db.commit()
    finally:
        db.close()
    return created


def _extract_cwe(alert: Dict[str, Any]) -> Optional[str]:
    # ZAP часто кладёт CWE и в поле cweid, и в tags (CWE-xxx)
    cwe_id = alert.get("cweid")
    if cwe_id and cwe_id != "0":
        return f"CWE-{cwe_id}"
    tags = alert.get("tags") or {}
    for k in tags.keys():
        if k.startswith("CWE-"):
            return k
    return None
