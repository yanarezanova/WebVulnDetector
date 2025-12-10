from typing import List, Dict, Any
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
                severity=a.get("risk", "Info").title(),
                description=a.get("description"),
                affected_file=a.get("url"),
                line_number=None,
                source="DAST",
                confidence_score=1.0,
            )
            db.add(vuln)
            created += 1
        db.commit()
    finally:
        db.close()
    return created
