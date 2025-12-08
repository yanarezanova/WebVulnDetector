import json
import subprocess
import tempfile
from pathlib import Path
from typing import List, Dict, Any

from models import Vulnerability
from database import SessionLocal


def run_bandit_on_path(target_path: Path) -> List[Dict[str, Any]]:
    """Запускает Bandit по папке и возвращает список найденных проблем."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = Path(tmp.name)

    cmd = [
        "bandit",
        "-r",
        str(target_path),
        "-f",
        "json",
        "-o",
        str(report_path),
        "--quiet",
    ]
    subprocess.run(cmd, check=False)

    if not report_path.exists():
        return []

    data = json.loads(report_path.read_text(encoding="utf-8"))
    return data.get("results", [])


def save_bandit_results(scan_id: str, issues: List[Dict[str, Any]]) -> int:
    """Сохраняет результаты Bandit в таблицу vulnerabilities."""
    db = SessionLocal()
    created = 0
    try:
        for item in issues:
            vuln = Vulnerability(
                scan_id=scan_id,
                vuln_type=item.get("test_id", "BANDIT"),
                severity=item.get("issue_severity", "LOW").title(),
                description=item.get("issue_text"),
                affected_file=item.get("filename"),
                line_number=item.get("line_number"),
                source="SAST",
                confidence_score={"LOW": 0.5, "MEDIUM": 0.75, "HIGH": 1.0}.get(
                    item.get("issue_confidence", "MEDIUM"), 0.75
                ),
            )
            db.add(vuln)
            created += 1
        db.commit()
    finally:
        db.close()
    return created
