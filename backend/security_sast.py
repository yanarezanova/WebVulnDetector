import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Dict, Any

# backend/security_sast.py
def run_bandit_on_path(target_path: Path) -> List[Dict[str, Any]]:
    """Запускает Bandit по папке или одному файлу и возвращает список найденных проблем."""
    with tempfile.TemporaryDirectory(prefix="bandit-", dir=target_path.parent) as temp_dir:
        report_path = Path(temp_dir) / "results.json"
        cmd = [sys.executable, "-m", "bandit", "-f", "json", "-o", str(report_path), "--quiet"]
        if target_path.is_dir():
            cmd.append("-r")
        cmd.append(str(target_path))

        result = subprocess.run(cmd, check=False, timeout=45)
        # Bandit returns 1 for findings, including a successful scan.
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Bandit exited with status {result.returncode}")
        if report_path.stat().st_size > 16 * 1024 * 1024:
            raise RuntimeError("Bandit output exceeded the report limit")
        data = json.loads(report_path.read_text(encoding="utf-8"))
        if data.get("errors"):
            raise RuntimeError("Bandit could not analyze one or more inputs")
        return data["results"]


def save_bandit_results(scan_id: str, issues: List[Dict[str, Any]]) -> int:
    """Сохраняет результаты Bandit в таблицу vulnerabilities."""
    from database import SessionLocal
    from models import BanditFindingDetail, Vulnerability
    from services.scanner_reports import register_report

    db = SessionLocal()
    created = 0
    try:
        report = register_report(db, scan_id, "bandit", len(issues))
        for item in issues:
            rule_id = item.get("test_id")
            cwe_id = str((item.get("issue_cwe") or {}).get("id") or "").strip()
            # Bandit includes the source literal in these password warnings.
            description = item.get("issue_text")
            if rule_id in {"B105", "B106", "B107"}:
                description = "Possible hardcoded password: [redacted]"
            vuln = Vulnerability(
                scan_id=scan_id,
                scanner_report_id=report.id,
                vuln_type=rule_id or "BANDIT",
                scanner_title=item.get("test_name"),
                scanner_rule_id=rule_id,
                cwe_id=f"CWE-{cwe_id}" if cwe_id.isdecimal() and int(cwe_id) > 0 else None,
                severity=item.get("issue_severity", "LOW").title(),
                description=description,
                affected_file=item.get("filename"),
                line_number=item.get("line_number"),
                source="SAST",
                confidence_score={"LOW": 0.5, "MEDIUM": 0.75, "HIGH": 1.0}.get(
                    item.get("issue_confidence", "MEDIUM"), 0.75
                ),
            )
            vuln.bandit_detail = BanditFindingDetail(
                file_path=vuln.affected_file, line_number=vuln.line_number, confidence_score=vuln.confidence_score,
            )
            db.add(vuln)
            created += 1
        db.commit()
    finally:
        db.close()
    return created
