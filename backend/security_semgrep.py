"""Scan a prepared project with the local Semgrep CE rules."""

from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import yaml

RULES_PATH = Path(__file__).resolve().parent / "semgrep_rules" / "python-web.yml"
LOCAL_RULES_PATH = RULES_PATH.parent / "local" / "python-community.yml"
PROJECT_RULES_PATH = RULES_PATH.parent / "project-context.yml"
SEVERITY = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low", "HIGH": "High",
            "MEDIUM": "Medium", "LOW": "Low", "CRITICAL": "Critical"}
CWE_PATTERN = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)


def semgrep_rules_path() -> Path:
    configured = os.environ.get("SEMGREP_RULES_PATH")
    if configured:
        return Path(configured).expanduser().resolve()
    return LOCAL_RULES_PATH if LOCAL_RULES_PATH.is_file() else RULES_PATH


@lru_cache(maxsize=4)
def _rule_messages(path: Path, modified_at_ns: int) -> dict[str, str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {rule["id"]: rule["message"] for rule in data["rules"]}


def normalize_cwes(value: str | list[str] | None) -> list[str]:
    parts = value if isinstance(value, list) else [value or ""]
    cwes = (f"CWE-{int(code)}" for part in parts if isinstance(part, str)
            for code in CWE_PATTERN.findall(part) if int(code) > 0)
    return list(dict.fromkeys(cwes))


def semgrep_executable() -> str:
    local = RULES_PATH.parent.parent.parent / "venv" / "semgrep" / "bin" / "semgrep"
    return os.environ.get("SEMGREP_EXECUTABLE") or (str(local) if local.is_file() else "semgrep")


def run_semgrep_on_path(target_path: Path) -> list[dict]:
    rules = semgrep_rules_path()
    rule_paths = tuple(dict.fromkeys((rules, PROJECT_RULES_PATH)))
    messages = {}
    configs = []
    for path in rule_paths:
        messages.update(_rule_messages(path, path.stat().st_mtime_ns))
        configs.extend(("--config", str(path)))
    target = target_path.resolve()
    root = target if target.is_dir() else target.parent
    scan_target = "." if target.is_dir() else "./" + target.name
    with TemporaryDirectory(prefix="semgrep-", dir=root.parent if target.is_dir() else root) as directory:
        output = Path(directory) / "results.json"
        command = [
            semgrep_executable(), "scan", *configs,
            "--metrics=off", "--disable-version-check", "--no-git-ignore", "--no-rewrite-rule-ids",
            "--json", "--output", str(output), "--quiet", "--jobs", "1",
            "--timeout", "5", "--timeout-threshold", "2", "--max-memory", "512",
            "--max-target-bytes", "50331648", "--", scan_target,
        ]
        try:
            subprocess.run(
                command, cwd=root, check=True, timeout=90,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError("Semgrep did not complete") from error
        if output.stat().st_size > 16 * 1024 * 1024:
            raise RuntimeError("Semgrep output exceeded the report limit")
        data = json.loads(output.read_text(encoding="utf-8"))
    results = data["results"]
    if data.get("errors") or len(results) > 10_000:
        raise RuntimeError("Semgrep analysis did not produce a complete report")
    for result in results:
        result["path"] = (root / result["path"]).resolve().relative_to(root).as_posix()
        # Semgrep may interpolate matched code into the output message.
        result["extra"]["message"] = messages[result["check_id"]]
    return results


def save_semgrep_results(scan_id: str, issues: list[dict]) -> int:
    from database import SessionLocal
    from models import SemgrepFindingDetail, Vulnerability
    from services.scanner_reports import register_report

    with SessionLocal.begin() as db:
        report = register_report(db, scan_id, "semgrep", len(issues))
        for item in issues:
            extra = item["extra"]
            start, end = item["start"], item["end"]
            rule_id = item["check_id"]
            metadata = extra.get("metadata", {})
            cwes = normalize_cwes(metadata.get("cwe"))
            observation = metadata.get("webvulndetector_observation") is True
            finding = Vulnerability(
                scan_id=scan_id,
                scanner_report_id=report.id,
                vuln_type=rule_id,
                scanner_title=rule_id.rsplit(".", 1)[-1],
                scanner_rule_id=rule_id,
                cwe_id=cwes[0] if cwes else None,
                severity="Info" if observation else SEVERITY.get(extra.get("severity"), "Info"),
                description=extra["message"],
                affected_file=item["path"],
                line_number=start["line"],
                source="Semgrep",
            )
            finding.semgrep_detail = SemgrepFindingDetail(
                end_line=end["line"], start_column=start["col"], end_column=end["col"], cwe_ids=cwes,
            )
            db.add(finding)
    return len(issues)
