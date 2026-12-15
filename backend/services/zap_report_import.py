"""Convert saved ZAP Traditional JSON findings into the local report format."""

from html.parser import HTMLParser
import json
from urllib.parse import urlsplit

from sqlalchemy.orm import Session, selectinload

from models import Vulnerability
from security_dast import zap_finding
from services.ml_classifier import summarize_finding
from services.scanner_reports import register_report

MAX_ZAP_REPORT_BYTES = 5 * 1024 * 1024
MAX_LOCATIONS = 2000
ZAP_REPORT_ORIGIN = "zap_report"
RISK_LEVELS = {"0": "Info", "1": "Low", "2": "Medium", "3": "High"}


class InvalidZapReport(ValueError):
    """The upload has an unsupported report structure."""


class DescriptionText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value[:limit].replace("\x00", "").encode("utf-8", "replace").decode("utf-8").strip()



def _report_text(value, input_limit, output_limit):
    parser = DescriptionText()
    parser.feed(_text(value, input_limit))
    parser.close()
    return _text(" ".join(" ".join(parser.parts).split()), output_limit)


def _resource_label(value) -> str | None:
    """Keep scheme, host and path as a label, dropping credentials, query and fragment."""
    try:
        uri = urlsplit(_text(value, 3000))
        host = uri.hostname
        if uri.scheme not in {"http", "https"} or not host:
            return None
        if ":" in host:
            host = f"[{host}]"
        if uri.port is not None:
            host += f":{uri.port}"
        return f"{uri.scheme}://{host}{uri.path or '/'}"[:500]
    except ValueError:
        return None


def _records(value, field: str) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(entry, dict) for entry in value):
        raise InvalidZapReport(f"Поле {field} в отчёте ZAP должно быть списком объектов.")
    return value


def parse_zap_report(raw: bytes) -> list[dict]:
    try:
        data = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InvalidZapReport("Файл не удалось прочитать как JSON.") from exc
    if not isinstance(data, dict) or "site" not in data:
        raise InvalidZapReport("Загрузите отчёт ZAP в формате Traditional JSON.")
    sites = _records(data["site"], "site")
    if len(sites) > MAX_LOCATIONS:
        raise InvalidZapReport("В отчёте слишком много сайтов.")

    findings = []
    for site in sites:
        site_label = _resource_label(site.get("@name"))
        for alert in _records(site.get("alerts"), "alerts"):
            title = _text(alert.get("alert") or alert.get("name"), 300)
            level = RISK_LEVELS.get(str(alert.get("riskcode")))
            if not title or level is None:
                raise InvalidZapReport("У замечания ZAP отсутствует название или корректный уровень серьёзности.")
            rule = alert.get("alertRef") or alert.get("pluginid")
            if isinstance(rule, int) and not isinstance(rule, bool):
                rule = str(rule)
            cwe = str(alert.get("cweid") or "")[:12]
            if not cwe.isascii() or not cwe.isdecimal():
                cwe = ""
            description = _report_text(alert.get("desc"), 5000, 2000)
            solution = _report_text(alert.get("solution"), 10000, 4000)
            instances = _records(alert.get("instances", []), "instances") or [{}]
            if len(findings) + len(instances) > MAX_LOCATIONS:
                raise InvalidZapReport("Можно импортировать не более 2 000 мест обнаружения.")
            for instance in instances:
                findings.append({
                    "alert": title, "alertRef": _text(rule, 50) or None,
                    "description": description, "solution": solution, "risk": level, "cweid": cwe,
                    "url": _resource_label(instance.get("uri")) or site_label,
                    "method": _text(instance.get("method"), 20),
                    "param": _text(instance.get("param"), 180),
                })
    return findings


def _key(finding: Vulnerability) -> tuple:
    detail = finding.zap_detail
    return (
        finding.scanner_rule_id or finding.scanner_title,
        finding.affected_file,
        (detail.http_method or None) if detail is not None else None,
        (detail.parameter or None) if detail is not None else None,
    )


def add_zap_report(db: Session, scan_id: str, alerts: list[dict], raw: bytes) -> dict[str, int]:
    """Append distinct rule locations and complete saved scanner recommendations."""
    previous_findings = (
        db.query(Vulnerability)
        .options(selectinload(Vulnerability.zap_detail))
        .filter_by(scan_id=scan_id, imported_from=ZAP_REPORT_ORIGIN)
    )
    existing = {_key(finding): finding for finding in previous_findings}
    report = register_report(db, scan_id, "zap", len(alerts), raw=raw)
    added = 0
    recommendations_updated = 0
    for alert in alerts:
        finding = zap_finding(scan_id, alert)
        key = _key(finding)
        previous = existing.get(key)
        if previous is not None:
            if finding.remediation and previous.zap_detail and not previous.zap_detail.solution:
                previous.zap_detail.solution = finding.remediation
                if not previous.remediation:
                    previous.remediation = finding.remediation
                recommendations_updated += 1
            continue
        finding.imported_from = ZAP_REPORT_ORIGIN
        finding.scanner_report_id = report.id
        summarize_finding(finding)
        db.add(finding)
        existing[key] = finding
        added += 1
    return {
        "added": added, "duplicates": len(alerts) - added,
        "recommendations_updated": recommendations_updated,
    }
