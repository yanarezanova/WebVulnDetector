"""Import saved Greenbone XML reports into an existing scan."""

import xml.etree.ElementTree as ET

from sqlalchemy.orm import Session

from models import OpenvasFindingDetail, Vulnerability
from services.scanner_reports import register_report

MAX_OPENVAS_REPORT_BYTES = 5 * 1024 * 1024
MAX_RESULTS = 2000
OPENVAS_REPORT_ORIGIN = "openvas_report"
SEVERITY_LEVELS = ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low"))


class InvalidOpenvasReport(ValueError):
    """The upload is outside the supported Greenbone XML format."""


class ReportTreeBuilder(ET.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise InvalidOpenvasReport("XML-отчёт OpenVAS не должен содержать DTD.")


def _text(value: str | None, limit: int) -> str:
    return " ".join((value or "").split())[:limit]


def _remediation(result: ET.Element) -> str | None:
    for path in ("solution", "nvt/solution"):
        element = result.find(path)
        if element is not None:
            solution = _text(" ".join(element.itertext()), 3000)
            if solution:
                return solution

    for tag in result.findtext("nvt/tags", "").split("|"):
        name, _, value = tag.partition("=")
        if name.strip() == "solution":
            solution = _text(value, 3000)
            if solution:
                return solution
    return None


def _result_container(root: ET.Element) -> ET.Element:
    if root.tag == "get_reports_response":
        reports = root.findall("report")
        if root.get("status", "200") != "200" or len(reports) != 1:
            raise InvalidOpenvasReport("XML должен содержать один отчёт OpenVAS.")
        root = reports[0]
    if root.tag == "report":
        containers = root.findall("results") + root.findall("report/results")
        if len(containers) == 1:
            return containers[0]
    raise InvalidOpenvasReport("Загрузите XML-отчёт Greenbone/OpenVAS с разделом результатов.")


def _severity(result: ET.Element) -> tuple[float, str]:
    try:
        score = float(result.findtext("severity", ""))
    except ValueError as exc:
        raise InvalidOpenvasReport("В замечании OpenVAS отсутствует числовая оценка серьёзности.") from exc
    if score in {-1, -2, -3}:
        return score, "Info"  # Preserve special Greenbone severity values.
    if not 0 <= score <= 10:
        raise InvalidOpenvasReport("Некорректная оценка серьёзности в отчёте OpenVAS.")
    level = next((name for minimum, name in SEVERITY_LEVELS if score >= minimum), "Info")
    return score, level


def parse_openvas_report(raw: bytes) -> list[dict]:
    try:
        root = ET.fromstring(raw, parser=ET.XMLParser(target=ReportTreeBuilder()))
    except InvalidOpenvasReport:
        raise
    except (ET.ParseError, LookupError, ValueError) as exc:
        raise InvalidOpenvasReport("Файл не удалось прочитать как XML-отчёт OpenVAS.") from exc
    results = _result_container(root)
    if len(results) > MAX_RESULTS:
        raise InvalidOpenvasReport("Можно импортировать не более 2 000 замечаний OpenVAS.")

    findings = []
    for result in results:
        if result.tag != "result":
            raise InvalidOpenvasReport("Раздел результатов OpenVAS содержит неизвестный элемент.")
        nvt = result.find("nvt")
        title = _text(result.findtext("name"), 300) or _text(result.findtext("nvt/name"), 300)
        if not title:
            raise InvalidOpenvasReport("В замечании OpenVAS отсутствует название.")
        score, level = _severity(result)
        host = _text(result.findtext("host"), 255)
        service = _text(result.findtext("port"), 100)
        location = " / ".join(part for part in (host, service) if part)
        rule = nvt.get("oid") if nvt is not None else None
        findings.append({
            "scanner_title": title,
            "vuln_type": title,
            "scanner_result_id": _text(result.get("id"), 100) or None,
            "scanner_rule_id": _text(rule, 100) or None,
            "affected_file": location or None,
            "host": host or None,
            "service": service or None,
            "description": _text(result.findtext("description"), 2000),
            "remediation": _remediation(result),
            "scanner_severity_score": score,
            "severity": level,
        })
    return findings


def _key(finding: Vulnerability) -> tuple:
    if finding.scanner_result_id:
        return ("id", finding.scanner_result_id)
    return ("details", finding.scanner_rule_id, finding.scanner_title, finding.affected_file, finding.description)


def add_openvas_report(db: Session, scan_id: str, findings: list[dict], raw: bytes) -> dict[str, int]:
    """Append distinct results and fill missing recommendations in the caller's transaction."""
    existing = {
        _key(finding): finding for finding in db.query(Vulnerability).filter_by(
            scan_id=scan_id, imported_from=OPENVAS_REPORT_ORIGIN,
        )
    }
    report = register_report(db, scan_id, "openvas", len(findings), raw=raw)
    added = 0
    for fields in findings:
        details = fields.copy()
        host, service = details.pop("host"), details.pop("service")
        number, _, protocol = (service or "").partition("/")
        port = int(number) if number.isascii() and number.isdecimal() and len(number) <= 5 else None
        finding = Vulnerability(
            scan_id=scan_id, source="Infrastructure", imported_from=OPENVAS_REPORT_ORIGIN,
            classification_method="disabled", scanner_report_id=report.id, **details,
        )
        key = _key(finding)
        previous = existing.get(key)
        if previous is not None:
            if not previous.remediation and finding.remediation:
                previous.remediation = finding.remediation
            continue
        finding.openvas_detail = OpenvasFindingDetail(
            host=host, service=service, port=port,
            protocol=protocol[:20] or None, severity_score=finding.scanner_severity_score,
        )
        db.add(finding)
        existing[key] = finding
        added += 1
    return {"added": added, "duplicates": len(findings) - added}
