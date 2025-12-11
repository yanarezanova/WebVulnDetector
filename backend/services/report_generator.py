import os
from datetime import datetime
from typing import Dict, List

from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from database import SessionLocal
from models import Scan, Vulnerability


SEVERITY_ORDER = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0,
}


def _severity_key(v: Vulnerability) -> int:
    return SEVERITY_ORDER.get(v.severity or "", 0)


def _build_summary(vulns: List[Vulnerability]) -> Dict[str, int]:
    summary = {"Critical": 0, "High": 0, "Medium": 2, "Low": 0, "Info": 0}
    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in vulns:
        sev = (v.severity or "").title()
        if sev in summary:
            summary[sev] += 1
        else:
            summary["Info"] += 1
    return summary


def build_scan_report(scan_id: str, output_dir: str = "reports") -> str:
    """
    Генерирует PDF-отчёт по скану и возвращает путь к файлу.
    Структура:
      1. Титульный блок (проект, scan_id, даты).
      2. Сводка по severity.
      3. Таблица уязвимостей.
      4. Короткий recommendations-блок.
    """
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f"report_{scan_id}.pdf")

    db = SessionLocal()
    try:
        scan: Scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        vulns: List[Vulnerability] = (
            db.query(Vulnerability)
            .filter(Vulnerability.scan_id == scan_id)
            .order_by(Vulnerability.created_at.asc())
            .all()
        )

        summary = _build_summary(vulns)

        # Альбомная ориентация страницы
        doc = SimpleDocTemplate(
            output_path,
            pagesize=landscape(A4),
            leftMargin=40,
            rightMargin=40,
            topMargin=40,
            bottomMargin=40,
        )
        styles = getSampleStyleSheet()

        # Компактный стиль текста для ячеек таблицы
        table_style_text = ParagraphStyle(
            "TableText",
            parent=styles["Normal"],
            fontSize=7,
            leading=8,
        )

        story = []

        # 1. Титульный блок
        title = "WebVulnDetector Report"
        story.append(Paragraph(title, styles["Title"]))
        story.append(Spacer(1, 12))

        info_lines = [
            f"Project: {scan.project_name}",
            f"Scan ID: {scan.id}",
            f"Uploaded at: {scan.uploaded_at}",
            f"Started at: {scan.started_at}",
            f"Finished at: {scan.finished_at}",
            f"Generated at: {datetime.utcnow().isoformat()}",
        ]
        for line in info_lines:
            story.append(Paragraph(line, styles["Normal"]))
        story.append(Spacer(1, 18))

        # 2. Сводка по severity
        story.append(Paragraph("Severity summary", styles["Heading2"]))
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            count = summary.get(sev, 0)
            story.append(Paragraph(f"{sev}: {count}", styles["Normal"]))
        story.append(Spacer(1, 18))

        # 3. Таблица уязвимостей
        if vulns:
            story.append(Paragraph("Vulnerabilities", styles["Heading2"]))
            story.append(Spacer(1, 6))

            table_data: List[List] = [
                [
                    "#",
                    "Type",
                    "Severity",
                    "File",
                    "Line",
                    "Source",
                    "Risk",
                    "CVSS",
                    "CWE",
                    "Description",
                ]
            ]

            for idx, v in enumerate(
                    sorted(
                        vulns,
                        key=lambda x: (-_severity_key(x), -(x.risk_score or 0.0)),
                    ),
                    start=1,
            ):
                # текст для колонок
                type_text = (v.vuln_type or "")
                file_text = (v.affected_file or "")[:80]
                desc_text = (v.description or "").replace("\n", " ")[:300]

                # заворачиваем длинные поля в Paragraph, чтобы они не вылезали из ячеек
                type_par = Paragraph(type_text, table_style_text)
                file_par = Paragraph(file_text, table_style_text)
                desc_par = Paragraph(desc_text, table_style_text)

                row = [
                    str(idx),  # #
                    type_par,  # Type (с переносами)
                    v.severity or "",  # Severity
                    file_par,  # File
                    str(v.line_number) if v.line_number is not None else "",
                    v.source or "",
                    f"{v.risk_score:.1f}" if v.risk_score is not None else "",
                    f"{v.cvss_score:.1f}" if v.cvss_score is not None else "",
                    v.cwe_id or "",
                    desc_par,  # Description
                ]
                table_data.append(row)

            # Подбираем ширины колонок под landscape A4
            col_widths = [
                25,   # #
                70,   # Type
                55,   # Severity
                130,  # File
                30,   # Line
                50,   # Source
                40,   # Risk
                40,   # CVSS
                55,   # CWE
                220,  # Description
            ]

            table = Table(table_data, colWidths=col_widths, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 8),
                        ("FONTSIZE", (0, 1), (-1, -1), 7),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 18))
        else:
            story.append(Paragraph("No vulnerabilities found.", styles["Normal"]))
            story.append(Spacer(1, 18))

        # 4. Recommendations (очень простой блок на основе summary)
        story.append(Paragraph("Recommendations", styles["Heading2"]))
        if summary["High"] or summary["Critical"]:
            story.append(
                Paragraph(
                    "Prioritize remediation of High and Critical issues, "
                    "especially SQL Injection and RCE findings.",
                    styles["Normal"],
                )
            )
        elif any(summary.values()):
            story.append(
                Paragraph(
                    "Review and fix Medium and Low issues to improve overall security posture.",
                    styles["Normal"],
                )
            )
        else:
            story.append(
                Paragraph(
                    "No issues detected. Keep security controls and dependency updates in place.",
                    styles["Normal"],
                )
            )

        doc.build(story)
        return output_path

    finally:
        db.close()
