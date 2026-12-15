from io import BytesIO
from functools import lru_cache
from pathlib import Path
from xml.sax.saxutils import escape
from datetime import datetime
from typing import Dict, List

from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib import colors
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from sqlalchemy.orm import selectinload

from database import SessionLocal
from models import Scan, ScanStatus, Vulnerability
from services.finding_review import (
    effective_category, group_suggestion, groups_for_scan, label_map, model_info, suggestion_model,
)
from services.finding_localization import finding_text
from services.openvas_report_import import OPENVAS_REPORT_ORIGIN
from services.topic_suggestion import compare_bandit_topics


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
    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in vulns:
        sev = (v.severity or "").title()
        if sev in summary:
            summary[sev] += 1
        else:
            summary["Info"] += 1
    return summary


@lru_cache(maxsize=1)
def _report_fonts() -> tuple[str, str]:
    for directory, regular, bold in (
        (Path("/usr/share/fonts/truetype/dejavu"), "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (Path("/System/Library/Fonts/Supplemental"), "Arial.ttf", "Arial Bold.ttf"),
    ):
        if (directory / regular).is_file() and (directory / bold).is_file():
            pdfmetrics.registerFont(TTFont("ReportText", str(directory / regular)))
            pdfmetrics.registerFont(TTFont("ReportTextBold", str(directory / bold)))
            pdfmetrics.registerFontFamily("ReportText", normal="ReportText", bold="ReportTextBold")
            return "ReportText", "ReportTextBold"
    raise RuntimeError("Для экспорта PDF нужен шрифт DejaVu Sans или Arial.")


def _append_review_suggestions(story, styles, groups, labels, model):
    story.append(Paragraph("Подсказки модели по группам замечаний", styles["Heading2"]))
    if not model_info(model, len(labels))["ready"]:
        story.append(Paragraph("Для этой учётной записи пока нет обученной модели.", styles["Normal"]))
        return

    sources = {"SAST": "Bandit", "Semgrep": "Semgrep", "DAST": "ZAP", "Infrastructure": "OpenVAS"}
    suggested = 0
    pending_without_suggestion = 0
    for group in groups:
        result = group_suggestion(model, group, labels)
        if result is None:
            pending_without_suggestion += group["pending"] and group["key"] not in labels
            continue
        description = " · ".join(filter(None, (sources.get(group["source"]), group["title"], group["rule"])))
        story.append(Paragraph(escape(
            f"{description} — {result['category']} (сходство {result['similarity']:.2f})"
        ), styles["Normal"]))
        suggested += 1
    story.append(Paragraph(
        f"Подсказок модели v{model.version} — {suggested}. "
        f"Групп без категории и без подсказки — {pending_without_suggestion}. "
        "Подтверждённые вручную темы указаны в таблице замечаний.",
        styles["Normal"],
    ))


def build_scan_report(scan_id: str, topic_finding_id: str | None = None) -> bytes:
    """
    Формирует PDF из результатов сканирования.
    Структура:
      1. Титульный блок (проект, scan_id, даты).
      2. Сводка по severity.
      3. Таблица уязвимостей.
      4. Короткий recommendations-блок.
    """
    output = BytesIO()

    db = SessionLocal()
    try:
        scan: Scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise LookupError(f"Scan {scan_id} not found")

        vulns: List[Vulnerability] = (
            db.query(Vulnerability)
            .options(selectinload(Vulnerability.zap_detail))
            .filter(Vulnerability.scan_id == scan_id)
            .order_by(Vulnerability.created_at.asc())
            .all()
        )

        topic_finding = None
        if topic_finding_id is not None:
            topic_finding = next(
                (v for v in vulns if v.id == topic_finding_id and v.source == "SAST"), None,
            )
            if topic_finding is None:
                raise LookupError("Bandit finding not found")

        labels = label_map(db, scan.owner_user_id) if scan.owner_user_id else {}
        summary = _build_summary(vulns)

        # Альбомная ориентация страницы
        doc = SimpleDocTemplate(
            output,
            pagesize=landscape(A4),
            leftMargin=40,
            rightMargin=40,
            topMargin=40,
            bottomMargin=40,
        )
        styles = getSampleStyleSheet()
        regular_font, bold_font = _report_fonts()
        styles["Normal"].fontName = regular_font
        for style in ("Title", "Heading2", "Heading3"):
            styles[style].fontName = bold_font

        styles["Heading3"].keepWithNext = True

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
            story.append(Paragraph(escape(line), styles["Normal"]))
        if scan.status == ScanStatus.PARTIAL:
            story.append(Paragraph(
                "Partial results. One or more checks could not be completed.",
                styles["Normal"],
            ))
        story.append(Spacer(1, 18))

        # 2. Сводка по severity
        story.append(Paragraph("Severity summary", styles["Heading2"]))
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            count = summary.get(sev, 0)
            story.append(Paragraph(f"{sev}: {count}", styles["Normal"]))
        story.append(Spacer(1, 18))

        # 3. Таблица уязвимостей
        original_texts = {}
        if vulns:
            story.append(Paragraph("Findings", styles["Heading2"]))
            story.append(Spacer(1, 6))

            table_data: List[List] = [
                [
                    "#",
                    "Scanner finding",
                    "Category",
                    "Severity",
                    "Location",
                    "Line",
                    "Source",
                    "Priority",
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
                scanner_text = v.scanner_title or v.scanner_rule_id
                if scanner_text:
                    if v.scanner_rule_id and v.scanner_rule_id != scanner_text:
                        scanner_text = f"{scanner_text} ({v.scanner_rule_id})"
                else:
                    scanner_text = f"Legacy: {v.vuln_type}"

                category, method = effective_category(v, labels)
                category_text = category or ""
                if method == "disabled":
                    category_text = "Classification disabled"
                elif method == "review_required":
                    category_text = "Review required"
                elif method == "bandit_rule":
                    category_text += " (Bandit rule)"
                elif method == "zap_rule":
                    category_text += " (ZAP rule)"
                elif method == "scanner_cwe":
                    category_text += " (scanner CWE)"
                elif method == "human_label":
                    category_text += " (manual label)"
                elif method == "keywords":
                    category_text += " (keywords)"

                is_openvas = v.imported_from == OPENVAS_REPORT_ORIGIN
                file_text = (v.affected_file or "")[:500 if is_openvas else 80]
                location_text = escape(file_text)
                if v.zap_detail:
                    if v.zap_detail.http_method:
                        location_text += "<br/>" + escape(v.zap_detail.http_method)
                    if v.zap_detail.parameter:
                        location_text += "<br/>Параметр — " + escape(v.zap_detail.parameter)
                localized = finding_text(v)
                source_description = v.description or ""
                source_recommendation = localized["recommendation_original"] or ""
                preferred_description = localized["description_ru"] or source_description
                preferred_recommendation = localized["recommendation_ru"] or source_recommendation
                needs_appendix = (
                    preferred_description != source_description or preferred_recommendation != source_recommendation
                    or len(preferred_description) > 360 or len(preferred_recommendation) > 390
                )
                desc_text = escape(preferred_description[:360] + ("…" if len(preferred_description) > 360 else ""))
                if preferred_recommendation:
                    desc_text += "<br/><b>Рекомендация</b><br/>" + escape(
                        preferred_recommendation[:390] + ("…" if len(preferred_recommendation) > 390 else "")
                    )
                if needs_appendix:
                    original_texts.setdefault(
                        (scanner_text, source_description, source_recommendation,
                         preferred_description, preferred_recommendation), []
                    ).append(idx)
                    desc_text += "<br/>См. оригинал в приложении."
                scanner_label = escape(scanner_text)
                source_label = "ZAP file" if v.imported_from == "zap_report" else v.source or ""
                severity_text = v.severity or ""
                if is_openvas:
                    source_label = "OpenVAS"
                    if v.scanner_result_id:
                        scanner_label += "<br/>ID: " + escape(v.scanner_result_id)
                    if v.scanner_severity_score is not None:
                        severity_text += f" ({v.scanner_severity_score:g})"
                row = [
                    str(idx),
                    Paragraph(scanner_label, table_style_text),
                    Paragraph(escape(category_text), table_style_text),
                    Paragraph(escape(severity_text), table_style_text),
                    Paragraph(location_text, table_style_text),
                    str(v.line_number) if v.line_number is not None else "",
                    Paragraph(escape(source_label), table_style_text),
                    f"{v.risk_score:.1f}" if v.risk_score is not None else "",
                    v.cwe_id or "",
                    Paragraph(desc_text, table_style_text),
                ]
                table_data.append(row)

            # Подбираем ширины колонок под landscape A4
            col_widths = [
                25,   # #
                105,  # Scanner finding
                85,   # Category
                55,   # Severity
                105,  # File
                30,   # Line
                40,   # Source
                45,   # Priority
                55,   # CWE
                199,  # Description
            ]

            table = Table(table_data, colWidths=col_widths, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, -1), regular_font),
                        ("FONTNAME", (0, 0), (-1, 0), bold_font),
                        ("FONTSIZE", (0, 0), (-1, 0), 8),
                        ("FONTSIZE", (0, 1), (-1, -1), 7),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 8))
            story.append(Paragraph("Priority is an internal score for sorting findings.", styles["Normal"]))
            story.append(Spacer(1, 18))
        else:
            story.append(Paragraph("No findings were recorded for this report.", styles["Normal"]))
            story.append(Spacer(1, 18))

        model = suggestion_model(db, scan.owner_user_id) if scan.owner_user_id else None
        _append_review_suggestions(story, styles, groups_for_scan(db, scan.id).values(), labels, model)
        story.append(Spacer(1, 18))

        if topic_finding is not None:
            story.append(Paragraph("Experimental topic suggestions", styles["Heading2"]))
            location = f"{topic_finding.affected_file or ''}:{topic_finding.line_number or ''}"
            label = f"{topic_finding.scanner_rule_id or 'Bandit'} | {location}"
            story.append(Paragraph(escape(label), styles["Normal"]))
            results = compare_bandit_topics(topic_finding.description or "")
            for model, name in (("minilm", "MiniLM"), ("tfidf", "TF-IDF")):
                result = results[model]
                if result["decision"] == "unavailable":
                    message = f"{name}: Unavailable"
                else:
                    topic = result["suggested_topic"] or "—"
                    status = "Suggestion" if result["decision"] == "suggest" else "Manual review"
                    score = result["cosine_similarity"]
                    threshold = result["review_threshold"]
                    message = f"{name}: {status} | {topic} | Cosine similarity {score:.4f} | Threshold {threshold:.4f}"
                story.append(Paragraph(escape(message), styles["Normal"]))
            story.append(Spacer(1, 18))

        if original_texts:
            story.append(Paragraph("Оригинальные тексты замечаний", styles["Heading2"]))
            for texts, numbers in original_texts.items():
                scanner, description, recommendation, description_ru, recommendation_ru = texts
                indexes = ", ".join(map(str, numbers))
                story.append(Paragraph(escape(f"№ {indexes} · {scanner}"), styles["Heading3"]))
                for label, original, localized in (
                    ("Описание", description, description_ru),
                    ("Рекомендация", recommendation, recommendation_ru),
                ):
                    if not original:
                        continue
                    if localized != original:
                        story.append(Paragraph(f"<b>{label} по-русски</b><br/>{escape(localized)}", styles["Normal"]))
                    story.append(Paragraph(f"<b>{label} · оригинал</b><br/>{escape(original)}", styles["Normal"]))
                story.append(Spacer(1, 8))

        # 4. Recommendations (очень простой блок на основе summary)
        story.append(Paragraph("Recommendations", styles["Heading2"]))
        if summary["High"] or summary["Critical"]:
            story.append(
                Paragraph(
                    "Review High and Critical findings first and verify the context of each finding.",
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
                    "Confirm which checks ran before drawing conclusions about the project.",
                    styles["Normal"],
                )
            )

        doc.build(story)
        return output.getvalue()

    finally:
        db.close()
