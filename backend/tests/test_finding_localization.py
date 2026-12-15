"""Regression coverage for preserving scanner text and enriching duplicate ZAP findings."""
import json
from types import SimpleNamespace
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from models import Base, Scan, Vulnerability
from services.finding_localization import finding_text, russian_text
from services.zap_report_import import add_zap_report, parse_zap_report


class FindingLocalizationTests(unittest.TestCase):
    def test_existing_zap_finding_receives_solution_once(self):
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        self.addCleanup(engine.dispose)
        report = {"site": [{"@name": "https://example.invalid", "alerts": [{
            "name": "Cookie No HttpOnly Flag", "alertRef": "10010", "riskcode": "1",
            "desc": "<p>Example finding description.</p>",
        }]}]}
        raw = json.dumps(report).encode()
        with Session(engine) as db:
            scan = Scan(project_name="Demo")
            db.add(scan)
            db.flush()
            assert add_zap_report(db, scan.id, parse_zap_report(raw), raw)["added"] == 1
            db.flush()
            finding = db.query(Vulnerability).one()
            finding.remediation = "Существующая рекомендация из справочника."
            report["site"][0]["alerts"][0]["solution"] = "<p>Ensure that the HttpOnly flag is set for all cookies.</p>"
            revised = json.dumps(report).encode()
            self.assertEqual(add_zap_report(db, scan.id, parse_zap_report(revised), revised), {
                "added": 0, "duplicates": 1, "recommendations_updated": 1,
            })
            db.flush()
            self.assertEqual(add_zap_report(db, scan.id, parse_zap_report(revised), revised)["recommendations_updated"], 0)
            self.assertEqual(db.query(Vulnerability).one().id, finding.id)
            self.assertEqual(finding.remediation, "Существующая рекомендация из справочника.")
            texts = finding_text(finding)
            self.assertEqual(texts["recommendation_original"], "Ensure that the HttpOnly flag is set for all cookies.")
            self.assertIn("Убедитесь", texts["recommendation_ru"])

    def test_unrecognized_text_falls_back_to_original(self):
        finding = SimpleNamespace(
            source="DAST", zap_detail=None, description="Unknown wording from a future scanner.",
            remediation="Preserve the vendor recommendation.",
        )
        self.assertIsNone(russian_text(finding.source, finding.description))
        self.assertEqual(finding_text(finding)["recommendation_original"], finding.remediation)
        self.assertIsNone(finding_text(finding)["recommendation_ru"])
