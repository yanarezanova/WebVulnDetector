"""Regression checks for the protected browser and session profile."""
import os
import unittest
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import account_routes
import main
from models import Base
from services import user_access


@unittest.skipUnless(main.REQUIRE_HTTPS, "run with WEBVULN_REQUIRE_HTTPS=1")
class SecureProfileTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.database = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
        )
        Base.metadata.create_all(self.database)
        sessions = sessionmaker(bind=self.database)
        self.addCleanup(self.database.dispose)
        for module in (account_routes, user_access):
            patcher = patch.object(module, "SessionLocal", sessions)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = AsyncClient(transport=ASGITransport(app=main.app), base_url="https://localhost:8443")
        self.addAsyncCleanup(self.client.aclose)
        self.origin = {"Origin": "https://localhost:8443"}

    async def test_https_cookie_login_logout_and_origin(self):
        registration = {
            "username": "reviewer", "email": "reviewer@example.invalid", "password": "in-memory-test-only",
        }
        denied = await self.client.post("/api/auth/register", json=registration)
        self.assertEqual(denied.status_code, 403)
        denied = await self.client.post(
            "/api/auth/register", json=registration, headers={"Origin": "https://other.invalid"},
        )
        self.assertEqual(denied.status_code, 403)
        response = await self.client.post("/api/auth/register", json=registration, headers=self.origin)
        self.assertEqual(response.status_code, 201)
        cookie = response.headers["set-cookie"].lower()
        for flag in ("; secure", "; httponly", "samesite=strict"):
            self.assertIn(flag, cookie)
        self.assertEqual((await self.client.get("/api/auth/me")).status_code, 200)
        credentials = {key: registration[key] for key in ("username", "password")}
        self.assertEqual((await self.client.post("/api/auth/login", json=credentials, headers=self.origin)).status_code, 200)
        replay = self.client.cookies.get("webvuln_account")
        self.assertEqual((await self.client.post("/api/auth/logout", headers=self.origin)).status_code, 204)
        self.assertEqual((await self.client.get("/api/auth/me", headers={"Cookie": f"webvuln_account={replay}"})).status_code, 401)

    async def test_http_and_untrusted_hosts_are_rejected(self):
        self.assertEqual((await self.client.get("http://localhost:8443/health")).status_code, 400)
        self.assertEqual((await self.client.get("https://other.invalid/health")).status_code, 400)
        self.assertEqual((await self.client.get("/openapi.json")).status_code, 404)
        health = await self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertFalse(health.json()["active_zap_enabled"])
        self.assertIn("frame-ancestors 'none'", health.headers["content-security-policy"])

    async def test_active_scan_is_rejected_before_storing_a_project(self):
        with patch.object(main.app, "dependency_overrides", {user_access.require_user: lambda: object()}):
            result = await self.client.post(
                "/api/scans/start?analyze_dast=true",
                data={"project_name": "Test"},
                files={"code_file": ("example.py", b"pass", "text/x-python")},
                headers=self.origin,
            )
        self.assertEqual(result.status_code, 403)
        self.assertIn("готовый отчёт ZAP", result.json()["detail"])


    async def test_protected_profile_refuses_in_process_analysis(self):
        with (
            patch.dict(os.environ, {"WEBVULN_SCANNER_SOCKET": ""}),
            patch.object(main.app, "dependency_overrides", {user_access.require_user: lambda: object()}),
        ):
            result = await self.client.post(
                "/api/scans/start?analyze_sast=true",
                data={"project_name": "Test"},
                files={"code_file": ("example.py", b"pass", "text/x-python")},
                headers=self.origin,
            )
        self.assertEqual(result.status_code, 503)
        self.assertIn("Изолированный анализатор", result.json()["detail"])
