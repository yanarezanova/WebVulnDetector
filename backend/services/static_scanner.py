"""Bounded local IPC for static analysis without a network or database connection."""

import json
import logging
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
from tempfile import TemporaryDirectory

from security_sast import run_bandit_on_path
from security_semgrep import run_semgrep_on_path
from services.project_upload import COPY_CHUNK, MAX_UPLOAD_BYTES, bandit_target

SCANNERS = ("bandit", "semgrep")
MAX_HEADER_BYTES = 1024
MAX_REPLY_BYTES = 16 * 1024 * 1024
BANDIT_FIELDS = (
    "filename", "test_id", "test_name", "issue_text", "issue_cwe",
    "issue_severity", "issue_confidence", "line_number",
)
logger = logging.getLogger(__name__)


def scanner_configured():
    return bool(os.environ.get("WEBVULN_SCANNER_SOCKET"))


def semgrep_summary(issue):
    extra = issue["extra"]
    metadata = extra.get("metadata", {})
    return {
        "check_id": issue["check_id"], "path": issue["path"], "start": issue["start"], "end": issue["end"],
        "extra": {
            "message": extra["message"], "severity": extra["severity"],
            "metadata": {key: metadata[key] for key in ("cwe", "webvulndetector_observation") if key in metadata},
        },
    }


def scan_locally(path, tools, filename=None):
    results = {}
    with bandit_target(path) as target:
        if "bandit" in tools:
            try:
                issues = run_bandit_on_path(target)
                for issue in issues:
                    if issue.get("filename"):
                        issue["filename"] = (
                            Path(issue["filename"]).relative_to(target).as_posix()
                            if target.is_dir() else filename or target.name
                        )
                    if issue.get("test_id") in {"B105", "B106", "B107"}:
                        issue["issue_text"] = "Possible hardcoded password: [redacted]"
                results["bandit"] = [
                    {field: issue[field] for field in BANDIT_FIELDS if field in issue} for issue in issues
                ]
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                logger.warning("Bandit did not complete")
        if "semgrep" in tools:
            try:
                issues = run_semgrep_on_path(target)
                if filename and not target.is_dir():
                    for issue in issues:
                        issue["path"] = filename
                results["semgrep"] = [semgrep_summary(issue) for issue in issues]
            except (OSError, ValueError, KeyError, RuntimeError):
                logger.warning("Semgrep did not complete")
    return results


def scan_project(path, bandit, semgrep):
    tools = [name for name, enabled in zip(SCANNERS, (bandit, semgrep)) if enabled]
    if not tools:
        return {}
    if not scanner_configured():
        from config import REQUIRE_HTTPS

        if REQUIRE_HTTPS:
            raise RuntimeError("Isolated scanner is unavailable")
        return scan_locally(path, tools)

    header = dict(name=path.name, size=path.stat().st_size, tools=tools)
    encoded = json.dumps(header, ensure_ascii=False).encode() + b"\n"
    if len(encoded) > MAX_HEADER_BYTES or not 1 <= header["size"] <= MAX_UPLOAD_BYTES:
        raise RuntimeError("Static analysis input exceeds its limits")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(310)
        connection.connect(os.environ["WEBVULN_SCANNER_SOCKET"])
        connection.sendall(encoded)
        with path.open("rb") as source, connection.makefile("wb") as target:
            shutil.copyfileobj(source, target, COPY_CHUNK)
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile("rb") as result:
            data = result.read(MAX_REPLY_BYTES + 1)
    if len(data) > MAX_REPLY_BYTES:
        raise RuntimeError("Static analysis result exceeds its limits")
    reply = json.loads(data)
    if not isinstance(reply, dict) or set(reply) - set(tools) or not all(
        isinstance(issues, list) and all(isinstance(item, dict) for item in issues) for issues in reply.values()
    ):
        raise RuntimeError("Invalid static analysis result")
    return reply


class ScannerRequest(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(15)
        try:
            raw_header = self.rfile.readline(MAX_HEADER_BYTES + 1)
            if not raw_header.endswith(b"\n") or len(raw_header) > MAX_HEADER_BYTES:
                return
            header = json.loads(raw_header)
            size, name, tools = header["size"], header["name"], header["tools"]
            if (
                type(size) is not int or not 1 <= size <= MAX_UPLOAD_BYTES
                or not isinstance(name, str) or Path(name).name != name
                or Path(name).suffix.lower() not in {".py", ".zip"}
                or not isinstance(tools, list) or not tools or not all(tool in SCANNERS for tool in tools)
            ):
                return
            with TemporaryDirectory(prefix="wvd-scan-") as directory:
                path = Path(directory) / ("source" + Path(name).suffix.lower())
                with path.open("xb") as target:
                    remaining = size
                    while remaining:
                        chunk = self.rfile.read(min(COPY_CHUNK, remaining))
                        if not chunk:
                            return
                        target.write(chunk)
                        remaining -= len(chunk)
                if self.rfile.read(1):
                    return
                result = json.dumps(scan_locally(path, tools, name)).encode()
                if len(result) <= MAX_REPLY_BYTES:
                    self.wfile.write(result)
        except (OSError, ValueError, TypeError, KeyError):
            return


def serve():
    socket_path = Path(os.environ["WEBVULN_SCANNER_SOCKET"])
    socket_path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(socket_path), ScannerRequest) as server:
        socket_path.chmod(0o660)
        server.serve_forever()


if __name__ == "__main__":
    serve()
