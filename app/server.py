"""Hardened, zero-dependency HTTP microservice for DevSecOps reference pipelines."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format='{"time":"%(asctime)s","level":"%(levelname)s","message":"%(message)s"}',
)
logger = logging.getLogger("secure_service")


def build_health_payload() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": os.environ.get("SERVICE_NAME", "secure-pipeline-blueprint"),
        "version": __version__,
        "environment": os.environ.get("APP_ENV", "dev"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def build_info_payload() -> dict[str, Any]:
    return {
        "service": os.environ.get("SERVICE_NAME", "secure-pipeline-blueprint"),
        "version": __version__,
        "controls": [
            "non-root-container",
            "security-headers",
            "keyless-oidc-ci",
            "policy-as-code-opa",
            "cyclonedx-sbom",
        ],
    }


class SecureRequestHandler(BaseHTTPRequestHandler):
    server_version = "SecureService"
    sys_version = ""

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for header, value in SECURITY_HEADERS.items():
            self.send_header(header, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, build_health_payload())
        elif path == "/readyz":
            self._send_json(HTTPStatus.OK, {"ready": True})
        elif path == "/api/v1/info":
            self._send_json(HTTPStatus.OK, build_info_payload())
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("%s - %s", self.client_address[0], format % args)


def create_server(host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), SecureRequestHandler)


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = create_server(host=host, port=port)
    logger.info("Listening on %s:%s", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
