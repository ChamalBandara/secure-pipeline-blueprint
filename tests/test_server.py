"""HTTP integration tests for the hardened reference microservice."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from app.server import SECURITY_HEADERS, create_server


class TestSecureMicroservice(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def _get(self, path: str) -> tuple[int, dict[str, str], dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        with urllib.request.urlopen(url, timeout=5) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, json.loads(resp.read().decode("utf-8"))

    def test_healthz_returns_ok_and_security_headers(self) -> None:
        status, headers, body = self._get("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        for key, expected in SECURITY_HEADERS.items():
            self.assertEqual(headers.get(key.lower()), expected)

    def test_readyz_and_info_endpoints(self) -> None:
        status, _, ready = self._get("/readyz")
        self.assertEqual(status, 200)
        self.assertTrue(ready["ready"])

        status, _, info = self._get("/api/v1/info")
        self.assertEqual(status, 200)
        self.assertIn("keyless-oidc-ci", info["controls"])

    def test_unknown_path_returns_404(self) -> None:
        url = f"http://127.0.0.1:{self.port}/nonexistent"
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(url, timeout=5)
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

    def test_post_is_rejected_with_405(self) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/healthz", data=b"{}", method="POST"
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 405)
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
