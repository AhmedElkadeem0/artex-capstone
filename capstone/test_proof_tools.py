"""Tests for the CNC 418 proof tools: the OOB sink and the XSS prover."""

from __future__ import annotations

import html
import json
import shutil
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from capstone import xss_prove
from capstone.oob_sink import create_server


class TestOOBSink(unittest.TestCase):
    def setUp(self) -> None:
        self.srv, self.state = create_server("127.0.0.1", 0, "http://oob-sink:9000")
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=2)

    def _get(self, path: str):
        with urllib.request.urlopen(self.base + path, timeout=4) as r:
            return r.status, json.loads(r.read().decode())

    def test_mint_callback_poll(self) -> None:
        status, minted = self._get("/new?label=ssrf-orders")
        self.assertEqual(status, 200)
        token = minted["token"]
        self.assertEqual(minted["url"], f"http://oob-sink:9000/cb/{token}")

        # A target server "calls back" the minted address.
        with urllib.request.urlopen(f"{self.base}/cb/{token}?from=orders", timeout=4) as r:
            self.assertEqual(r.status, 200)

        _, hits = self._get("/hits?token=" + token)
        self.assertEqual(len(hits["hits"]), 1)
        hit = hits["hits"][0]
        self.assertEqual(hit["token"], token)
        self.assertEqual(hit["method"], "GET")
        self.assertEqual(hit["label"], "ssrf-orders")
        self.assertIn("/cb/" + token, hit["path"])

    def test_root_catch_all(self) -> None:
        # A request to the fixed ssrf_verification_url path (no token) is recorded.
        with urllib.request.urlopen(f"{self.base}/ssrf-check", timeout=4):
            pass
        _, hits = self._get("/hits?token=_root")
        self.assertTrue(any(h["token"] == "_root" for h in hits["hits"]))

    def test_post_callback_records_body(self) -> None:
        _, minted = self._get("/new")
        token = minted["token"]
        req = urllib.request.Request(
            f"{self.base}/cb/{token}", data=b"<xxe>data</xxe>", method="POST"
        )
        with urllib.request.urlopen(req, timeout=4):
            pass
        _, hits = self._get("/hits?token=" + token)
        self.assertEqual(hits["hits"][0]["method"], "POST")
        self.assertIn("xxe", hits["hits"][0]["body"])


def _reflect_server() -> tuple[ThreadingHTTPServer, int]:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: ANN002
            pass

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)
            q = (parse_qs(u.query).get("q") or [""])[0]
            if u.path == "/vuln":
                body = f"<html><body>results for {q}</body></html>"            # raw reflect
            else:
                body = f"<html><body>results for {html.escape(q)}</body></html>"  # escaped
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    return srv, srv.server_address[1]


@unittest.skipUnless(
    any(shutil.which(b) for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")),
    "no Chrome/Chromium available to prove XSS in a browser",
)
class TestXSSProver(unittest.TestCase):
    def setUp(self) -> None:
        self.srv, self.port = _reflect_server()
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=2)

    def test_executing_payload_is_proven(self) -> None:
        url = f"http://127.0.0.1:{self.port}/vuln?q=<img src=x onerror={{{{PROOF}}}}>"
        v = xss_prove.prove(url, cookies=[], headers={}, timeout=25)
        self.assertTrue(v["proven"], v)
        self.assertEqual(v["seen"], v["expected_product"])

    def test_reflected_only_is_not_proven(self) -> None:
        url = f"http://127.0.0.1:{self.port}/safe?q=<img src=x onerror={{{{PROOF}}}}>"
        v = xss_prove.prove(url, cookies=[], headers={}, timeout=15)
        self.assertFalse(v["proven"], v)
        self.assertIsNone(v["seen"])


if __name__ == "__main__":
    unittest.main()
