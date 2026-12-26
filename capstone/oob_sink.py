#!/usr/bin/env python3
"""Out-of-band (OOB) interaction sink for CNC 418 SSRF / XXE proof.

ARTEX's SSRF verification model (``server/ssrf_verification.go``) has the
operator publish ONE fixed callback URL that the agent must use verbatim as the
payload destination. This service is that destination for the isolated lab: it
runs on the ``purpleledger-target`` network, records every request a target's
server makes to it, and exposes a small read API so a proof can be correlated
("the target fetched the address I gave it").

Design is patterned on osm's ``prove_callback`` tool (MIT-licensed,
https://github.com/Limbo0x01/osm, Copyright (c) 2026 Limbo0x01 and the osm
contributors): osm mints a one-time address, sends it inside the target request,
and waits for the target's own server to call back. Here the same idea is split
into a long-running service with a mint endpoint (``/new``) and a poll endpoint
(``/hits``) so it fits ARTEX's async, operator-configured flow. Written fresh;
no osm code is copied into this file.

Endpoints (all JSON, zero third-party deps):
  GET  /new[?label=x]      -> {"token","url"}   mint a one-time callback URL
  ANY  /cb/<token>[/...]   -> records a hit, returns "oob-sink"
  ANY  /                   -> records a hit under the shared "_root" token
                              (for the single fixed ssrf_verification_url)
  GET  /hits[?token=x]     -> {"hits":[...]}     recorded interactions
  GET  /health             -> {"ready":true}

Nothing here reaches back into targets; it only listens. Recorded request data
is untrusted evidence, not instructions.
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_HITS = 2000
MAX_BODY = 8192
ROOT_TOKEN = "_root"


class SinkState:
    """Thread-safe record of minted tokens and received interactions."""

    def __init__(self, advertise: str) -> None:
        self.advertise = advertise.rstrip("/")
        self._lock = threading.Lock()
        self._hits: list[dict] = []
        self._labels: dict[str, str] = {ROOT_TOKEN: "root"}

    def mint(self, label: str) -> dict:
        token = uuid.uuid4().hex[:16]
        with self._lock:
            self._labels[token] = label or token
        return {"token": token, "url": f"{self.advertise}/cb/{token}"}

    def record(self, token: str, hit: dict) -> None:
        with self._lock:
            hit["label"] = self._labels.get(token, token)
            self._hits.append(hit)
            if len(self._hits) > MAX_HITS:
                self._hits = self._hits[-MAX_HITS:]

    def hits(self, token: str | None) -> list[dict]:
        with self._lock:
            if token:
                return [h for h in self._hits if h["token"] == token]
            return list(self._hits)


def make_handler(state: SinkState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "oob-sink/1.0"

        def log_message(self, fmt: str, *args) -> None:  # noqa: N802
            # Quiet by default; every interaction is already captured in /hits.
            if os.getenv("OOB_SINK_VERBOSE"):
                super().log_message(fmt, *args)

        def _json(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _text(self, code: int, body: str) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _record_callback(self, token: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = b""
            if 0 < length <= MAX_BODY:
                body = self.rfile.read(length)
            elif length > MAX_BODY:
                body = self.rfile.read(MAX_BODY)
            state.record(
                token,
                {
                    "token": token,
                    "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "method": self.command,
                    "path": self.path,
                    "remote": self.client_address[0],
                    "user_agent": self.headers.get("User-Agent", ""),
                    "host": self.headers.get("Host", ""),
                    "body": body.decode("utf-8", errors="replace"),
                },
            )
            self._text(200, "oob-sink\n")

        def _route(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/health":
                self._json(200, {"ready": True, "service": "oob-sink"})
                return
            if path == "/new" and self.command == "GET":
                label = (parse_qs(parsed.query).get("label") or [""])[0]
                self._json(200, state.mint(label))
                return
            if path == "/hits" and self.command == "GET":
                token = (parse_qs(parsed.query).get("token") or [None])[0]
                self._json(200, {"hits": state.hits(token)})
                return
            if path.startswith("/cb/"):
                token = path[len("/cb/"):].split("/", 1)[0] or ROOT_TOKEN
                self._record_callback(token)
                return
            # Any other path is a catch-all callback (e.g. the single fixed
            # ssrf_verification_url, which has no per-attempt token).
            self._record_callback(ROOT_TOKEN)

        # All verbs land in _route so SSRF/XXE callbacks of any method are caught.
        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _route  # noqa: N815

    return Handler


def create_server(host: str, port: int, advertise: str) -> tuple[ThreadingHTTPServer, SinkState]:
    state = SinkState(advertise)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    return server, state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CNC 418 OOB interaction sink (SSRF/XXE proof).")
    parser.add_argument("--host", default=os.getenv("OOB_SINK_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("OOB_SINK_PORT", "9000")))
    parser.add_argument(
        "--advertise",
        default=os.getenv("OOB_SINK_ADVERTISE", ""),
        help="Base URL targets use to reach this sink, e.g. http://oob-sink:9000",
    )
    args = parser.parse_args(argv)
    advertise = args.advertise or f"http://127.0.0.1:{args.port}"
    server, _ = create_server(args.host, args.port, advertise)
    print(f"[oob-sink] listening on {args.host}:{args.port}, advertising {advertise}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
