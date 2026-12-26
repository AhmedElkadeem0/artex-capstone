#!/usr/bin/env python3
"""Deterministic XSS proof for CNC 418, using a real browser.

A reflected string in a response is NOT proof that script executed. This tool
opens a page in headless Chrome with a setter installed on ``window.osm``; only
JavaScript that actually RAN can assign to it. The agent puts a payload that
evaluates ``osm = A*B`` where it believes script executes, and this tool reports
whether the product came back. A reflected (non-executing) payload can never
trigger the setter, so a PROVEN verdict is deterministic, not a heuristic.

The ``window.osm`` setter hook and its ``osmSaw`` CDP binding are copied verbatim
from osm's browser harness (MIT-licensed,
https://github.com/Limbo0x01/osm, Copyright (c) 2026 Limbo0x01 and the osm
contributors) — see the MIT notice reproduced below. The surrounding CDP-pipe
plumbing here is written fresh for the capstone and trimmed to the single
XSS-proof path (no crawling); it follows the structure of osm's browser.py.

    MIT License
    Copyright (c) 2026 Limbo0x01 and the osm contributors
    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction... (full text: capstone/LICENSES/osm-MIT.txt)

Usage:
  python3 capstone/xss_prove.py \
      --url 'http://172.27.0.3:8000/search?q=<img src=x onerror={{PROOF}}>' \
      [--cookie pl_store_session=abc ...] [--header 'Authorization: Bearer x' ...] \
      [--store-url URL --store-method POST --store-body '...'] [--timeout 12]

Put the marker {{PROOF}} where executing JS goes. Exit 0 = PROVEN, 2 = NOT PROVEN,
1 = error. Prints a JSON verdict on stdout. Zero third-party deps; needs Chrome.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from select import select
from urllib.parse import urlparse

MARKER = "{{PROOF}}"

# --- verbatim from osm (browser.py), attributed above ----------------------
# in every document and frame, before its own code: a page may move on right
# after the script ran
HOOK = "Object.defineProperty(window, 'osm', {configurable: true, set: v => osmSaw(self.origin + ' ' + v)})"
# ---------------------------------------------------------------------------


def find_chrome() -> str:
    for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"):
        p = shutil.which(b)
        if p:
            return p
    raise RuntimeError("no Chrome/Chromium found; install one to prove XSS in a browser")


def origin_of(raw: str) -> str:
    u = urlparse(raw)
    host = (u.hostname or "").lower()
    port = u.port
    if port and not ((u.scheme == "http" and port == 80) or (u.scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    return f"{u.scheme}://{host}"


def store_payload(method: str, url: str, body: str, headers: dict[str, str]) -> str:
    """Send the request that stores a payload (stored-XSS setup). Returns a note."""
    data = body.encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return f"store request {method} {url} -> HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return f"store request {method} {url} -> HTTP {exc.code}"


class CDP:
    """Minimal Chrome DevTools Protocol client over the --remote-debugging-pipe
    (fds 3/4, NUL-delimited JSON). Fresh plumbing; mirrors osm/browser.py layout."""

    def __init__(self, chrome: str):
        self._to_r, self._to_w = os.pipe()     # we write commands -> chrome fd 3
        self._from_r, self._from_w = os.pipe()  # chrome fd 4 -> we read answers
        self._n = 0
        self._buf = b""
        self._answers: dict[int, dict] = {}
        self._events: list[dict] = []

        def fds():  # chrome reads on 3, writes on 4
            a, b = os.dup(self._to_r), os.dup(self._from_w)
            a, b = os.dup2(a, 60), os.dup2(b, 61)
            os.dup2(a, 3), os.dup2(b, 4)

        self._proc = subprocess.Popen(
            [chrome, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
             "--no-first-run", "--disable-background-networking", "--disable-sync",
             "--disable-extensions", "--window-size=1024,768", "--ignore-certificate-errors",
             "--user-data-dir=" + tempfile.mkdtemp(), "--remote-debugging-pipe", "about:blank"],
            close_fds=False, preexec_fn=fds,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.close(self._to_r)
        os.close(self._from_w)

    def send(self, method: str, params: dict | None = None, session: str | None = None) -> int:
        self._n += 1
        msg = {"id": self._n, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self._to_w, json.dumps(msg).encode() + b"\0")
        return self._n

    def _drain(self, timeout: float) -> None:
        if not select([self._from_r], [], [], timeout)[0]:
            return
        got = os.read(self._from_r, 1 << 20)
        if not got:
            raise RuntimeError("the browser ended")
        *msgs, self._buf = (self._buf + got).split(b"\0")
        for raw in msgs:
            if not raw:
                continue
            m = json.loads(raw)
            if "id" in m:
                self._answers[m["id"]] = m
            else:
                self._events.append(m)

    def call(self, method: str, params: dict | None = None, session: str | None = None, wait: float = 15) -> dict:
        i = self.send(method, params, session)
        end = time.time() + wait
        while time.time() < end:
            self._drain(min(0.2, max(0, end - time.time())))
            if i in self._answers:
                r = self._answers.pop(i)
                if "result" not in r:
                    raise RuntimeError(f"CDP {method} failed: {json.dumps(r)[:200]}")
                return r["result"]
        raise RuntimeError(f"CDP {method} timed out")

    def pump(self, seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end:
            self._drain(min(0.2, max(0, end - time.time())))

    def take_events(self) -> list[dict]:
        ev, self._events = self._events, []
        return ev

    def close(self) -> None:
        try:
            self._proc.kill()
            self._proc.wait(timeout=5)
        except Exception:
            pass
        for fd in (self._to_w, self._from_r):
            try:
                os.close(fd)
            except OSError:
                pass


def prove(url: str, cookies: list[tuple[str, str]], headers: dict[str, str], timeout: float) -> dict:
    a, b = random.randint(1000, 9999), random.randint(1000, 9999)
    script, want = f"osm={a}*{b}", str(a * b)
    view = url.replace(MARKER, script)
    page_origin = origin_of(view)
    verdict = {
        "proven": False, "url": view, "origin": page_origin,
        "expected_product": want, "seen": None, "note": "",
    }
    chrome = find_chrome()
    cdp = CDP(chrome)
    try:
        target = cdp.call("Target.createTarget", {"url": "about:blank"}, wait=30)["targetId"]
        page = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        cdp.call("Page.enable", session=page)
        cdp.call("Runtime.enable", session=page)
        cdp.call("Network.enable", session=page)
        cdp.call("Runtime.addBinding", {"name": "osmSaw"}, session=page)
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": HOOK}, session=page)
        if headers:
            cdp.call("Network.setExtraHTTPHeaders", {"headers": headers}, session=page)
        for name, value in cookies:
            cdp.call("Network.setCookie", {"name": name, "value": value, "url": page_origin}, session=page)
        cdp.send("Page.navigate", {"url": view}, session=page)
        end = time.time() + timeout
        while time.time() < end and verdict["seen"] is None:
            cdp.pump(0.3)
            for m in cdp.take_events():
                if m.get("method") == "Runtime.bindingCalled":
                    who, _, what = m["params"].get("payload", "").partition(" ")
                    # a frame without this site's rights doesn't count
                    if who == page_origin:
                        verdict["seen"] = what
                elif m.get("method") == "Page.javascriptDialogOpening":
                    cdp.send("Page.handleJavaScriptDialog", {"accept": True}, session=page)
        if verdict["seen"] == want:
            verdict["proven"] = True
            verdict["note"] = f"the browser executed {script} and window.osm received {want}"
        elif verdict["seen"] is not None:
            verdict["note"] = f"a script set window.osm to {verdict['seen']!r}, not the expected {want}"
        else:
            verdict["note"] = "no script assigned to window.osm: the payload did not execute (reflected only, blocked by CSP, or needs a click)"
        return verdict
    finally:
        cdp.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prove XSS deterministically in a real browser.")
    parser.add_argument("--url", required=True, help=f"victim GET URL containing the {MARKER} marker")
    parser.add_argument("--cookie", action="append", default=[], help="name=value (repeatable)")
    parser.add_argument("--header", action="append", default=[], help="'Key: Value' (repeatable)")
    parser.add_argument("--store-url", help="for stored XSS: URL to send the storing request to first")
    parser.add_argument("--store-method", default="POST")
    parser.add_argument("--store-body", default="", help=f"body for the storing request (use {MARKER})")
    parser.add_argument("--timeout", type=float, default=12.0)
    args = parser.parse_args(argv)

    if MARKER not in args.url and not (args.store_url and MARKER in (args.store_body + (args.store_url or ""))):
        print(json.dumps({"error": f"put {MARKER} where executing JS goes"}))
        return 1

    cookies = []
    for c in args.cookie:
        name, _, value = c.partition("=")
        if name:
            cookies.append((name, value))
    headers = {}
    for h in args.header:
        k, _, v = h.partition(":")
        if k.strip():
            headers[k.strip()] = v.strip()

    store_note = ""
    if args.store_url:
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        script = f"osm={a}*{b}"
        store_note = store_payload(
            args.store_method,
            args.store_url.replace(MARKER, script),
            args.store_body.replace(MARKER, script),
            headers,
        )

    try:
        verdict = prove(args.url, cookies, headers, args.timeout)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"error": str(exc), "store": store_note}))
        return 1
    if store_note:
        verdict["store"] = store_note
    print(json.dumps(verdict, indent=2))
    return 0 if verdict["proven"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
