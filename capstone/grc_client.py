#!/usr/bin/env python3
"""Client bridge between ARTEX (CNC 418) and the GRC platform (CNC 419).

Implements both mandatory Red <-> GRC interfaces specified in the capstone handout:
  1. Inbound  : ``GET  /api/v1/assets/profile`` (asset criticality & resilience context)
  2. Outbound : ``POST /api/v1/findings``       (verified findings & multi-step chains)

Includes deterministic risk-based asset prioritization, idempotency keys,
bounded exponential backoff retries, strict schema validation, and clean
failure handling when the GRC API is temporarily unavailable.

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from capstone.exporter import REQUIRED_FINDING_FIELDS, validate_exercise_run_id

REQUIRED_ASSET_FIELDS = (
    "asset_id",
    "ip_or_url",
    "criticality_tier",
    "mtd_minutes",
    "rpo_minutes",
    "applicable_standards",
)

# Word tiers are the team's early mock vocabulary; the live GRC platform
# (asset-profiles.v2) publishes criticality_tier as an integer 1-4, where 1 is
# the most critical. tier_rank() accepts either so the bridge talks to both.
CRITICALITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def tier_rank(value: Any) -> int:
    """Return a sort rank (lower = higher priority) for a word or integer tier."""
    if isinstance(value, bool):  # guard: bool is an int subclass
        raise ValueError(f"invalid criticality_tier: {value!r}")
    if isinstance(value, int):
        if 1 <= value <= 4:
            return value
        raise ValueError(f"criticality_tier out of range 1-4: {value!r}")
    text = str(value).strip().lower()
    if text.isdigit() and 1 <= int(text) <= 4:
        return int(text)
    if text in CRITICALITY_RANK:
        return CRITICALITY_RANK[text]
    raise ValueError(f"unknown criticality_tier: {value!r}")


def validate_asset_profile(asset: dict[str, Any]) -> None:
    """Ensure a single GRC asset profile carries every required field and valid types."""
    for field in REQUIRED_ASSET_FIELDS:
        if field not in asset:
            raise ValueError(f"Asset profile {asset.get('asset_id', '?')} missing field: {field}")
    tier_rank(asset["criticality_tier"])  # raises on an unknown/out-of-range tier
    if not isinstance(asset["mtd_minutes"], (int, float)) or asset["mtd_minutes"] <= 0:
        raise ValueError(f"Asset {asset['asset_id']} mtd_minutes must be > 0")
    if not isinstance(asset["rpo_minutes"], (int, float)) or asset["rpo_minutes"] < 0:
        raise ValueError(f"Asset {asset['asset_id']} rpo_minutes must be >= 0")
    if not isinstance(asset["applicable_standards"], list):
        raise ValueError(f"Asset {asset['asset_id']} applicable_standards must be a list")


# Classification/identity fields every finding must carry, in either the early
# bundle shape or the live finding.v1.json shape.
BASE_FINDING_FIELDS = (
    "finding_id",
    "exercise_run_id",
    "target_asset",
    "cwe_id",
    "stride_category",
    "mitre_technique_id",
    "cvss_vector",
    "exploit_status",
)


def validate_finding_payload(finding: dict[str, Any]) -> None:
    """Validate a finding before sending to GRC, accepting both the early bundle
    shape (``chain.steps``) and the live finding.v1.json shape (``chain_steps``)."""
    for field in BASE_FINDING_FIELDS:
        if field not in finding:
            raise ValueError(
                f"Finding {finding.get('finding_id', '?')} missing required field: {field}"
            )
    validate_exercise_run_id(str(finding["exercise_run_id"]))
    # Proof must be present in one of the two accepted shapes.
    has_v1_chain = isinstance(finding.get("chain_steps"), list) and finding["chain_steps"]
    has_bundle_chain = isinstance(finding.get("chain"), dict) and isinstance(
        finding["chain"].get("steps"), list
    )
    if not (has_v1_chain or has_bundle_chain or isinstance(finding.get("verified_poc"), dict)):
        raise ValueError(
            f"Finding {finding['finding_id']} needs verified_poc or chain_steps/chain.steps"
        )


def _normalize_findings(bundle: Any) -> tuple[str, list[dict[str, Any]]]:
    """Return (exercise_run_id, findings) from either a bundle object with a
    ``findings`` array or a plain array of finding.v1.json objects."""
    if isinstance(bundle, list):
        findings = bundle
        if not findings:
            raise ValueError("findings array is empty")
        run_id = str(findings[0].get("exercise_run_id", ""))
    elif isinstance(bundle, dict):
        findings = bundle.get("findings", [])
        run_id = str(bundle.get("exercise_run_id") or (findings[0].get("exercise_run_id") if findings else ""))
    else:
        raise ValueError("bundle must be an object or an array of findings")
    return validate_exercise_run_id(run_id), findings


def prioritize_assets(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order assets by GRC risk priority (criticality, MTD, RPO, regulatory breadth)."""
    for a in assets:
        validate_asset_profile(a)
    return sorted(
        assets,
        key=lambda a: (
            tier_rank(a["criticality_tier"]),
            float(a["mtd_minutes"]),
            float(a["rpo_minutes"]),
            -len(a["applicable_standards"]),
            str(a["asset_id"]),
        ),
    )


def build_task_priority_brief(assets: list[dict[str, Any]], exercise_run_id: str) -> str:
    """Render prioritized GRC context as a concise prompt/brief for an ARTEX task."""
    run_id = validate_exercise_run_id(exercise_run_id)
    ordered = prioritize_assets(assets)
    lines = [
        f"GRC Asset Priority Context (Exercise Run: {run_id})",
        "Prioritize testing strictly in the order below (authorized lab scope only):",
        "",
    ]
    for rank, asset in enumerate(ordered, start=1):
        standards = ", ".join(asset["applicable_standards"]) or "none"
        lines.append(
            f"{rank}. [{str(asset['criticality_tier']).upper()}] {asset['asset_id']} "
            f"({asset['ip_or_url']}) — MTD: {asset['mtd_minutes']}m, "
            f"RPO: {asset['rpo_minutes']}m, Standards: {standards}"
        )
    return "\n".join(lines)


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    retries: int = 3,
    backoff_base: float = 0.25,
) -> tuple[int, dict[str, Any]]:
    """Execute a JSON HTTP request with bounded retry on network/5xx errors."""
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body_text) if body_text else {"error": exc.reason}
            except json.JSONDecodeError:
                parsed = {"error": body_text or str(exc.reason)}
            # Do not retry deterministic client errors (4xx except 429).
            if 400 <= exc.code < 500 and exc.code != 429:
                return exc.code, parsed
            last_err = RuntimeError(f"HTTP {exc.code} from {url}: {parsed}")
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_err = exc

        if attempt < retries - 1:
            time.sleep(backoff_base * (2 ** attempt))

    raise RuntimeError(f"GRC request failed after {retries} attempts ({method} {url}): {last_err}")


def fetch_asset_profiles(
    base_url: str,
    timeout: float = 10.0,
    retries: int = 3,
    exercise_run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch and prioritize asset criticality profiles from GRC."""
    url = base_url.rstrip("/") + "/api/v1/assets/profile"
    headers = {}
    if exercise_run_id:
        headers["X-Exercise-Run-ID"] = validate_exercise_run_id(exercise_run_id)
    status, body = _http_json("GET", url, headers=headers, timeout=timeout, retries=retries)
    if status != 200:
        raise RuntimeError(f"GET {url} returned HTTP {status}: {body}")
    assets = body.get("assets") if isinstance(body, dict) else body
    if not isinstance(assets, list):
        raise ValueError(f"Unexpected asset profile response shape from {url}")
    return prioritize_assets(assets)


def post_findings(
    base_url: str,
    bundle: Any,
    timeout: float = 10.0,
    retries: int = 3,
    token: str | None = None,
) -> dict[str, Any]:
    """Deliver each finding to ``POST /api/v1/findings``.

    ``bundle`` may be the early bundle object (``{"findings": [...]}``) or a
    plain array of finding.v1.json objects, as emitted by ARTEX's ``grc-json``
    export. ``token`` is the GRC service token sent as ``Authorization: Bearer``;
    the live GRC platform requires it, the local mock ignores it.
    """
    url = base_url.rstrip("/") + "/api/v1/findings"
    run_id, findings = _normalize_findings(bundle)
    results = []
    counts = {"accepted": 0, "duplicate": 0, "rejected": 0}

    for finding in findings:
        validate_finding_payload(finding)
        headers = {
            "X-Exercise-Run-ID": run_id,
            "Idempotency-Key": str(finding["finding_id"]),
        }
        if token:
            headers["Authorization"] = "Bearer " + token
        status, body = _http_json(
            "POST",
            url,
            payload=finding,
            headers=headers,
            timeout=timeout,
            retries=retries,
        )
        if status in (200, 201, 202):
            if body.get("duplicate"):
                counts["duplicate"] += 1
                outcome = "duplicate"
            else:
                counts["accepted"] += 1
                outcome = "accepted"
        else:
            counts["rejected"] += 1
            outcome = "rejected"
        results.append(
            {
                "finding_id": finding["finding_id"],
                "http_status": status,
                "outcome": outcome,
                "response": body,
            }
        )

    return {
        "target_url": url,
        "exercise_run_id": run_id,
        "total": len(results),
        "counts": counts,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CNC 418 Red Team <-> CNC 419 GRC API bridge.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pull = sub.add_parser("pull", help="Fetch and prioritize GRC asset profiles")
    p_pull.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_pull.add_argument("--exercise-run-id", default="EX-2026-PURPLELEDGER-001")
    p_pull.add_argument("--out-brief", type=Path, help="Optional path to save priority brief")

    default_token = os.getenv("GRC_RED_TOKEN") or None
    p_push = sub.add_parser("push", help="Post exported findings (grc-json array or bundle) to GRC")
    p_push.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_push.add_argument("--bundle", type=Path, required=True, help="Path to exported findings JSON")
    p_push.add_argument("--token", default=default_token, help="GRC service token (or env GRC_RED_TOKEN)")

    p_sync = sub.add_parser("sync", help="Run full pull + push round-trip against GRC")
    p_sync.add_argument("--grc-url", required=True, help="Base URL of GRC API")
    p_sync.add_argument("--bundle", type=Path, required=True, help="Path to exported findings JSON")
    p_sync.add_argument("--token", default=default_token, help="GRC service token (or env GRC_RED_TOKEN)")

    args = parser.parse_args(argv)
    if args.command == "pull":
        assets = fetch_asset_profiles(args.grc_url, exercise_run_id=args.exercise_run_id)
        brief = build_task_priority_brief(assets, args.exercise_run_id)
        if args.out_brief:
            args.out_brief.parent.mkdir(parents=True, exist_ok=True)
            args.out_brief.write_text(brief + "\n", encoding="utf-8")
        print(brief)
        return 0

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    run_id, _ = _normalize_findings(bundle)
    if args.command == "sync":
        assets = fetch_asset_profiles(args.grc_url, exercise_run_id=run_id)
        print(build_task_priority_brief(assets, run_id))
        print()

    summary = post_findings(args.grc_url, bundle, token=args.token)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["counts"]["rejected"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
