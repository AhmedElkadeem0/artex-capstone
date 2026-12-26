# CNC 418 Capstone Integration Modules

Custom engineering modules added on top of ARTEX for the Integrated Cybersecurity Capstone (**CNC 418** Red Team ↔ **CNC 411** Blue Team ↔ **CNC 419** GRC).

## Architecture

```mermaid
flowchart LR
    GRC["CNC 419 GRC (or mock_grc_server.py)"] -->|"GET /api/v1/assets/profile"| Client["grc_client.py"]
    Client -->|"Prioritized Task Brief"| ARTEX["ARTEX (Red Team)"]
    ARTEX -->|"X-Exercise-Run-ID header (egress-proxy)"| Target["Isolated Lab Target"]
    ARTEX -->|"PostgreSQL findings + traffic bindings"| Exporter["exporter.py"]
    Exporter -->|"findings.json + findings.sarif (2.1.0)"| Client
    Client -->|"POST /api/v1/findings (idempotent)"| GRC
    Exporter -->|"SARIF 2.1.0 + JSON PoCs (with chains)"| Blue["CNC 411 Blue Team"]
```

## Components

| File | Purpose |
|---|---|
| `sandbox/proxy.go` + `cmd/artex-egress-proxy/main.go` | Validates `ARTEX_EXERCISE_RUN_ID` (`^[A-Za-z0-9._-]{1,80}$`) and injects `X-Exercise-Run-ID` on outbound HTTP requests. |
| `sandbox/exercise_run_id_test.go` | Go unit tests for `ValidExerciseRunID` and outbound header injection. |
| `sandbox/labscope.go` | Compiled-in hard Target Allowlist (`ARTEX_LAB_LOCKDOWN`): clamps every egress decision to the lab ranges 127.0.0.0/8, ::1, 172.27.0.0/16. No task scope or UI action can widen it. |
| `report/peers.go` + `server` export | **Authoritative** verified-only export, run in-process so evidence is decrypted: emits `grc-json` (GRC `finding.v1.json`) and `blue-json` (Blue `findings.schema.json`) with UUID ids, single-value STRIDE, `T####`-or-null MITRE, valid CVSS, replayable PoCs, and `evidence:<id>` refs. No secrets leave the server. |
| `capstone/exporter.py` | Offline/legacy exporter (ARTEX-native CNC 418 bundle + SARIF 2.1.0). It reads Postgres directly and so sees **encrypted** evidence heads — use the server's `grc-json`/`blue-json` formats for GRC/Blue conformance. |
| `capstone/grc_client.py` | Pulls `GET /api/v1/assets/profile` (integer tiers 1–4 or legacy words), ranks targets by criticality/MTD/RPO/standards, and pushes `POST /api/v1/findings` with a `Bearer` service token, retries, and idempotency keys. Accepts both the legacy bundle and the `grc-json` array. |
| `capstone/oob_sink.py` + `oob-sink.compose.yaml` | Out-of-band interaction sink for **SSRF / XXE** proof. Runs on `purpleledger-target` as `http://oob-sink:9000`; mints one-time callback URLs, records every target callback, and exposes `/hits` for correlation. `stack.sh` seeds it into `ssrf_verification_url`. Patterned on osm's `prove_callback`. |
| `capstone/xss_prove.py` | Deterministic **XSS** proof in headless Chrome: installs a `window.osm` setter so only script that truly executed can report back `osm=A*B`. A reflected-only payload can never trigger it. Borrows osm's `window.osm` hook verbatim (MIT, `capstone/LICENSES/osm-MIT.txt`). |
| `capstone/mock_grc_server.py` | Lightweight stdlib mock CNC 419 GRC API server with duplicate handling and per-asset risk scoring. |
| `capstone/mocks/assets_profile.json` | Synthetic enterprise asset criticality profiles matching the capstone schema. |
| `capstone/exports/` | Pre-exported synthetic lab outputs (`task2-findings.json`, …) plus schema-validated reference samples `grc-findings.sample.json` and `blue-findings.sample.json`. |

## Quick Usage

### 1. Run all unit & integration tests
```bash
# Python tests (exporter + GRC bridge + mock server)
python3 -m unittest -v capstone/test_exporter.py capstone/test_grc_bridge.py

# Go tests (inside Go container if Go is not installed locally)
go test -v ./sandbox -run ExerciseRunID
```

### 2. Export ARTEX findings to JSON + SARIF 2.1.0
```bash
python3 capstone/exporter.py \
  --task-id 2 \
  --exercise-run-id EX-2026-PURPLELEDGER-001 \
  --asset-map 172.27.0.3:8000=pl-store-vulnerable \
  --out-json capstone/exports/task2-findings.json \
  --out-sarif capstone/exports/task2-findings.sarif
```

### 2b. Bring up the isolated lab + ARTEX stack
```bash
./capstone/stack.sh build   # once, and after switching host architecture
./capstone/stack.sh up       # start ARTEX + the 3 lab targets
./capstone/stack.sh status   # show target IPs on purpleledger-target
```
Target image platform is auto-selected from `uname -m` (amd64 on x86_64, arm64
on Apple Silicon), so the labs build and run **natively** rather than under qemu
emulation. Override with `LAB_PLATFORM=linux/amd64 ./capstone/stack.sh build`.

### 3. Run the mock GRC server & full Red ↔ GRC round-trip
```bash
# Terminal 1
python3 capstone/mock_grc_server.py --port 8090

# Terminal 2 — Pull prioritized asset profiles & push Task #2 findings
python3 capstone/grc_client.py sync \
  --grc-url http://127.0.0.1:8090 \
  --bundle capstone/exports/task2-findings.json

# Inspect ingested findings & risk score per asset
curl -sS http://127.0.0.1:8090/api/v1/findings | python3 -m json.tool
```

When connecting to the real CNC 419 GRC service, replace `--grc-url http://127.0.0.1:8090` with the peer GRC API base URL **and supply the Red service token** (`--token`, or env `GRC_RED_TOKEN`), which GRC requires on `POST /api/v1/findings`.

## Deterministic exploitation proof

A reflected string or a 200 response is not proof. These tools produce evidence
that only a real exploit can produce, which is what the in-server verifier and
the peer exports require.

**XSS** — `capstone/xss_prove.py` opens the page in headless Chrome with a setter
on `window.osm`; the agent's payload evaluates `osm = A*B` where it thinks script
runs, and only an executed payload makes the product come back:
```bash
python3 capstone/xss_prove.py \
  --url 'http://172.27.0.3:8000/search?q=<img src=x onerror={{PROOF}}>' \
  --cookie pl_store_session=... --timeout 15
# -> {"proven": true, "expected_product":"...", "seen":"..."}   exit 0 = PROVEN
```
Stored XSS: add `--store-url/--store-method/--store-body` to plant the payload
first, then it opens `--url` as the victim.

**SSRF / XXE** — `stack.sh up` starts the OOB sink and seeds its address into
`ssrf_verification_url`. The agent points the target's server at that fixed URL
(used verbatim, per ARTEX's SSRF policy); when the target's own server calls back,
the sink records it:
```bash
# After the agent triggers SSRF/XXE, read what called back:
docker exec purpleledger-oob-sink-oob-sink-1 \
  python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9000/hits').read().decode())"
```
A hit from the target's IP is the out-of-band proof; a direct request from ARTEX
alone is not (ARTEX's policy requires correlated target-side evidence).

> Full DNS-based OAST (ARTEX's `dnslog` client, which polls an external
> interactsh-style server over DNS) is a separate follow-up; this HTTP sink
> covers the PurpleLedger lab's HTTP-based SSRF/XXE.

## Verified GRC / Blue export (authoritative path)

GRC and Blue only accept **verified, replayable** findings, and the proof
evidence is encrypted at rest — only ARTEX's own server process can decrypt it.
So the conformant bundles come from the running server, not the offline Python
exporter. From the Findings page export dialog (or the API) choose:

- **`grc-json`** → an array of `team/shared/schemas/finding.v1.json` objects
  (CNC 419). Verified-only, UUID `finding_id`/`exercise_run_id`, single-value
  lowercase `stride_category`, `mitre_technique_id` = `T####` or `null`,
  valid CVSS 3.1, `verified_poc` + non-empty `chain_steps`, `evidence:<id>` refs.
- **`blue-json`** → an array of `contracts/findings.schema.json` objects
  (CNC 411): replayable `verified_poc.request`/`success.body_contains` (or
  `chain_steps`), carrying `mitre_aml_id` for AI/ML findings.

```bash
# Pull GRC asset priorities, then export + push the verified GRC bundle.
curl -sS 'http://127.0.0.1:PORT/api/findings/export?scope=all&format=grc-json' \
  -o capstone/exports/grc-findings.json
python3 capstone/grc_client.py push \
  --grc-url https://grc.example \
  --bundle capstone/exports/grc-findings.json \
  --token "$GRC_RED_TOKEN"
```

### Lab target → GRC asset mapping
GRC validates `target_asset` and every chain `asset_id` against its published
inventory, which does **not** list the PurpleLedger lab hosts. `report/peers.go`
therefore maps lab roles to the closest registered asset by role:

| Lab target | GRC `asset_id` |
|---|---|
| storefront / `172.27.0.3` | `merchant-portal` |
| AI assistant / `172.27.0.5` | `support-assistant` |
| mobile channel / `172.27.0.6` | `merchant-portal` |

Edit `grcAssetByHost` in `report/peers.go` if the GRC registry changes.

## AI model (for the GRC AI register)
ARTEX is model-agnostic: the agent LLM is whatever the `.env` `LLM_*` settings
point at (any OpenAI-compatible endpoint), so **record the exact provider/model
your run configured** — it is not hard-coded in the repo. (`qwen3:4b-instruct`,
bundled via Ollama, is the model for the *practice chatbot target*, not
necessarily the pentest agent.) What the register can state with certainty:
- **Autonomy / scope:** the agent plans and launches its own tool calls
  (turbo/auto-approve within operator scope), but every outbound request is
  clamped to the hard lab allowlist (`ARTEX_LAB_LOCKDOWN`, `sandbox/labscope.go`)
  — it cannot reach university or public hosts.
- **Data it receives:** target HTTP responses, tool output, and task context;
  no secrets are placed in exports (evidence heads are decrypted only in-process
  and never emitted).
- **Prompt-injection guard:** untrusted page/tool content is wrapped in a
  nonce-framed data envelope ("data, not instructions") — advisory, not a hard
  control.
- **Verification gate:** a finding is exported to GRC/Blue only after the
  in-server verifier marks it `verified` (POE ≥ 3 with quoted evidence).

## Live `X-Exercise-Run-ID` Tagging
Set in `.env` and rebuild `artex-runner` + `artex-egress-proxy`:
```env
ARTEX_EXERCISE_RUN_ID=EX-2026-PURPLELEDGER-001
```
