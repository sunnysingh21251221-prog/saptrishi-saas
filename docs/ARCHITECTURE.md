# Saptrishi SaaS Framework - Architecture

This document describes the local MVP implementation, not a future roadmap. It complements `README.md` with the request lifecycle, threat model, verification semantics, failure policy, network layout, environment variables, and extension points.

---

## 1. Component responsibilities

| Component | Language | Responsibility | Trust posture |
|---|---|---|---|
| `go-gateway` | Go 1.22 module, built with Go 1.24 image | Public HTTP entry point, dashboard embedding, preset resolution, command execution, pipeline orchestration, timing, evidence assembly, PDF proxy | Orchestrator; treats upstream responses as untrusted until validated |
| `rust-guardian` | Rust, axum + tokio + serde | Closed allowlist pre-check and closed-world Pramana verification | Deterministic security gate; no model, no network, no randomness |
| `python-ai` | Python, FastAPI + requests + fpdf2 | Ollama prompt/response handling, model fallback, PDF generation | Untrusted model output producer; enforces an initial exact substring filter |
| Ollama | Host process outside Docker | Local inference with `saptrishi` primary and `qwen3.5:9b` fallback | External dependency; never allowed to execute or write |
| Browser | Static dashboard embedded in Go binary | Preset selection, result rendering, PDF download | Untrusted client; sends only preset IDs or commands |

Source of truth for presets is `go-gateway\main.go`. Source of truth for allowed commands is `rust-guardian\src\main.rs`. They must agree.

---

## 2. Request lifecycle

```text
Browser          go-gateway          rust-guardian       python-ai         Ollama host
   |                  |                    |                  |                |
   |-- GET / --------->|                    |                  |                |
   |<- embedded HTML -|                    |                  |                |
   |-- GET /healthz -->|--- GET /health --->|                  |                |
   |                  |--- GET /health --------------------->|                |
   |-- GET /api/presets                                                    |
   |<- preset list ----|                    |                  |                |
   |-- POST /api/audit -------------------->|                  |                |
   |  {preset_id}      |                    |                  |                |
   |                  |-- POST /pre-check ->|                  |                |
   |                  |<- allowed/reason ---|                  |                |
   |                  | exec without shell  |                  |                |
   |                  |-- POST /analyze --------------------->|                |
   |                  |                    |                  |-- generate --->|
   |                  |                    |                  |<- JSON --------|
   |                  |<- findings/summary --------------------|                |
   |                  |-- POST /verify ---->|                  |                |
   |                  |<- verified/dropped -|                  |                |
   |<- audit response -|                    |                  |                |
   |-- POST /api/report (last audit) ------>|                  |                |
   |                  |-- POST /report ---------------------->|                |
   |                  |<- PDF bytes --------------------------|                |
   |<- application/pdf |                    |                  |                |
```

### Step-by-step

1. **Dashboard load.** `GET /` serves `go-gateway/static/index.html` from the embedded filesystem, so the UI does not depend on the process working directory. The UI then calls `/healthz` and `/api/presets`.
2. **Preset resolution.** `POST /api/audit` accepts `preset_id` or `command`. For a preset ID, the gateway resolves the command from `auditPresets`; the client never supplies the command for a preset. With an explicit command, whitespace is collapsed and a matching preset label is attached when applicable.
3. **Fail-closed pre-check.** The gateway calls `POST http://rust-guardian:8001/pre-check` with `{ "command": "..." }`. If the call fails, nothing is executed and no model is called. If `allowed` is false, the pipeline stops with `BLOCKED`.
4. **Command execution.** `runCommand` splits the command with `strings.Fields`, then uses `exec.CommandContext(ctx, fields[0], fields[1:]...)`. There is no shell. stdout and stderr are captured in separate buffers, and stderr is appended to `raw_stdout` after a `--- STDERR ---` marker.
5. **Timeout handling.** The command context uses `AUDIT_TIMEOUT_SECONDS` (15 in compose). `WaitDelay` is 2 seconds. A timeout produces `exit_code: -1`, `timed_out: true`, and an `errors` entry, but any partial captured output still flows forward.
6. **Analysis.** The gateway calls `POST http://python-ai:8002/analyze` with `command`, `raw_stdout`, and `exit_code`. Per-call timeout is 240 seconds in the gateway; the Python Ollama request timeout is 180 seconds.
7. **Prompt contract.** Python truncates stdout to `MAX_STDOUT_CHARS`, builds a strict JSON prompt, and calls Ollama with `stream: false`, `format: "json"`, `temperature: 0.0`, `think: false`, and fixed seed 42. The model must return `{"summary": str, "findings": [{"claim": str, "pramana": str}]}` with at most six findings.
8. **Model resolution.** Candidates are the cached working model (if any), `OLLAMA_MODEL` (`saptrishi`), and `OLLAMA_FALLBACK_MODEL` (`qwen3.5:9b`). A 404 or known 400/500 model-not-found body advances to the next candidate. The working model is cached process-wide.
9. **Python-side filter.** `_normalize_result` strips each `pramana` and drops it unless it is an exact, case-sensitive substring of the supplied stdout. Duplicates are removed. Unparseable JSON or no usable findings yields `INSUFFICIENT_EVIDENCE`.
10. **Pramana gate.** The gateway calls `POST http://rust-guardian:8001/verify` with `raw_stdout` and `ai_findings`. Rust is the final authority and returns `verified_findings`, `dropped_count`, `total_received`, and `status`.
11. **Response assembly.** The gateway builds `auditResponse` with stable JSON field names, per-stage timings, `errors`, `analysis_status`, and `verification_status`. It returns HTTP 200 even for blocked or partial results.
12. **Report path.** The dashboard posts the last audit object to `/api/report`. The gateway maps an explicit subset of fields to `python-ai/post /report`, validates that the response starts with `%PDF`, and streams it with `Content-Disposition: attachment; filename="saptrishi_audit_report.pdf"`.

---

## 3. Threat model

### Assets

- Host process and filesystem integrity.
- Integrity of captured evidence.
- Integrity of findings and reports shown to the user.
- Availability of the local pipeline under slow or hostile model output.

### Trust boundaries

| Boundary | Inbound data | Handling |
|---|---|---|
| Browser to gateway | `preset_id`, `command` | JSON size limit, preset resolution, Rust allowlist |
| Gateway to Rust | Command string, findings with evidence | Exact policy checks; no model input |
| Gateway to Python | Captured stdout/stderr | Treated as evidence text, never interpreted as commands |
| Python to Ollama | Prompt containing evidence | Model output parsed as data only |
| Model to Python | JSON-ish text with claims/pramana | Strict extraction, type coercion, exact substring filter |
| Python to Rust | Proposed findings | Deterministic closed-world verification |
| Audit result to report | Verified findings and raw output | Explicit field mapping, PDF text sanitization, `%PDF` validation |

### Adversary examples

- A user sends `uname -a; rm -rf /` or `uname -a && curl evil`.
- A user asks for an unlisted binary such as `curl http://evil`.
- A model invents a port, hostname, or CVE not present in stdout.
- A model adds leading/trailing whitespace or changes capitalization in `pramana`.
- A slow or "thinking" model never terminates its answer.
- A compromised upstream returns non-JSON, huge bodies, or a non-PDF report payload.
- Terminal output itself contains ANSI escapes or hostile-looking text.

### Why chaining characters are blocked before execution

The security invariant is: **the exact string that was allowlisted is the exact program and arguments that will be executed**. Go does not use a shell, but the pre-check still rejects shell metacharacters before normalization and before process creation.

Blocked patterns, longest-first:

- `&&`, `||`, `;`, `|`
- `>`, `<`
- `$(`, backticks
- `\n`, `\r`
- `&`
- `\`, `"`, `'`

Reasons:

1. `;`, `&&`, `||`, `|`, `&`, and newlines could turn one approved prefix into multiple commands or a pipeline if any shell were introduced later.
2. `>` and `<` could write or read files outside the audit's purpose.
3. `$(...)` and backticks are command substitution in shells.
4. Quotes and backslashes create argument-boundary ambiguity. Even with `strings.Fields`, rejecting them prevents semantic drift between the allowlisted string and executed argv.
5. Blocking early gives one deterministic policy point. The check happens before normalization, before exec, and before any model call.

Allowlisting is closed-world: after whitespace normalization, the command must exactly equal one of the entries in `ALLOWED_COMMANDS`. There is no prefix match, glob, regex, or "safe-looking arguments" exception.

---

## 4. Deterministic Pramana verification

Rust implements the final rule in `verify_findings`:

```text
haystack = raw_stdout.to_lowercase()
pramana  = finding.pramana.trim()

grounded = pramana is not empty
           AND haystack is not empty
           AND haystack.contains(pramana.to_lowercase())
```

### Why these choices

- **Case-insensitive:** terminal headers, hostnames, tool versions, and model transcriptions vary in capitalization. Case folding removes noise without changing the characters of the evidence.
- **Trimmed:** models frequently emit leading/trailing spaces or newlines around quoted evidence. Trimming those boundaries does not change the substantive evidence.
- **Substring:** real evidence is often a line, a field, or a fragment rather than the entire stdout. A verbatim substring is precise and cheap to audit.
- **Deterministic:** no embeddings, fuzzy similarity, probabilistic threshold, or second model call. The same `(raw_stdout, findings)` pair always yields the same decision.
- **Auditable:** `dropped_count`, `total_received`, and `status` are returned so hallucinations are visible rather than silently discarded.

Python applies an earlier exact, case-sensitive, trimmed substring filter. Rust's case-insensitive check is the final gate; it is slightly more permissive, but Python controls which findings reach it. Both are closed-world checks, not semantic judgments.

Status rules:

- No verified findings: `INSUFFICIENT_EVIDENCE`.
- At least one verified finding: `VERIFIED`.
- Empty/whitespace-only pramana, empty haystack, or non-substring: dropped and counted.

---

## 5. Failure modes and partial-result policy

The gateway deliberately returns structured results instead of hiding partial failures.

| Failure | HTTP result | `verification_status` | `analysis_status` | Execution? | User-visible behavior |
|---|---|---|---|---|---|
| Invalid JSON body | 400 `apiError` | absent | absent | No | Client shows API error |
| Unknown `preset_id` | 400 `apiError` | absent | absent | No | Client shows unknown preset |
| Missing `preset_id` and `command` | 400 `apiError` | absent | absent | No | Client shows missing input |
| Pre-check rejected | 200 audit response | `BLOCKED` | `NOT_RUN` | No | `stages.pre_check.reason` explains block |
| Pre-check unreachable | 200 audit response | `ERROR` | `NOT_RUN` | No | `errors` contains `pre-check unavailable: ...` |
| Command exits non-zero | 200 audit response | continues | continues | Yes | Exit code is evidence; stderr appended |
| Command times out | 200 audit response | continues | continues | Yes, bounded | `timed_out: true`, `exit_code: -1`, error recorded |
| Analyze unavailable/invalid | 200 audit response | continues with empty findings | `ERROR` | Yes | `errors` populated; verify sees zero findings |
| Ollama unreachable | 200 audit response | `INSUFFICIENT_EVIDENCE` | `ERROR` or `INSUFFICIENT_EVIDENCE` | Yes | No findings; Python logs explain cause |
| Primary model 404 | 200 audit response | continues | continues | Yes | Fallback model used; `model_used` shows fallback |
| Both models unavailable | 200 audit response | `INSUFFICIENT_EVIDENCE` | `INSUFFICIENT_EVIDENCE` | Yes | `model_used` is `null` |
| Verify unavailable | 200 audit response | `ERROR` | as analyzed | Yes | `verified_findings` empty, `errors` populated |
| Report service down | 502 JSON error | n/a | n/a | n/a | Download fails with detail |
| Report payload not PDF / too large / empty | 502 JSON error | n/a | n/a | n/a | Download fails with detail |

Policy details:

- `/api/audit` returns HTTP 200 for all structured outcomes so the dashboard can render one consistent object. Genuine request-shape errors return 400.
- `errors` is authoritative for upstream problems. The UI shows it as "Pipeline issues".
- A non-zero command exit code is not an error; it is audit data.
- Partial stdout is preserved on timeout.
- The PDF download button is gated in the UI on `verification_status === "VERIFIED"` and at least one verified finding. The gateway `/api/report` endpoint itself accepts an audit-shaped payload and does not re-run verification.

---

## 6. Container network layout

Compose network: `saptrishi-net`, driver `bridge`, explicit name `saptrishi-net`.

```text
Host
  |
  | 8000:8000 (published)
  v
saptrishi-go-gateway
  |-- http://rust-guardian:8001   (internal)
  |-- http://python-ai:8002       (internal)
  |
  +--> saptrishi-rust-guardian:8001  (expose only)
  +--> saptrishi-python-ai:8002      (expose only)
           |
           | extra_hosts: host.docker.internal:host-gateway
           v
       Windows host Ollama 127.0.0.1:11434
```

Network properties:

- Only `go-gateway` declares `ports`. Rust and Python declare `expose`, which documents the port inside the compose network without publishing it to the host.
- `depends_on` uses `condition: service_healthy` for both upstream services, so the gateway starts only after health checks pass.
- Health checks:
  - Gateway: `curl -fsS http://127.0.0.1:8000/healthz`
  - Rust: `curl -fsS http://127.0.0.1:8001/health`
  - Python: `python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=3)"`
- `python-ai` uses `host.docker.internal:host-gateway` to reach the Ollama process on the Windows host. Ollama is not a compose service.
- All three services have `restart: unless-stopped`, `init: true`, `read_only: true`, `no-new-privileges:true`, small `tmpfs` mounts, and JSON log rotation (10 MB x 3 files).
- Container users are non-root: Go and Python use UID 10001; Rust uses UID:GID 10001:10001.

---

## 7. Environment variable reference

Values below are the effective defaults in this repository. Compose values override Dockerfile values at runtime.

| Variable | Service | Default | Purpose |
|---|---|---|---|
| `PORT` | `go-gateway` | `8000` | HTTP listen port inside the gateway container |
| `PORT` | `rust-guardian` | `8001` | HTTP listen port inside the guardian container |
| `RUST_GUARDIAN_URL` | `go-gateway` | `http://rust-guardian:8001` | Base URL for pre-check and verify calls |
| `PYTHON_AI_URL` | `go-gateway` | `http://python-ai:8002` | Base URL for analyze and report calls |
| `AUDIT_TIMEOUT_SECONDS` | `go-gateway` | `15` | Bounded execution time for the audit command |
| `OLLAMA_URL` | `python-ai` | `http://host.docker.internal:11434/api/generate` | Ollama generate endpoint on the Windows host |
| `OLLAMA_MODEL` | `python-ai` | `saptrishi` | Primary model name |
| `OLLAMA_FALLBACK_MODEL` | `python-ai` | `qwen3.5:9b` | Model tried when the primary is missing |
| `OLLAMA_TIMEOUT` | `python-ai` | `180` | Seconds allowed for each Ollama HTTP request |
| `MAX_STDOUT_CHARS` | `python-ai` | `12000` | Maximum stdout characters included in the prompt |
| `HOME` | `go-gateway` | `/home/saptrishi` | Home directory for the non-root Go runtime user |
| `PYTHONUNBUFFERED` | `python-ai` | `1` | Immediate log flushing in the Python container |
| `PYTHONDONTWRITEBYTECODE` | `python-ai` | `1` | Prevent `.pyc` files in the read-only container |

Code-level timeouts that are not environment variables:

| Timeout | Value | Location |
|---|---:|---|
| Pre-check call | 10 s | `go-gateway/main.go` |
| Analyze call | 240 s | `go-gateway/main.go` |
| Verify call | 15 s | `go-gateway/main.go` |
| Report call | 120 s | `go-gateway/main.go` |
| Health probe | 3 s | `go-gateway/main.go` |
| Command `WaitDelay` | 2 s | `go-gateway/main.go` |
| HTTP `WriteTimeout` | 300 s | `go-gateway/main.go` |

Changing compose environment values requires recreating containers, for example `docker compose up --build -d`.

---

## 8. Extension points

### Add an audit command

1. Add the exact normalized command to `ALLOWED_COMMANDS` in `rust-guardian/src/main.rs`.
2. Add a matching preset with a unique `ID`, `Label`, `Command`, and `Description` to `auditPresets` in `go-gateway/main.go`.
3. Add allow/reject tests if the policy changes.
4. Rebuild with `docker compose up --build -d`.

Keep commands read-only and shell-free. Do not add commands that write files, open network connections to arbitrary hosts, or require root.

### Change the model

- Change `OLLAMA_MODEL` and `OLLAMA_FALLBACK_MODEL` in `docker-compose.yml` for Ollama-compatible models.
- To use a different inference API, adapt `_request_model` and response parsing in `python-ai/main.py`; the strict JSON contract should remain unchanged.
- Keep `think: false` or an equivalent output-budget control for thinking models so they do not consume the request timeout with internal reasoning.

### Change verification policy

- Modify `verify_findings` in `rust-guardian/src/main.rs`.
- Keep the decision deterministic and side-effect free.
- Update the Rust contract tests in the same file.
- Document any relaxation of the verbatim rule; fuzzy matching changes the meaning of "verified".

### Extend the report

- Edit `_build_pdf` in `python-ai/main.py` for new sections or branding.
- Keep `_sanitize_pdf_text` in place for fpdf2 core fonts.
- If adding new gateway fields, add them to `reportUpstreamRequest` explicitly instead of forwarding the whole audit object.

### Add authentication or persistence

- Insert authentication middleware in `go-gateway/main.go` before the mux or as a wrapper around `routes()`.
- Add storage outside the read-only containers, typically a compose-managed volume or database service.
- Do not mount the Docker socket or host root into any container.
- Revisit CSP and `connect-src 'self'` if the dashboard becomes multi-origin.

### Add pipeline stages

- Extend the `stages` struct and `auditResponse` in `go-gateway/main.go`.
- Add the matching UI card in `go-gateway/static/index.html`.
- Preserve existing JSON field names; the dashboard and report path depend on them.
