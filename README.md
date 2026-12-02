# Saptrishi

### Evidence-First Local AI Security Audit Framework (Zero-Hallucination Architecture)

**AI proposes. Rust disposes. No claim without pramana.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docker Compose](https://img.shields.io/badge/docker%20compose-ready-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![Rust](https://img.shields.io/badge/Rust-axum-000000?logo=rust)](rust-guardian)
[![Go](https://img.shields.io/badge/Go-stdlib-00ADD8?logo=go)](go-gateway)
[![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?logo=python&logoColor=white)](python-ai)
[![Ollama](https://img.shields.io/badge/LLM-Ollama%20local-000000)](https://ollama.com)

![Saptrishi dashboard running a real audit](docs/screenshot-dashboard.png)

---

## Quick start

```bash
git clone https://github.com/sunnysingh21251221-prog/saptrishi-saas.git
cd saptrishi-saas
docker compose up --build -d      # then open http://localhost:8000
```

Run one audit from the dashboard, or from a terminal:

```bash
curl -s -X POST http://localhost:8000/api/audit \
  -H 'Content-Type: application/json' -d '{"preset_id":"open-ports"}'
```

Stop everything with `docker compose down`.

---

## The problem this solves

Ask a local LLM "which ports are open on this box?" and it may answer confidently from imagination. In a security report, one invented line poisons the whole document. You cannot tell a real finding from a plausible sentence, because both read the same.

Saptrishi changes the contract: **the model is not allowed to assert anything it cannot quote.**

Every finding carries two fields:

| Field | Meaning |
|---|---|
| `claim` | A short factual statement proposed by the model. |
| `pramana` | The **exact substring** of captured terminal output that supports it. |

A claim is published only if its `pramana` appears verbatim in the real stdout of a real command. Verification is deterministic string containment, case-insensitive, whitespace-trimmed. No embeddings, no similarity score, no second model, no "trust me".

If the evidence is not there, the claim is deleted and counted in `dropped_count`. If nothing survives, the result is `INSUFFICIENT_EVIDENCE` - an honest empty answer instead of a guess.

> *Pramana* (Sanskrit for "valid means of knowledge") means evidence, not opinion.

---

## Why this is different

| Typical "AI security audit" | Saptrishi |
|---|---|
| Model output is the report | Model output is a **proposal**, not a finding |
| Hallucinations reach the PDF | Hallucinations are dropped and **counted** |
| Prompt-level "please don't hallucinate" | Code-level closed-world verification |
| Shell commands assembled from model text | Closed allowlist, no shell, no chaining |
| Cloud API sees your host data | Fully local, Ollama on your machine |
| Opaque result | Full audit trail: raw stdout, per-stage timings, drop count |

This is a small, readable reference implementation of that architecture, not a product. It is deliberately narrow so you can audit every line of it.

---

## How it works

```text
 Host machine
 +---------------------------------------------------------------+
 |  Browser  ->  http://localhost:8000                            |
 |  Ollama   <-  http://127.0.0.1:11434   (your local model)      |
 +------------------------------+--------------------------------+
                                | host.docker.internal:host-gateway
                                v
 Docker bridge network: saptrishi-net
 +---------------------------------------------------------------+
 |  go-gateway :8000  (only published port)                      |
 |    |  POST /pre-check                                          |
 |    v                                                           |
 |  rust-guardian :8001  (internal, allowlist + verifier)         |
 |                                                                |
 |  go-gateway  --POST /analyze, /report-->  python-ai :8002      |
 |                                              |                 |
 |                                              +-> host Ollama   |
 +---------------------------------------------------------------+
```

One audit, six steps:

1. **Preset selection.** The browser sends a preset id. The command string is resolved **server-side**; the client never supplies executable text for presets.
2. **Pre-check (Rust).** The command must match the closed allowlist exactly after whitespace normalization. Chaining, piping, redirection, substitution, quotes and newlines are rejected with a machine-readable reason. Nothing runs.
3. **Execution (Go).** The allowed command runs via `exec.CommandContext` with `strings.Fields`. There is no `sh -c`, no shell interpolation, 15 second timeout, exit code captured from the real process.
4. **Analysis (Python).** Raw stdout is sent to Ollama at `temperature=0.0` with a strict JSON schema request. The model must return `claim` + verbatim `pramana` pairs. Empty stdout short-circuits to `INSUFFICIENT_EVIDENCE` without calling the model at all.
5. **Verification (Rust).** Every pramana is checked against the captured stdout as a case-insensitive substring. Failures are dropped and counted.
6. **Presentation (Go).** The dashboard shows verified findings, the raw evidence beside them, stage timings, model name and the number of hallucinations rejected. The PDF is generated from the verified set only.

### Live example

```text
command : uname -a
stdout  : MSYS_NT-10.0-26300 DESKTOP-BU703UE 3.6.10-... x86_64 Msys

model proposed:
  claim "Kernel version is 3.6.10-5a1665c8.x86_64"   pramana "3.6.10-5a1665c8.x86_64"  -> VERIFIED
  claim "SSH is exposed to the internet"             pramana "0.0.0.0:2222"            -> DROPPED
```

`dropped_count: 1`. The second sentence never reaches the report.

---

## The audit presets

| Preset id | Command | What it evidences |
|---|---|---|
| `system-info` | `uname -a` | Kernel, hostname, architecture |
| `open-ports` | `ss -tulpn` | Listening sockets and owning processes |
| `network-interfaces` | `ip a` | Interface addresses and state |
| `disk-usage` | `df -h` | Mounted filesystems and free space |
| `localhost-nmap` | `nmap -F 127.0.0.1` | Fast scan of the loopback interface |

The full allowlist is exactly seven read-only commands: the five above plus `uptime` and `whoami`. Anything else is refused before execution. Adding a command is a deliberate two-file change - see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Architecture at a glance

| Service | Stack | Port | Exposure | Responsibility |
|---|---|---:|---|---|
| `go-gateway` | Go 1.22+, stdlib only | 8000 | Published | Dashboard, orchestration, command worker, PDF proxy |
| `rust-guardian` | Rust, axum + tokio | 8001 | Internal | Allowlist firewall, Pramana verification gate |
| `python-ai` | Python 3.11, FastAPI, fpdf2 | 8002 | Internal | Ollama analysis, PDF generation |

Only port 8000 is reachable from the host. The guardian and the brain are addressable by service name inside `saptrishi-net` only.

Hardening applied to all three containers:

- non-root UID/GID `10001`
- `read_only: true` root filesystem with a small `tmpfs`
- `no-new-privileges:true`
- `init: true` for correct signal handling
- dropped to a single bridge network, no host networking
- healthchecks on every service, `depends_on: service_healthy`
- capped JSON log files

---

## Requirements

- Docker Desktop or Docker Engine with Compose v2 (`docker compose`), WSL2 backend on Windows.
- [Ollama](https://ollama.com) running on the host at `http://127.0.0.1:11434`.
- One model pulled. Defaults target `qwen3.5:9b`:

```bash
ollama pull qwen3.5:9b
```

- Host port 8000 free.
- Network access on the first build (base images and dependencies).

Any Ollama model works. Set `OLLAMA_MODEL` in `docker-compose.yml` to whatever you have. If the primary model is missing, the service detects the model-not-found response and automatically retries with `OLLAMA_FALLBACK_MODEL`.

---

## Using the dashboard

1. Open `http://localhost:8000`.
2. Pick a preset.
3. Press **Run Evidence-First Audit**.
4. Watch the four stages complete: Rust Pre-Check, Command Worker, Ollama Brain, Pramana Gate.
5. Read verified findings with their pramana, next to the raw terminal output.
6. **Download Verified PDF Report** becomes available when the result is `VERIFIED` with at least one finding.

The dashboard is a single self-contained HTML file served by the Go binary. No CDN, no external fonts, no analytics, no network calls except to its own API. All dynamic values are inserted with `textContent`, never `innerHTML`.

---

## API

### Public (gateway, port 8000)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Dashboard |
| `GET` | `/healthz` | Gateway health plus Rust and Python dependency health |
| `GET` | `/api/presets` | Server-side preset list |
| `POST` | `/api/audit` | Run the full pipeline |
| `POST` | `/api/report` | Stream a PDF from an audit result |

### Internal (not published)

| Service | Method | Path | Purpose |
|---|---|---|---|
| `rust-guardian` | `GET` | `/health` | Health and allowlist size |
| `rust-guardian` | `POST` | `/pre-check` | Allowlist decision |
| `rust-guardian` | `POST` | `/verify` | Pramana verification |
| `python-ai` | `GET` | `/health` | Health and Ollama configuration |
| `python-ai` | `POST` | `/analyze` | Ollama analysis of raw stdout |
| `python-ai` | `POST` | `/report` | PDF bytes via fpdf2 |

### Audit response

```json
{
  "audit_id": "9f2c1a4b8d3e6f70",
  "command": "uname -a",
  "preset_label": "System Info",
  "raw_stdout": "Linux saptrishi 6.1.0 #1 SMP x86_64 GNU/Linux\n",
  "exit_code": 0,
  "summary": "Kernel 6.1.0 is reported on an x86_64 host.",
  "ai_findings": [{ "claim": "Kernel 6.1.0 is in use.", "pramana": "6.1.0" }],
  "verified_findings": [{ "claim": "Kernel 6.1.0 is in use.", "pramana": "6.1.0" }],
  "dropped_count": 1,
  "verification_status": "VERIFIED",
  "model_used": "qwen3.5:9b",
  "analysis_status": "ANALYZED",
  "errors": [],
  "stages": {
    "pre_check": { "name": "Rust Pre-Check", "ok": true, "allowed": true, "duration_ms": 4 },
    "execute":   { "name": "Command Worker", "ok": true, "exit_code": 0, "timed_out": false, "duration_ms": 12 },
    "analyze":   { "name": "Ollama Brain", "ok": true, "model": "qwen3.5:9b", "duration_ms": 1710 },
    "verify":    { "name": "Pramana Gate", "ok": true, "status": "VERIFIED", "dropped_count": 1, "duration_ms": 2 }
  }
}
```

Status values:

| Status | Meaning |
|---|---|
| `VERIFIED` | At least one finding survived verification |
| `INSUFFICIENT_EVIDENCE` | Nothing survived, or there was no stdout to analyse |
| `BLOCKED` | Rust refused the command; nothing executed |
| `ERROR` | An upstream stage failed; see `errors[]` |
| `NOT_RUN` | A later stage was skipped |

`/api/audit` returns HTTP 200 for blocked and partial results so the UI can render real state. Only malformed requests return 400.

### Examples

```bash
# health of all three services
curl -s http://localhost:8000/healthz

# presets
curl -s http://localhost:8000/api/presets

# an explicit allowlisted command
curl -s -X POST http://localhost:8000/api/audit \
  -H 'Content-Type: application/json' -d '{"command":"ip a"}'

# blocked before execution: HTTP 200, verification_status "BLOCKED", raw_stdout ""
curl -s -X POST http://localhost:8000/api/audit \
  -H 'Content-Type: application/json' -d '{"command":"uname -a; whoami"}'

# audit then PDF
curl -s -X POST http://localhost:8000/api/audit \
  -H 'Content-Type: application/json' -d '{"preset_id":"open-ports"}' -o audit.json
curl -s -X POST http://localhost:8000/api/report \
  -H 'Content-Type: application/json' -H 'Accept: application/pdf' \
  -d @audit.json -o saptrishi_audit_report.pdf
```

---

## Verification rules, precisely

Given `raw_stdout` and a list of `{claim, pramana}`:

1. Windows line endings are normalized; both sides are whitespace-trimmed.
2. An empty or whitespace-only `pramana` is always dropped.
3. If `raw_stdout` is empty or whitespace-only, the result is `INSUFFICIENT_EVIDENCE` and every finding is dropped.
4. Otherwise the pramana is kept only if it is a case-insensitive substring of the stdout.
5. `dropped_count` is the number of findings that failed; `total_received` is the input size.
6. The decision is a pure function of its inputs. Same evidence, same findings, same result - forever.

The verifier is in [`rust-guardian/src/main.rs`](rust-guardian/src/main.rs) and has unit tests for case-insensitivity, empty pramana, empty stdout, and multi-finding input.

---

## Security model

**What the framework guarantees**

- Only the seven allowlisted read-only commands can execute. The check happens in a separate process from the executor, and the executor treats a failed check as "do not run".
- No shell is involved anywhere. `strings.Fields` produces argv directly, so `;`, `&&`, `|`, `>`, `<`, `$( )`, backticks and newlines cannot become syntax.
- Model output is untrusted input. It cannot write files, run commands, or reach the verifier's decision.
- Only findings with verbatim evidence are published, and the raw evidence is shown beside every claim.
- Every container is non-root, read-only rootfs, `no-new-privileges`, and only port 8000 is published.

**What it does not do**

- No authentication, no accounts, no RBAC. This is a single-user local tool. Bind it to `127.0.0.1` and keep it there.
- No persistence: no database, no audit history, no scheduling.
- Not a penetration test, not a vulnerability scanner, not a compliance certification. It evidences host state; it does not decide whether that state is acceptable.
- It verifies that a claim matches output. It cannot verify that the claim is the *best* interpretation of that output - a grounded but misleading sentence still passes. Pramana proves provenance, not judgement.

Before exposing this to a network: add authentication, change the port mapping to `127.0.0.1:8000:8000`, and review the allowlist for your environment.

---

## Configuration

`docker-compose.yml`:

| Variable | Service | Default | Purpose |
|---|---|---|---|
| `PORT` | gateway, guardian | `8000`, `8001` | Listen port |
| `RUST_GUARDIAN_URL` | gateway | `http://rust-guardian:8001` | Guardian base URL |
| `PYTHON_AI_URL` | gateway | `http://python-ai:8002` | Brain base URL |
| `AUDIT_TIMEOUT_SECONDS` | gateway | `15` | Command execution timeout |
| `OLLAMA_URL` | python-ai | `http://host.docker.internal:11434/api/generate` | Ollama generate endpoint |
| `OLLAMA_MODEL` | python-ai | `saptrishi` | Primary model name |
| `OLLAMA_FALLBACK_MODEL` | python-ai | `qwen3.5:9b` | Used on model-not-found |
| `OLLAMA_TIMEOUT` | python-ai | `180` | Analysis HTTP timeout |
| `MAX_STDOUT_CHARS` | python-ai | `12000` | Stdout truncation limit |

Analysis is pinned to `temperature=0.0`, `top_p=1.0`, fixed seed, `num_predict=1024` and `think:false`, so the same evidence tends to produce the same findings and thinking models cannot burn the timeout.

---

## Development without Docker

Each service runs standalone. Requires Rust, Go 1.22+, Python 3.11+, and Ollama locally.

```bash
# terminal 1 - guardian
cd rust-guardian && PORT=8001 cargo run --release

# terminal 2 - brain
cd python-ai && pip install -r requirements.txt
OLLAMA_URL=http://127.0.0.1:11434/api/generate \
  uvicorn main:app --host 127.0.0.1 --port 8002

# terminal 3 - gateway
cd go-gateway
RUST_GUARDIAN_URL=http://127.0.0.1:8001 \
PYTHON_AI_URL=http://127.0.0.1:8002 \
PORT=8000 go run .
```

Tests and checks:

```bash
cd rust-guardian && cargo test          # 9 tests: allowlist, injection, pramana
cd go-gateway   && go vet ./... && go build .
cd python-ai    && python -m py_compile main.py
powershell -ExecutionPolicy Bypass -File scripts/validate.ps1   # Windows
```

`scripts/validate.ps1` is an offline completeness and structure check: required files, compose services and port exposure, dependency declarations, dashboard labels. It needs no Docker.

On Windows, `launchers/Start_Saptrishi_SaaS.bat` and `launchers/Stop_Saptrishi_SaaS.bat` give one-click start and stop. They locate Docker even when it is installed per-user and not on `PATH`, and they set the project directory automatically.

---

## Troubleshooting

**Docker CLI not found or build fails with `docker-credential-desktop`**

Docker Desktop installed per-user is not on `PATH`:

```powershell
$env:PATH = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin;$env:PATH"
```

The Windows launchers already do this.

**Audit returns `INSUFFICIENT_EVIDENCE` with no model name**

Ollama is unreachable from inside the container:

```bash
curl http://127.0.0.1:11434/api/tags
docker compose logs python-ai --tail=80
```

Keep `extra_hosts: ["host.docker.internal:host-gateway"]` and allow TCP 11434 through the host firewall. `/healthz` proves the Python service is up, not that Ollama is reachable.

**`model_used` shows a different model than configured**

That is the fallback working. Pull the primary model, or set `OLLAMA_MODEL` to a model you have.

**Port 8000 busy**

Change the host side of the mapping to `"8080:8000"` and open `http://localhost:8080`.

**Command is blocked**

Read `stages.pre_check.reason`. Chaining operators, quotes, backslashes and commands outside the allowlist are all refused by design.

---

## Repository layout

```text
saptrishi-saas/
|-- docker-compose.yml          # 3 services, internal network, hardened containers
|-- README.md
|-- LICENSE
|-- CONTRIBUTING.md
|-- .gitignore
|-- docs/
|   |-- ARCHITECTURE.md         # design, threat model, failure policy, extension points
|   `-- screenshot-dashboard.png
|-- launchers/                  # one-click start/stop (Windows .bat, POSIX .sh)
|-- scripts/
|   `-- validate.ps1            # offline structure validator
|-- go-gateway/
|   |-- main.go                 # orchestration, command worker, PDF proxy
|   |-- static/index.html       # self-contained dashboard
|   `-- Dockerfile
|-- rust-guardian/
|   |-- src/main.rs             # allowlist firewall + Pramana gate (with tests)
|   |-- Cargo.toml / Cargo.lock
|   `-- Dockerfile
`-- python-ai/
    |-- main.py                 # FastAPI: analyze + report
    |-- requirements.txt
    `-- Dockerfile
```

---

## Contributing

Issues and pull requests are welcome, especially:

- additional read-only audit presets (with the Rust allowlist entry and a test)
- verifier edge cases that could be gamed
- ports to Linux/macOS where a command or path differs

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. The one non-negotiable rule: **no feature may weaken the rule that unpublished claims require verbatim evidence.**

---

## License

MIT - see [LICENSE](LICENSE).

Built as a working reference for anyone who wants AI-assisted audits without handing the truth to the model.
