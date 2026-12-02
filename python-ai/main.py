"""Saptrishi Python AI service.

Evidence-first analysis of command output using a local Ollama instance.
The service never invents evidence: every returned pramana must be an exact
verbatim substring of the supplied raw_stdout.
"""

import json
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from fastapi import FastAPI
from fastapi.responses import Response
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from pydantic import BaseModel, ConfigDict, Field, field_validator

OLLAMA_URL = os.getenv(
    "OLLAMA_URL", "http://host.docker.internal:11434/api/generate"
)
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "saptrishi")
OLLAMA_FALLBACK_MODEL = os.getenv("OLLAMA_FALLBACK_MODEL", "qwen3.5:9b")
OLLAMA_TIMEOUT = float(os.getenv("OLLAMA_TIMEOUT", "180"))
MAX_STDOUT_CHARS = int(os.getenv("MAX_STDOUT_CHARS", "12000"))

app = FastAPI(
    title="Saptrishi Python AI Service",
    version="1.0.0",
    description="Evidence-first command output analysis and PDF reporting.",
)

_SESSION = requests.Session()
_SESSION.headers.update({"Content-Type": "application/json"})

_MODEL_LOCK = threading.Lock()
_CACHED_MODEL: Optional[str] = None


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str
    raw_stdout: str
    exit_code: int


class Finding(BaseModel):
    claim: str
    pramana: str


class ReportRequest(BaseModel):
    # Ignore unknown keys: the gateway owns the audit schema and may add
    # fields over time without breaking report generation.
    model_config = ConfigDict(extra="ignore")

    command: str
    raw_stdout: str
    exit_code: int
    verified_findings: List[Finding] = Field(default_factory=list)
    dropped_count: int = 0
    status: str = "ANALYZED"
    summary: Optional[str] = None
    model_used: Optional[str] = None
    audit_id: Optional[str] = None

    @field_validator("verified_findings", mode="before")
    @classmethod
    def _coerce_findings(cls, value: Any) -> Any:
        if value is None:
            return []
        return value

    @field_validator("dropped_count", mode="before")
    @classmethod
    def _coerce_dropped_count(cls, value: Any) -> Any:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0


def _as_text(value: Any) -> str:
    """Coerce arbitrary JSON values to a plain string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(_as_text(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=True, sort_keys=True)
    return str(value)


def _insufficient(reason: str) -> Dict[str, Any]:
    return {
        "summary": "INSUFFICIENT_EVIDENCE: " + reason,
        "findings": [],
        "status": "INSUFFICIENT_EVIDENCE",
        "model_used": None,
    }


def _is_model_not_found(response: requests.Response) -> bool:
    """Detect Ollama's 'model missing' responses (404 or 400/500 body)."""
    if response.status_code == 404:
        return True
    if response.status_code in (400, 500):
        body = response.text or ""
        lowered = body.lower()
        markers = (
            "model not found",
            "model-is-not-found",
            "model does not exist",
            "no such model",
            "unknown model",
            "not found",
        )
        return any(marker in lowered for marker in markers)
    return False


def _request_model(
    model: str, payload: Dict[str, Any]
) -> requests.Response:
    body = dict(payload)
    body["model"] = model
    return _SESSION.post(
        OLLAMA_URL,
        json=body,
        timeout=OLLAMA_TIMEOUT,
    )


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """Extract the first balanced JSON object from noisy model output."""
    if not text:
        return None
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```\s*$", "", cleaned)

    candidates: List[str] = [cleaned]
    start = cleaned.find("{")
    while start != -1:
        candidates.append(cleaned[start:])
        start = cleaned.find("{", start + 1)

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            pass

    # Scan for the first balanced brace-delimited object with valid JSON.
    for candidate in candidates:
        depth = 0
        in_string = False
        escaped = False
        end_index = -1
        for index, char in enumerate(candidate):
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end_index = index
                    break
        if end_index != -1:
            snippet = candidate[: end_index + 1]
            try:
                parsed = json.loads(snippet)
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, TypeError):
                continue
    return None


def _build_prompt(
    command: str, exit_code: int, stdout: str, truncated: bool
) -> str:
    truncation_note = (
        "NOTE: The raw terminal output was TRUNCATED to "
        f"{MAX_STDOUT_CHARS} characters before inclusion. "
        "Analyze only what is shown; do not speculate about omitted text."
        if truncated
        else "The complete raw terminal output is included below."
    )
    return (
        "You are Saptrishi, a strict evidence-first security and systems "
        "auditor. Analyze the command output below.\n"
        "Rules:\n"
        "1. Return ONLY a single strict JSON object with exactly these keys: "
        '{"summary": str, "findings": [{"claim": str, "pramana": str}]}.\n'
        "2. 'claim' is a short factual observation. "
        "'pramana' MUST be an EXACT verbatim substring copied from the raw "
        "terminal output below. Copy it character for character. "
        "Never paraphrase, invent, translate, or guess evidence.\n"
        "3. If a claim cannot be backed by an exact verbatim substring, "
        "omit that finding entirely.\n"
        "4. Return at most 6 findings. If there is no supportable finding, "
        'return {"summary": "INSUFFICIENT_EVIDENCE: no verbatim evidence '
        'available", "findings": []}.\n'
        "5. No markdown, no code fences, no commentary, no extra keys.\n"
        "6. Do not claim a vulnerability or success that is not directly "
        "shown by the evidence.\n\n"
        + truncation_note
        + "\n\nCOMMAND:\n"
        + command
        + f"\n\nEXIT CODE: {exit_code}\n\n"
        + "RAW TERMINAL OUTPUT (verbatim evidence source):\n"
        + "<<<BEGIN_RAW_STDOUT>>>\n"
        + stdout
        + "\n<<<END_RAW_STDOUT>>>"
    )


def _normalize_result(
    parsed: Optional[Dict[str, Any]], raw_stdout: str
) -> Dict[str, Any]:
    """Validate model output against the original stdout."""
    if parsed is None:
        return _insufficient("Ollama returned unparseable JSON.")

    summary = _as_text(parsed.get("summary")).strip()
    raw_findings = parsed.get("findings")
    if not isinstance(raw_findings, list):
        raw_findings = []

    findings: List[Dict[str, str]] = []
    seen = set()
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        claim = _as_text(item.get("claim")).strip()
        pramana = _as_text(item.get("pramana")).strip()
        if not claim or not pramana:
            continue
        # Enforce the central invariant: evidence must be verbatim.
        if pramana not in raw_stdout:
            continue
        key = (claim, pramana)
        if key in seen:
            continue
        seen.add(key)
        findings.append({"claim": claim, "pramana": pramana})
        if len(findings) >= 6:
            break

    if not summary:
        summary = (
            "INSUFFICIENT_EVIDENCE: the model returned no usable summary."
        )
    if not findings:
        if summary.upper().startswith("INSUFFICIENT_EVIDENCE"):
            return {
                "summary": summary,
                "findings": [],
                "status": "INSUFFICIENT_EVIDENCE",
                "model_used": None,
            }
        return _insufficient("no verbatim evidence could be verified.")

    return {
        "summary": summary,
        "findings": findings,
        "status": "ANALYZED",
        "model_used": None,
    }


def _get_cached_model() -> Optional[str]:
    with _MODEL_LOCK:
        return _CACHED_MODEL


def _set_cached_model(model: Optional[str]) -> None:
    global _CACHED_MODEL
    with _MODEL_LOCK:
        _CACHED_MODEL = model


def _analyze_with_model(
    model: str, payload: Dict[str, Any], raw_stdout: str
) -> Dict[str, Any]:
    response = _request_model(model, payload)
    if _is_model_not_found(response):
        return {"error": "model_not_found"}
    response.raise_for_status()
    try:
        body = response.json()
    except ValueError:
        body = {}
    text = ""
    if isinstance(body, dict):
        text = _as_text(body.get("response"))
    if not text:
        text = response.text
    return _normalize_result(_extract_json_object(text), raw_stdout)


def analyze(request: AnalyzeRequest) -> Dict[str, Any]:
    """Resolve the model (with one-time fallback) and analyze stdout."""
    stdout = request.raw_stdout
    truncated = len(stdout) > MAX_STDOUT_CHARS
    if truncated:
        stdout = stdout[:MAX_STDOUT_CHARS]

    prompt = _build_prompt(request.command, request.exit_code, stdout, truncated)
    # qwen3.5 is a "thinking" model: without an explicit budget it can keep
    # generating its internal reasoning until the context limit and starve the
    # request. Cap the output and disable thinking so the JSON answer arrives
    # quickly and deterministically.
    payload: Dict[str, Any] = {
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "temperature": 0.0,
        "think": False,
        "options": {
            "temperature": 0.0,
            "top_p": 1.0,
            "seed": 42,
            "num_ctx": 16384,
            "num_predict": 1024,
            "repeat_penalty": 1.0,
        },
    }

    cached = _get_cached_model()
    candidates: List[str] = []
    for model in (cached, OLLAMA_MODEL, OLLAMA_FALLBACK_MODEL):
        if model and model not in candidates:
            candidates.append(model)

    result: Optional[Dict[str, Any]] = None
    try:
        for model in candidates:
            attempt = _analyze_with_model(model, payload, stdout)
            if attempt.get("error") == "model_not_found":
                continue
            _set_cached_model(model)
            result = attempt
            break
    except (requests.RequestException, ValueError, TypeError) as exc:
        return _insufficient(
            "Ollama is unreachable or returned an invalid response: "
            + _as_text(exc)
        )

    if result is None:
        _set_cached_model(None)
        return _insufficient(
            "Neither the configured model nor the fallback model is "
            "available in Ollama."
        )

    result["model_used"] = _get_cached_model()
    if result.get("status") == "INSUFFICIENT_EVIDENCE":
        result["model_used"] = None
    return result


def _sanitize_pdf_text(value: Any) -> str:
    """Make arbitrary text safe for fpdf2's built-in latin-1 core fonts."""
    text = _as_text(value)
    replacements = {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2015": "-",
        "\u2212": "-",
        "\u2026": "...",
        "\u00a0": " ",
        "\u2022": "-",
        "\u2192": "->",
        "\u2190": "<-",
        "\u2713": "[OK]",
        "\u2717": "[X]",
        "\t": "    ",
        "\r\n": "\n",
        "\r": "\n",
    }
    for source, target in replacements.items():
        text = text.replace(source, target)
    text = "".join(char for char in text if char == "\n" or 32 <= ord(char) <= 255)
    return text


def _wrap_ascii(text: str, width: int) -> List[str]:
    """Wrap text without relying on word boundaries (for long tokens)."""
    result: List[str] = []
    for line in text.split("\n"):
        if not line:
            result.append("")
            continue
        start = 0
        while start < len(line):
            end = min(start + width, len(line))
            chunk = line[start:end]
            if end < len(line):
                space = chunk.rfind(" ")
                if space > width // 2:
                    chunk = chunk[:space]
                    end = start + space
            result.append(chunk.rstrip())
            start = end if end > start else start + 1
            while start < len(line) and line[start] == " ":
                start += 1
    return result or [""]


class AuditPDF(FPDF):
    def footer(self) -> None:
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 110, 110)
        self.cell(
            0,
            10,
            f"Saptrishi SaaS Framework | Page {self.page_no()} of {{nb}}",
            align="C",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )


def _build_pdf(request: ReportRequest) -> bytes:
    pdf = AuditPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.alias_nb_pages()
    pdf.set_margins(15, 15, 15)
    pdf.add_page()

    usable_width = pdf.w - 2 * pdf.l_margin

    # Dark navy header band.
    pdf.set_fill_color(15, 27, 48)
    pdf.rect(0, 0, pdf.w, 38, style="F")
    pdf.set_xy(15, 10)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(
        0,
        9,
        "SAPTRISHI - EVIDENCE-FIRST AUDIT REPORT",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(190, 205, 230)
    pdf.cell(
        0,
        6,
        "Verified findings with verbatim pramana evidence",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_xy(15, 44)
    pdf.set_text_color(20, 30, 45)

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    metadata = [
        ("Generated", generated),
        ("Command", _sanitize_pdf_text(request.command)),
        ("Exit code", str(request.exit_code)),
        ("Verification status", _sanitize_pdf_text(request.status)),
        ("Dropped hallucinations", str(request.dropped_count)),
        ("Model used", _sanitize_pdf_text(request.model_used or "unavailable")),
    ]
    if request.audit_id:
        metadata.append(("Audit ID", _sanitize_pdf_text(request.audit_id)))

    label_width = 45
    for label, value in metadata:
        lines = _wrap_ascii(value, 100)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(235, 239, 245)
        pdf.set_text_color(35, 50, 70)
        pdf.cell(
            label_width,
            7,
            _sanitize_pdf_text(label),
            border=1,
            fill=True,
            new_x=XPos.RIGHT,
            new_y=YPos.TOP,
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(20, 30, 45)
        pdf.multi_cell(
            usable_width - label_width,
            6,
            lines[0] if lines else "",
            border=1,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        for extra in lines[1:]:
            pdf.set_x(15 + label_width)
            pdf.multi_cell(
                usable_width - label_width,
                6,
                extra,
                border=1,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )

    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 27, 48)
    pdf.cell(
        0,
        8,
        "Summary",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(30, 40, 55)
    summary = _sanitize_pdf_text(
        request.summary
        or "No summary was supplied by the gateway."
    )
    pdf.multi_cell(
        0,
        5.5,
        summary,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 27, 48)
    pdf.cell(
        0,
        8,
        "Verified Findings",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    if not request.verified_findings:
        pdf.set_font("Helvetica", "I", 10)
        pdf.set_text_color(90, 90, 90)
        pdf.multi_cell(
            0,
            5.5,
            "No verified findings were recorded for this audit.",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for index, finding in enumerate(request.verified_findings, start=1):
            if pdf.get_y() > pdf.h - 55:
                pdf.add_page()
            claim = _sanitize_pdf_text(finding.claim)
            pramana = _sanitize_pdf_text(finding.pramana)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(15, 27, 48)
            pdf.multi_cell(
                0,
                5.5,
                f"{index}. {claim}",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_text_color(70, 95, 130)
            pdf.cell(
                0,
                5,
                "PRAMANA (verbatim evidence)",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_fill_color(242, 246, 252)
            pdf.set_draw_color(170, 185, 210)
            pdf.set_font("Courier", "", 8)
            pdf.set_text_color(25, 35, 50)
            evidence_lines = _wrap_ascii(pramana, 100)
            for line_index, line in enumerate(evidence_lines):
                pdf.multi_cell(
                    0,
                    4.6,
                    line,
                    border=1,
                    fill=True,
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
                if line_index == len(evidence_lines) - 1:
                    break
            pdf.ln(2)

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 27, 48)
    pdf.cell(
        0,
        8,
        "Appendix: Raw Terminal Output",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(
        0,
        5,
        "Unmodified output as supplied to the audit service.",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(2)
    pdf.set_font("Courier", "", 7)
    pdf.set_text_color(20, 30, 45)
    raw_lines = _wrap_ascii(
        _sanitize_pdf_text(request.raw_stdout), 110
    )
    for line in raw_lines:
        pdf.multi_cell(
            0,
            3.8,
            line,
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    return bytes(pdf.output())


@app.get("/health")
def health() -> Dict[str, str]:
    return {
        "status": "ok",
        "service": "python-ai",
        "ollama_url": OLLAMA_URL,
        "configured_model": OLLAMA_MODEL,
        "fallback_model": OLLAMA_FALLBACK_MODEL,
    }


@app.post("/analyze")
def post_analyze(payload: AnalyzeRequest) -> Dict[str, Any]:
    if not payload.raw_stdout.strip():
        return _insufficient("raw_stdout is empty or whitespace only.")
    return analyze(payload)


@app.post("/report")
def post_report(payload: ReportRequest) -> Response:
    pdf_bytes = _build_pdf(payload)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                'attachment; filename="saptrishi_audit_report.pdf"'
            )
        },
    )
