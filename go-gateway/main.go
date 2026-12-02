// SAPTRISHI Go Gateway
//
// The gateway is the only public entry point of the audit pipeline. It owns
// orchestration, timing, and evidence assembly:
//
//  1. Resolve a server-side audit preset (or accept an explicit command).
//  2. Ask the Rust Guardian to allowlist the command.
//  3. Execute the command without a shell and capture stdout/stderr.
//  4. Ask the Python AI service for findings grounded in that output.
//  5. Ask the Rust Guardian to keep only findings whose pramana is verbatim
//     evidence from the captured output.
//
// Every stage is timed. Upstream failures are reported honestly in the
// errors array; the endpoint still returns HTTP 200 with the structured
// result so the dashboard can render a partial state.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	serviceName    = "saptrishi-go-gateway"
	serviceVersion = "1.0.0"

	defaultPort               = "8000"
	defaultRustGuardianURL    = "http://rust-guardian:8001"
	defaultPythonAIURL        = "http://python-ai:8002"
	defaultAuditTimeoutSecond = 15

	maxAuditBodyBytes    = 1 << 20  // 1 MiB
	maxReportBodyBytes   = 8 << 20  // 8 MiB
	maxUpstreamBodyBytes = 16 << 20 // 16 MiB
	maxPDFBodyBytes      = 64 << 20 // 64 MiB

	preCheckTimeout = 10 * time.Second
	analyzeTimeout  = 240 * time.Second
	verifyTimeout   = 15 * time.Second
	reportTimeout   = 120 * time.Second
	healthTimeout   = 3 * time.Second
)

// embeddedStatic keeps the dashboard inside the binary so the gateway works
// regardless of the process working directory.
//
//go:embed static/index.html
var embeddedStatic embed.FS

// upstreamClient has no global timeout: every call derives a deadline from
// the request context so slow LLM analysis can be bounded per stage.
var upstreamClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

type config struct {
	port            string
	rustGuardianURL string
	pythonAIURL     string
	auditTimeout    time.Duration
}

func loadConfig() config {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = defaultPort
	}

	rustURL := strings.TrimSpace(os.Getenv("RUST_GUARDIAN_URL"))
	if rustURL == "" {
		rustURL = defaultRustGuardianURL
	}

	pythonURL := strings.TrimSpace(os.Getenv("PYTHON_AI_URL"))
	if pythonURL == "" {
		pythonURL = defaultPythonAIURL
	}

	auditSeconds := defaultAuditTimeoutSecond
	if raw := strings.TrimSpace(os.Getenv("AUDIT_TIMEOUT_SECONDS")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			log.Printf("invalid AUDIT_TIMEOUT_SECONDS=%q, using %d seconds", raw, defaultAuditTimeoutSecond)
		} else {
			auditSeconds = parsed
		}
	}

	return config{
		port:            port,
		rustGuardianURL: strings.TrimRight(rustURL, "/"),
		pythonAIURL:     strings.TrimRight(pythonURL, "/"),
		auditTimeout:    time.Duration(auditSeconds) * time.Second,
	}
}

// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------

type preset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Command     string `json:"command"`
	Description string `json:"description"`
}

// auditPresets is the only source of preset commands. The client never sends
// the command for a preset; it sends an ID and the gateway resolves it here.
var auditPresets = []preset{
	{
		ID:          "system-info",
		Label:       "System Info",
		Command:     "uname -a",
		Description: "Kernel, hostname, and architecture fingerprint.",
	},
	{
		ID:          "open-ports",
		Label:       "Open Ports",
		Command:     "ss -tulpn",
		Description: "Listening TCP and UDP sockets with owning processes.",
	},
	{
		ID:          "network-interfaces",
		Label:       "Network Interfaces",
		Command:     "ip a",
		Description: "Interface addresses, state, and link statistics.",
	},
	{
		ID:          "disk-usage",
		Label:       "Disk Usage",
		Command:     "df -h",
		Description: "Filesystem capacity and mount usage.",
	},
	{
		ID:          "localhost-nmap",
		Label:       "Localhost Nmap Scan",
		Command:     "nmap -F 127.0.0.1",
		Description: "Fast connect scan of the loopback interface.",
	},
}

func findPresetByID(id string) (preset, bool) {
	for _, item := range auditPresets {
		if item.ID == id {
			return item, true
		}
	}
	return preset{}, false
}

func findPresetByCommand(command string) (preset, bool) {
	for _, item := range auditPresets {
		if item.Command == command {
			return item, true
		}
	}
	return preset{}, false
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

type auditRequest struct {
	PresetID string `json:"preset_id"`
	Command  string `json:"command"`
}

type finding struct {
	Claim   string `json:"claim"`
	Pramana string `json:"pramana"`
}

type preCheckRequest struct {
	Command string `json:"command"`
}

type preCheckResponse struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

type analyzeRequest struct {
	Command   string `json:"command"`
	RawStdout string `json:"raw_stdout"`
	ExitCode  int    `json:"exit_code"`
}

type analyzeResponse struct {
	Summary   string    `json:"summary"`
	Findings  []finding `json:"findings"`
	Status    string    `json:"status"`
	ModelUsed string    `json:"model_used"`
}

type verifyRequest struct {
	RawStdout  string    `json:"raw_stdout"`
	AIFindings []finding `json:"ai_findings"`
}

type verifyResponse struct {
	VerifiedFindings []finding `json:"verified_findings"`
	DroppedCount     int       `json:"dropped_count"`
	TotalReceived    int       `json:"total_received"`
	Status           string    `json:"status"`
}

type preCheckStage struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	DurationMS int64  `json:"duration_ms"`
}

type executeStage struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

type analyzeStage struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Model      string `json:"model"`
	DurationMS int64  `json:"duration_ms"`
}

type verifyStage struct {
	Name         string `json:"name"`
	OK           bool   `json:"ok"`
	Status       string `json:"status"`
	DroppedCount int    `json:"dropped_count"`
	DurationMS   int64  `json:"duration_ms"`
}

type stages struct {
	PreCheck preCheckStage `json:"pre_check"`
	Execute  executeStage  `json:"execute"`
	Analyze  analyzeStage  `json:"analyze"`
	Verify   verifyStage   `json:"verify"`
}

// auditResponse is the exact contract consumed by the dashboard. Keep the
// JSON names stable; the UI depends on every one of them.
type auditResponse struct {
	AuditID            string    `json:"audit_id"`
	StartedAt          string    `json:"started_at"`
	DurationMS         int64     `json:"duration_ms"`
	Command            string    `json:"command"`
	PresetLabel        string    `json:"preset_label"`
	RawStdout          string    `json:"raw_stdout"`
	Stderr             string    `json:"stderr"`
	ExitCode           int       `json:"exit_code"`
	Summary            string    `json:"summary"`
	AIFindings         []finding `json:"ai_findings"`
	VerifiedFindings   []finding `json:"verified_findings"`
	DroppedCount       int       `json:"dropped_count"`
	VerificationStatus string    `json:"verification_status"`
	ModelUsed          string    `json:"model_used"`
	AnalysisStatus     string    `json:"analysis_status"`
	Errors             []string  `json:"errors"`
	Stages             stages    `json:"stages"`
}

type reportInput struct {
	AuditID            string    `json:"audit_id"`
	StartedAt          string    `json:"started_at"`
	DurationMS         int64     `json:"duration_ms"`
	Command            string    `json:"command"`
	PresetLabel        string    `json:"preset_label"`
	RawStdout          string    `json:"raw_stdout"`
	Stderr             string    `json:"stderr"`
	ExitCode           int       `json:"exit_code"`
	Summary            string    `json:"summary"`
	AIFindings         []finding `json:"ai_findings"`
	VerifiedFindings   []finding `json:"verified_findings"`
	DroppedCount       int       `json:"dropped_count"`
	VerificationStatus string    `json:"verification_status"`
	Status             string    `json:"status"`
	ModelUsed          string    `json:"model_used"`
	AnalysisStatus     string    `json:"analysis_status"`
	Errors             []string  `json:"errors"`
}

// reportUpstreamRequest matches the fields required by the Python report
// service. Extra audit metadata is included for a richer PDF.
type reportUpstreamRequest struct {
	AuditID          string    `json:"audit_id"`
	StartedAt        string    `json:"started_at"`
	DurationMS       int64     `json:"duration_ms"`
	Command          string    `json:"command"`
	PresetLabel      string    `json:"preset_label"`
	RawStdout        string    `json:"raw_stdout"`
	Stderr           string    `json:"stderr"`
	ExitCode         int       `json:"exit_code"`
	Summary          string    `json:"summary"`
	VerifiedFindings []finding `json:"verified_findings"`
	DroppedCount     int       `json:"dropped_count"`
	Status           string    `json:"status"`
	ModelUsed        string    `json:"model_used"`
}

type dependencyHealth struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

type healthResponse struct {
	Status       string                      `json:"status"`
	Service      string                      `json:"service"`
	Version      string                      `json:"version"`
	Timestamp    string                      `json:"timestamp"`
	DurationMS   int64                       `json:"duration_ms"`
	Dependencies map[string]dependencyHealth `json:"dependencies"`
}

type apiError struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

// ---------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------

type gateway struct {
	cfg config
}

func newGateway(cfg config) *gateway {
	return &gateway{cfg: cfg}
}

func (g *gateway) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", g.handleIndex)
	mux.HandleFunc("GET /healthz", g.handleHealth)
	mux.HandleFunc("GET /api/presets", g.handlePresets)
	mux.HandleFunc("POST /api/audit", g.handleAudit)
	mux.HandleFunc("POST /api/report", g.handleReport)

	return securityHeaders(requestLogger(recoverer(mux)))
}

// ---------------------------------------------------------------------------
// Handlers - static and metadata
// ---------------------------------------------------------------------------

func (g *gateway) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	page, err := embeddedStatic.ReadFile("static/index.html")
	if err != nil {
		log.Printf("read embedded dashboard: %v", err)
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(page); err != nil {
		log.Printf("write dashboard: %v", err)
	}
}

func (g *gateway) handlePresets(w http.ResponseWriter, r *http.Request) {
	payload := make(map[string]any, len(auditPresets)+1)
	for _, item := range auditPresets {
		payload[item.Label] = item.Command
	}
	payload["presets"] = auditPresets
	writeJSON(w, http.StatusOK, payload)
}

func (g *gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	type check struct {
		key      string
		name     string
		endpoint string
	}
	checks := []check{
		{key: "rust_guardian", name: "Rust Guardian", endpoint: g.cfg.rustGuardianURL + "/health"},
		{key: "python_ai", name: "Python AI", endpoint: g.cfg.pythonAIURL + "/health"},
	}

	results := make(map[string]dependencyHealth, len(checks))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, item := range checks {
		item := item
		wg.Add(1)
		go func() {
			defer wg.Done()
			dep := pingHealth(r.Context(), item.name, item.endpoint)
			mu.Lock()
			results[item.key] = dep
			mu.Unlock()
		}()
	}
	wg.Wait()

	overall := "ok"
	for _, dep := range results {
		if !dep.OK {
			overall = "degraded"
			break
		}
	}

	writeJSON(w, http.StatusOK, healthResponse{
		Status:       overall,
		Service:      serviceName,
		Version:      serviceVersion,
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		DurationMS:   elapsedMS(start),
		Dependencies: results,
	})
}

// ---------------------------------------------------------------------------
// Handler - audit pipeline
// ---------------------------------------------------------------------------

func (g *gateway) handleAudit(w http.ResponseWriter, r *http.Request) {
	auditStart := time.Now()

	var req auditRequest
	if !decodeJSON(w, r, maxAuditBodyBytes, &req) {
		return
	}

	presetID := strings.TrimSpace(req.PresetID)
	rawCommand := strings.TrimSpace(req.Command)

	var command, label string
	switch {
	case presetID != "":
		item, ok := findPresetByID(presetID)
		if !ok {
			writeJSON(w, http.StatusBadRequest, apiError{
				Error:  "unknown preset_id",
				Detail: presetID,
			})
			return
		}
		command = item.Command
		label = item.Label
	case rawCommand != "":
		command = strings.Join(strings.Fields(rawCommand), " ")
		label = "Custom Command"
		if item, ok := findPresetByCommand(command); ok {
			label = item.Label
		}
	default:
		writeJSON(w, http.StatusBadRequest, apiError{
			Error:  "missing audit input",
			Detail: "provide preset_id or command",
		})
		return
	}

	if command == "" {
		writeJSON(w, http.StatusBadRequest, apiError{
			Error:  "missing audit input",
			Detail: "command resolved to an empty string",
		})
		return
	}

	result := newAuditResponse(command, label)
	log.Printf("[audit %s] start command=%q", result.AuditID, command)

	// Stage 1: Rust Guardian allowlist gate. Fail closed: if the gate cannot
	// be reached, nothing is executed and no model is called.
	preStart := time.Now()
	var pre preCheckResponse
	preErr := callUpstream(r.Context(), g.cfg.rustGuardianURL+"/pre-check",
		preCheckRequest{Command: command}, &pre, preCheckTimeout)
	result.Stages.PreCheck.DurationMS = elapsedMS(preStart)

	if preErr != nil {
		message := "pre-check unavailable: " + preErr.Error()
		result.Errors = append(result.Errors, message)
		result.Stages.PreCheck.OK = false
		result.Stages.PreCheck.Allowed = false
		result.Stages.PreCheck.Reason = message
		result.VerificationStatus = "ERROR"
		result.AnalysisStatus = "NOT_RUN"
		result.DurationMS = elapsedMS(auditStart)
		log.Printf("[audit %s] pre-check failed: %v", result.AuditID, preErr)
		writeJSON(w, http.StatusOK, result)
		return
	}

	result.Stages.PreCheck.OK = pre.Allowed
	result.Stages.PreCheck.Allowed = pre.Allowed
	result.Stages.PreCheck.Reason = strings.TrimSpace(pre.Reason)

	if !pre.Allowed {
		result.VerificationStatus = "BLOCKED"
		result.AnalysisStatus = "NOT_RUN"
		result.DurationMS = elapsedMS(auditStart)
		log.Printf("[audit %s] blocked by pre-check: %s", result.AuditID, result.Stages.PreCheck.Reason)
		writeJSON(w, http.StatusOK, result)
		return
	}

	// Stage 2: execute without a shell. Exec.CommandContext + WaitDelay plus
	// separate buffers gives us deterministic evidence and no shell parsing.
	execStart := time.Now()
	stdout, stderr, exitCode, timedOut, startErr := runCommand(r.Context(), command, g.cfg.auditTimeout)
	result.Stages.Execute.DurationMS = elapsedMS(execStart)
	result.Stages.Execute.ExitCode = exitCode
	result.Stages.Execute.TimedOut = timedOut
	result.Stages.Execute.OK = startErr == nil && !timedOut && exitCode == 0
	result.ExitCode = exitCode
	result.Stderr = stderr
	result.RawStdout = combineOutput(stdout, stderr)

	if timedOut {
		result.Errors = append(result.Errors,
			fmt.Sprintf("execute: command exceeded the %s timeout", g.cfg.auditTimeout))
	} else if startErr != nil {
		result.Errors = append(result.Errors, "execute: "+startErr.Error())
	}
	log.Printf("[audit %s] execute exit=%d timed_out=%t stdout=%dB stderr=%dB",
		result.AuditID, exitCode, timedOut, len(stdout), len(stderr))

	// Stage 3: model analysis. A failure here is recorded and the verifier
	// still runs with an empty finding set, which cannot verify anything.
	analyzeStart := time.Now()
	var analysis analyzeResponse
	analyzeErr := callUpstream(r.Context(), g.cfg.pythonAIURL+"/analyze", analyzeRequest{
		Command:   command,
		RawStdout: result.RawStdout,
		ExitCode:  exitCode,
	}, &analysis, analyzeTimeout)
	result.Stages.Analyze.DurationMS = elapsedMS(analyzeStart)

	if analyzeErr != nil {
		result.Errors = append(result.Errors, "analyze: "+analyzeErr.Error())
		result.AnalysisStatus = "ERROR"
		result.AIFindings = []finding{}
		result.Summary = ""
	} else {
		result.Stages.Analyze.OK = true
		result.Summary = analysis.Summary
		result.AIFindings = normalizeFindings(analysis.Findings)
		result.ModelUsed = strings.TrimSpace(analysis.ModelUsed)
		result.Stages.Analyze.Model = result.ModelUsed
		result.AnalysisStatus = strings.TrimSpace(analysis.Status)
		if result.AnalysisStatus == "" {
			if strings.HasPrefix(strings.TrimSpace(result.Summary), "INSUFFICIENT_EVIDENCE") {
				result.AnalysisStatus = "INSUFFICIENT_EVIDENCE"
			} else {
				result.AnalysisStatus = "ANALYZED"
			}
		}
	}
	log.Printf("[audit %s] analyze ok=%t findings=%d model=%q",
		result.AuditID, result.Stages.Analyze.OK, len(result.AIFindings), result.ModelUsed)

	// Stage 4: Pramana gate. Only findings with verbatim evidence survive.
	verifyStart := time.Now()
	var verification verifyResponse
	verifyErr := callUpstream(r.Context(), g.cfg.rustGuardianURL+"/verify", verifyRequest{
		RawStdout:  result.RawStdout,
		AIFindings: result.AIFindings,
	}, &verification, verifyTimeout)
	result.Stages.Verify.DurationMS = elapsedMS(verifyStart)

	if verifyErr != nil {
		result.Errors = append(result.Errors, "verify: "+verifyErr.Error())
		result.Stages.Verify.OK = false
		result.Stages.Verify.Status = "ERROR"
		result.VerificationStatus = "ERROR"
		result.VerifiedFindings = []finding{}
	} else {
		result.Stages.Verify.OK = true
		result.Stages.Verify.Status = strings.TrimSpace(verification.Status)
		result.Stages.Verify.DroppedCount = verification.DroppedCount
		result.DroppedCount = verification.DroppedCount
		result.VerifiedFindings = normalizeFindings(verification.VerifiedFindings)
		if result.Stages.Verify.Status == "" {
			if len(result.VerifiedFindings) > 0 {
				result.Stages.Verify.Status = "VERIFIED"
			} else {
				result.Stages.Verify.Status = "INSUFFICIENT_EVIDENCE"
			}
		}
		result.VerificationStatus = result.Stages.Verify.Status
	}

	result.DurationMS = elapsedMS(auditStart)
	log.Printf("[audit %s] done status=%s verified=%d dropped=%d duration=%dms errors=%d",
		result.AuditID, result.VerificationStatus, len(result.VerifiedFindings),
		result.DroppedCount, result.DurationMS, len(result.Errors))

	// Upstream failures are reported in-band so the UI can render partial
	// state instead of treating the whole audit as a transport failure.
	writeJSON(w, http.StatusOK, result)
}

// ---------------------------------------------------------------------------
// Handler - PDF report
// ---------------------------------------------------------------------------

func (g *gateway) handleReport(w http.ResponseWriter, r *http.Request) {
	var input reportInput
	if !decodeJSON(w, r, maxReportBodyBytes, &input) {
		return
	}

	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = strings.TrimSpace(input.VerificationStatus)
	}
	if status == "" {
		status = "INSUFFICIENT_EVIDENCE"
	}

	verified := input.VerifiedFindings
	if verified == nil {
		verified = []finding{}
	}

	// Send only the fields the PDF service declares. Keeping this payload
	// explicit means a change in the audit response cannot break reporting.
	payload := reportUpstreamRequest{
		AuditID:          input.AuditID,
		Command:          input.Command,
		RawStdout:        input.RawStdout,
		ExitCode:         input.ExitCode,
		Summary:          input.Summary,
		VerifiedFindings: verified,
		DroppedCount:     input.DroppedCount,
		Status:           status,
		ModelUsed:        input.ModelUsed,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("encode report request: %v", err)
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "failed to encode report request"})
		return
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), reportTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.pythonAIURL+"/report", bytes.NewReader(body))
	if err != nil {
		log.Printf("build report request: %v", err)
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "failed to build report request"})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/pdf")

	resp, err := upstreamClient.Do(req)
	if err != nil {
		log.Printf("report upstream error: %v", err)
		writeJSON(w, http.StatusBadGateway, apiError{
			Error:  "report service unavailable",
			Detail: err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		log.Printf("report upstream HTTP %d: %s", resp.StatusCode, snippet(data))
		writeJSON(w, http.StatusBadGateway, apiError{
			Error:  "report service failed",
			Detail: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, snippet(data)),
		})
		return
	}

	pdf, err := io.ReadAll(io.LimitReader(resp.Body, maxPDFBodyBytes+1))
	if err != nil {
		log.Printf("read report PDF: %v", err)
		writeJSON(w, http.StatusBadGateway, apiError{
			Error:  "report service returned an unreadable response",
			Detail: err.Error(),
		})
		return
	}
	if len(pdf) > maxPDFBodyBytes {
		writeJSON(w, http.StatusBadGateway, apiError{Error: "report PDF exceeded the size limit"})
		return
	}
	if len(pdf) == 0 {
		writeJSON(w, http.StatusBadGateway, apiError{Error: "report service returned an empty PDF"})
		return
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF")) {
		log.Printf("report upstream returned a non-PDF payload (%d bytes)", len(pdf))
		writeJSON(w, http.StatusBadGateway, apiError{Error: "report service returned a non-PDF payload"})
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="saptrishi_audit_report.pdf"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(pdf); err != nil {
		log.Printf("write report PDF: %v", err)
		return
	}

	log.Printf("[report] audit=%s bytes=%d duration=%dms", input.AuditID, len(pdf), elapsedMS(start))
}

// ---------------------------------------------------------------------------
// Audit helpers
// ---------------------------------------------------------------------------

func newAuditResponse(command, label string) *auditResponse {
	return &auditResponse{
		AuditID:            newAuditID(),
		StartedAt:          time.Now().UTC().Format(time.RFC3339),
		Command:            command,
		PresetLabel:        label,
		ExitCode:           -1,
		AIFindings:         []finding{},
		VerifiedFindings:   []finding{},
		VerificationStatus: "NOT_RUN",
		AnalysisStatus:     "NOT_RUN",
		Errors:             []string{},
		Stages: stages{
			PreCheck: preCheckStage{Name: "Rust Pre-Check"},
			Execute:  executeStage{Name: "Command Worker", ExitCode: -1},
			Analyze:  analyzeStage{Name: "Ollama Brain"},
			Verify:   verifyStage{Name: "Pramana Gate"},
		},
	}
}

func newAuditID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func normalizeFindings(input []finding) []finding {
	if len(input) == 0 {
		return []finding{}
	}
	output := make([]finding, 0, len(input))
	for _, item := range input {
		output = append(output, finding{
			Claim:   item.Claim,
			Pramana: item.Pramana,
		})
	}
	return output
}

// runCommand executes a command directly, never through a shell. A non-zero
// exit is normal audit data, not an execution error. A timeout or start
// failure is reported separately so the caller can be honest about it.
func runCommand(parent context.Context, command string, timeout time.Duration) (string, string, int, bool, error) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", "", -1, false, errors.New("empty command")
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, fields[0], fields[1:]...)
	cmd.WaitDelay = 2 * time.Second

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return stdout.String(), stderr.String(), -1, true, nil
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.String(), stderr.String(), exitErr.ExitCode(), false, nil
		}
		return stdout.String(), stderr.String(), -1, false, err
	}

	return stdout.String(), stderr.String(), 0, false, nil
}

func combineOutput(stdout, stderr string) string {
	if stderr == "" {
		return stdout
	}
	return stdout + "\n--- STDERR ---\n" + stderr
}

// ---------------------------------------------------------------------------
// Upstream helpers
// ---------------------------------------------------------------------------

func callUpstream(parent context.Context, endpoint string, payload any, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := upstreamClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("request timed out after %s", timeout)
		}
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxUpstreamBodyBytes {
		return fmt.Errorf("response exceeded %d bytes", maxUpstreamBodyBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet(data))
	}

	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("invalid JSON response: %w", err)
	}
	return nil
}

func pingHealth(parent context.Context, name, endpoint string) dependencyHealth {
	start := time.Now()
	dep := dependencyHealth{
		Name:   name,
		URL:    endpoint,
		Status: "down",
	}

	ctx, cancel := context.WithTimeout(parent, healthTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		dep.Error = err.Error()
		dep.DurationMS = elapsedMS(start)
		return dep
	}

	resp, err := upstreamClient.Do(req)
	dep.DurationMS = elapsedMS(start)
	if err != nil {
		dep.Error = err.Error()
		return dep
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	dep.HTTPStatus = resp.StatusCode
	dep.OK = resp.StatusCode >= 200 && resp.StatusCode <= 299
	if dep.OK {
		dep.Status = "ok"
		return dep
	}

	dep.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	return dep
}

// ---------------------------------------------------------------------------
// HTTP helpers and middleware
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("encode JSON response: %v", err)
		http.Error(w, `{"error":"failed to encode response"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)

	if err := decoder.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, apiError{
				Error:  "request body too large",
				Detail: fmt.Sprintf("limit is %d bytes", limit),
			})
			return false
		}
		writeJSON(w, http.StatusBadRequest, apiError{
			Error:  "invalid JSON body",
			Detail: err.Error(),
		})
		return false
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, apiError{
			Error:  "invalid JSON body",
			Detail: "only a single JSON object is allowed",
		})
		return false
	}

	return true
}

func snippet(data []byte) string {
	text := strings.TrimSpace(string(data))
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "(empty response)"
	}
	runes := []rune(text)
	const limit = 300
	if len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return text
}

func elapsedMS(start time.Time) int64 {
	elapsed := time.Since(start).Milliseconds()
	if elapsed < 0 {
		return 0
	}
	return elapsed
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// The dashboard is embedded and self-contained, so inline style and
		// script are the only relaxed sources. Everything else stays self-only.
		header.Set("Content-Security-Policy",
			"default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "+
				"object-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self' 'unsafe-inline'; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	written, err := w.ResponseWriter.Write(data)
	w.bytes += written
	return written, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		writer := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(writer, r)

		status := writer.status
		if status == 0 {
			status = http.StatusOK
		}
		log.Printf("%s %s %d %dB %s", r.Method, r.URL.Path, status, writer.bytes,
			time.Since(start).Round(time.Millisecond))
	})
}

func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic serving %s %s: %v\n%s", r.Method, r.URL.Path, recovered, debug.Stack())
				writeJSON(w, http.StatusInternalServerError, apiError{Error: "internal server error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	cfg := loadConfig()
	gw := newGateway(cfg)

	server := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           gw.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		log.Printf("shutdown signal received, draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown failed: %v", err)
			_ = server.Close()
		}
	}()

	log.Printf("%s v%s listening on :%s (rust=%s python=%s audit_timeout=%s)",
		serviceName, serviceVersion, cfg.port, cfg.rustGuardianURL, cfg.pythonAIURL, cfg.auditTimeout)

	serveErr := server.ListenAndServe()
	stop()
	<-shutdownDone

	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Printf("server error: %v", serveErr)
		os.Exit(1)
	}

	log.Printf("server stopped")
}
