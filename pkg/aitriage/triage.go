// Package aitriage provides a zero-dependency, OpenAI-compatible AI incident
// triage adapter designed for Alibaba Cloud Model Studio (Qwen) and compatible
// LLM endpoints. It turns raw FTTH/ISP alerts into structured root-cause
// hypotheses without exposing network credentials or direct device write access.
package aitriage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/pkg/notify"
)

const (
	// DefaultBaseURL targets Alibaba Cloud Model Studio international OpenAI-compatible API.
	DefaultBaseURL = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
	// DefaultModel uses Qwen-Plus for low-latency NOC triage reasoning.
	DefaultModel = "qwen-plus"

	defaultTimeout      = 15 * time.Second
	defaultMaxInputSize = 4096
	maxResponseBytes    = 1 << 20 // 1 MiB
	maxErrorSnippet     = 512
)

const triageSystemPrompt = `You are an ISP/FTTH Network Operations Center (NOC) triage assistant.
Analyze the JSON telemetry event (Zabbix trigger, LibreNMS device state, Akvorado traffic, or read-only OLT diagnostics).
Respond strictly as a compact JSON object with keys:
- "hypothesis": concise probable root cause (max 240 chars)
- "severity_assessment": "info" | "warning" | "critical"
- "recommended_action": concrete read-only verification or dispatch step (max 240 chars)
Never invent device metrics not present in the event.`

// Config configures the OpenAI/Qwen-compatible AI triage client.
type Config struct {
	BaseURL       string
	APIKey        string
	Model         string
	Timeout       time.Duration
	MaxInputChars int
	Client        *http.Client
}

// Result holds structured triage guidance returned by the model.
type Result struct {
	Hypothesis         string `json:"hypothesis"`
	SeverityAssessment string `json:"severity_assessment,omitempty"`
	RecommendedAction  string `json:"recommended_action"`
	Model              string `json:"model,omitempty"`
	PromptTokens       int    `json:"prompt_tokens,omitempty"`
	CompletionTokens   int    `json:"completion_tokens,omitempty"`
	RawSummary         string `json:"raw_summary,omitempty"`
}

// Client calls an OpenAI-compatible /chat/completions endpoint for incident triage.
type Client struct {
	baseURL       string
	apiKey        string
	model         string
	maxInputChars int
	httpClient    *http.Client
	validURL      bool
}

// New creates a Client with safe defaults. It never fails at startup; call Enabled()
// to check whether APIKey and BaseURL are valid for active triage.
func New(cfg Config) *Client {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultModel
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxInput := cfg.MaxInputChars
	if maxInput <= 0 {
		maxInput = defaultMaxInputSize
	}
	httpClient := cfg.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}

	u, err := url.Parse(baseURL)
	validURL := err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""

	return &Client{
		baseURL:       baseURL,
		apiKey:        strings.TrimSpace(cfg.APIKey),
		model:         model,
		maxInputChars: maxInput,
		httpClient:    httpClient,
		validURL:      validURL,
	}
}

// Enabled reports whether the triage client has an API key and valid HTTP(S) base URL.
func (c *Client) Enabled() bool {
	return c != nil && c.apiKey != "" && c.validURL
}

// Model returns the configured model identifier.
func (c *Client) Model() string {
	if c == nil {
		return ""
	}
	return c.model
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// AnalyzeEvent sends a sanitized telemetry event to the LLM endpoint and parses
// a concise triage recommendation. Never leaks the API key in returned errors.
func (c *Client) AnalyzeEvent(ctx context.Context, event notify.Event) (Result, error) {
	if !c.Enabled() {
		return Result{}, errors.New("aitriage: client disabled or invalid base URL")
	}

	payloadJSON, err := json.Marshal(sanitizeEvent(event, c.maxInputChars))
	if err != nil {
		return Result{}, fmt.Errorf("aitriage: marshal event: %w", err)
	}

	reqBody, err := json.Marshal(chatRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: triageSystemPrompt},
			{Role: "user", Content: string(payloadJSON)},
		},
		Temperature: 0.1,
		MaxTokens:   400,
	})
	if err != nil {
		return Result{}, fmt.Errorf("aitriage: marshal request: %w", err)
	}

	endpoint := c.baseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return Result{}, fmt.Errorf("aitriage: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("aitriage: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Result{}, fmt.Errorf("aitriage: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(rawBody))
		if len(snippet) > maxErrorSnippet {
			snippet = snippet[:maxErrorSnippet]
		}
		return Result{}, fmt.Errorf("aitriage: upstream HTTP %d: %s", resp.StatusCode, snippet)
	}

	var parsed chatResponse
	if err := json.Unmarshal(rawBody, &parsed); err != nil {
		return Result{}, fmt.Errorf("aitriage: decode response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return Result{}, errors.New("aitriage: empty choices in model response")
	}

	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	res := parseModelContent(content)
	if res.Model == "" {
		res.Model = parsed.Model
	}
	if res.Model == "" {
		res.Model = c.model
	}
	res.PromptTokens = parsed.Usage.PromptTokens
	res.CompletionTokens = parsed.Usage.CompletionTokens
	return res, nil
}

func parseModelContent(content string) Result {
	cleaned := strings.TrimSpace(content)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)

	var out Result
	if err := json.Unmarshal([]byte(cleaned), &out); err == nil && (out.Hypothesis != "" || out.RecommendedAction != "") {
		out.RawSummary = content
		return out
	}

	return Result{
		Hypothesis: truncateString(content, 240),
		RawSummary: content,
	}
}

func sanitizeEvent(ev notify.Event, maxLen int) notify.Event {
	out := notify.Event{
		Kind:     sanitizeText(ev.Kind, 128),
		Severity: ev.Severity,
		Source:   sanitizeText(ev.Source, 128),
		Message:  sanitizeText(ev.Message, maxLen),
	}
	if len(ev.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(ev.Metadata))
		for k, v := range ev.Metadata {
			sk := sanitizeText(k, 64)
			if sk == "" {
				continue
			}
			out.Metadata[sk] = sanitizeText(v, 512)
		}
	}
	return out
}

func sanitizeText(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	return truncateString(strings.TrimSpace(b.String()), maxLen)
}

func truncateString(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// Notifier wraps an optional downstream notify.Notifier, enriching warning/critical
// events with AI triage metadata while failing open if the LLM endpoint is unavailable.
type Notifier struct {
	client     *Client
	downstream notify.Notifier
	logger     *slog.Logger
}

// NewNotifier creates a fail-open AI triage notifier wrapper.
func NewNotifier(client *Client, downstream notify.Notifier, logger *slog.Logger) *Notifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &Notifier{
		client:     client,
		downstream: downstream,
		logger:     logger,
	}
}

// Name implements notify.Notifier.
func (n *Notifier) Name() string { return "aitriage" }

// Notify runs AI triage on warning/critical events when enabled, attaches concise
// triage fields to metadata, and always forwards the event to downstream if configured.
func (n *Notifier) Notify(ctx context.Context, event notify.Event) error {
	enriched := cloneEvent(event)
	if n != nil && n.client.Enabled() && shouldTriage(event.Severity) {
		res, err := n.client.AnalyzeEvent(ctx, event)
		if err != nil {
			n.logger.Warn("ai triage failed; continuing fail-open", "kind", event.Kind, "error", err)
		} else {
			if enriched.Metadata == nil {
				enriched.Metadata = make(map[string]string, 3)
			}
			enriched.Metadata["ai_model"] = res.Model
			if res.Hypothesis != "" {
				enriched.Metadata["ai_hypothesis"] = res.Hypothesis
			}
			if res.RecommendedAction != "" {
				enriched.Metadata["ai_recommended_action"] = res.RecommendedAction
			}
			n.logger.Info("ai triage completed",
				"kind", event.Kind,
				"model", res.Model,
				"prompt_tokens", res.PromptTokens,
				"completion_tokens", res.CompletionTokens,
			)
		}
	}

	if n != nil && n.downstream != nil {
		return n.downstream.Notify(ctx, enriched)
	}
	return nil
}

func shouldTriage(sev notify.Severity) bool {
	return sev == notify.SeverityWarning || sev == notify.SeverityCritical
}

func cloneEvent(ev notify.Event) notify.Event {
	out := ev
	if len(ev.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(ev.Metadata)+3)
		for k, v := range ev.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}
