package aitriage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/G-A-S-UNIVERSE/airing-go/pkg/notify"
)

type captureNotifier struct {
	events []notify.Event
	err    error
}

func (c *captureNotifier) Name() string { return "capture" }
func (c *captureNotifier) Notify(_ context.Context, ev notify.Event) error {
	c.events = append(c.events, ev)
	return c.err
}

func TestAnalyzeEvent_QwenCompatibleSuccess(t *testing.T) {
	var gotAuth, gotPath, gotModel, gotUserContent string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)

		var req chatRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("unmarshal request: %v", err)
		}
		gotModel = req.Model
		if len(req.Messages) >= 2 {
			gotUserContent = req.Messages[1].Content
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "qwen-plus",
			"choices": [{
				"message": {
					"content": "{\"hypothesis\":\"PON port 1/2/3 fiber cut suspected\",\"severity_assessment\":\"critical\",\"recommended_action\":\"Run read-only OLT optical check on port 1/2/3\"}"
				}
			}],
			"usage": {"prompt_tokens": 120, "completion_tokens": 42}
		}`))
	}))
	defer srv.Close()

	client := New(Config{
		BaseURL:       srv.URL + "/compatible-mode/v1",
		APIKey:        "sk-test-secret-value",
		Model:         "qwen-plus",
		MaxInputChars: 128,
	})
	if !client.Enabled() {
		t.Fatal("expected client to be enabled")
	}

	ev := notify.Event{
		Kind:     "olt.down",
		Severity: notify.SeverityCritical,
		Source:   "zabbix",
		Message:  "ctrl\x00char " + strings.Repeat("A", 300),
		Metadata: map[string]string{"olt": "olt-01"},
	}

	res, err := client.AnalyzeEvent(context.Background(), ev)
	if err != nil {
		t.Fatalf("AnalyzeEvent failed: %v", err)
	}
	if gotPath != "/compatible-mode/v1/chat/completions" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if gotAuth != "Bearer sk-test-secret-value" {
		t.Fatalf("unexpected auth header: %s", gotAuth)
	}
	if gotModel != "qwen-plus" {
		t.Fatalf("unexpected model: %s", gotModel)
	}
	if strings.Contains(gotUserContent, "\x00") {
		t.Fatal("control character was not stripped")
	}
	if res.Hypothesis != "PON port 1/2/3 fiber cut suspected" {
		t.Fatalf("unexpected hypothesis: %q", res.Hypothesis)
	}
	if res.RecommendedAction == "" || res.PromptTokens != 120 || res.CompletionTokens != 42 {
		t.Fatalf("unexpected parsed result: %+v", res)
	}
}

func TestAnalyzeEvent_NonJSONFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Check BGP session and interface optics."}}]}`))
	}))
	defer srv.Close()

	client := New(Config{BaseURL: srv.URL, APIKey: "sk-test"})
	res, err := client.AnalyzeEvent(context.Background(), notify.Event{
		Kind:     "traffic.anomaly",
		Severity: notify.SeverityWarning,
		Source:   "akvorado",
		Message:  "Ingress surge",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Hypothesis != "Check BGP session and interface optics." {
		t.Fatalf("unexpected fallback hypothesis: %q", res.Hypothesis)
	}
}

func TestAnalyzeEvent_ErrorHidesAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	secret := "sk-must-not-leak-999"
	client := New(Config{BaseURL: srv.URL, APIKey: secret})
	_, err := client.AnalyzeEvent(context.Background(), notify.Event{
		Kind:     "olt.down",
		Severity: notify.SeverityCritical,
		Message:  "down",
	})
	if err == nil {
		t.Fatal("expected HTTP 429 error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked API key: %v", err)
	}
}

func TestAnalyzeEvent_DisabledWithoutKey(t *testing.T) {
	client := New(Config{})
	if client.Enabled() {
		t.Fatal("expected client without API key to be disabled")
	}
	if _, err := client.AnalyzeEvent(context.Background(), notify.Event{}); err == nil {
		t.Fatal("expected error when disabled")
	}
}

func TestNotifier_EnrichesAndFailOpens(t *testing.T) {
	t.Run("enriches warning and critical", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"model":"qwen-max","choices":[{"message":{"content":"{\"hypothesis\":\"Uplink flapping\",\"recommended_action\":\"Inspect optical Rx\"}"}}]}`))
		}))
		defer srv.Close()

		down := &captureNotifier{}
		n := NewNotifier(New(Config{BaseURL: srv.URL, APIKey: "sk-ok", Model: "qwen-max"}), down, slog.New(slog.NewTextHandler(io.Discard, nil)))

		if err := n.Notify(context.Background(), notify.Event{
			Kind:     "olt.down",
			Severity: notify.SeverityCritical,
			Message:  "OLT-01 unreachable",
		}); err != nil {
			t.Fatalf("Notify failed: %v", err)
		}
		if len(down.events) != 1 {
			t.Fatalf("expected 1 downstream event, got %d", len(down.events))
		}
		got := down.events[0]
		if got.Metadata["ai_hypothesis"] != "Uplink flapping" || got.Metadata["ai_model"] != "qwen-max" {
			t.Fatalf("missing AI metadata: %+v", got.Metadata)
		}
	})

	t.Run("fail-open on upstream outage", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "upstream down", http.StatusBadGateway)
		}))
		defer srv.Close()

		down := &captureNotifier{}
		n := NewNotifier(New(Config{BaseURL: srv.URL, APIKey: "sk-ok"}), down, slog.New(slog.NewTextHandler(io.Discard, nil)))

		if err := n.Notify(context.Background(), notify.Event{
			Kind:     "olt.down",
			Severity: notify.SeverityCritical,
			Message:  "OLT-01 unreachable",
		}); err != nil {
			t.Fatalf("expected fail-open nil error, got %v", err)
		}
		if len(down.events) != 1 {
			t.Fatalf("expected downstream event even when AI fails")
		}
	})

	t.Run("propagates downstream error", func(t *testing.T) {
		down := &captureNotifier{err: errors.New("webhook unreachable")}
		n := NewNotifier(New(Config{}), down, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err := n.Notify(context.Background(), notify.Event{Severity: notify.SeverityInfo}); err == nil {
			t.Fatal("expected downstream error")
		}
	})
}
