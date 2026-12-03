package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/enricher"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/eventbus"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/rules"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/webhook"
	"github.com/G-A-S-UNIVERSE/airing-go/pkg/notify"
)

const appVersion = "0.2.0"

type serverConfig struct {
	APIToken      string
	WebhookSecret string
	Bus           *eventbus.Bus
	OLTs          *OLTManager
	Logger        *slog.Logger
	WriteEnabled  bool
}

type oltSummary struct {
	Key        string `json:"key"`
	Name       string `json:"name,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Connected  bool   `json:"connected"`
	Configured bool   `json:"configured"`
	ReadOnly   bool   `json:"read_only"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func requireBearer(token string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if token == "" || !strings.HasPrefix(auth, prefix) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		got := strings.TrimPrefix(auth, prefix)
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func newMux(cfg serverConfig) http.Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"version": appVersion,
		})
	})

	mux.Handle("POST /webhooks/zabbix", webhook.NewZabbixHandler(cfg.WebhookSecret, cfg.Bus, logger))

	mux.HandleFunc("GET /olts", requireBearer(cfg.APIToken, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, cfg.OLTs.ListSummaries())
	}))

	mux.HandleFunc("GET /olts/{key}/summary", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		force := r.URL.Query().Get("refresh") == "1"
		sum, status, err := cfg.OLTs.Summary(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, sum)
	}))

	mux.HandleFunc("GET /olts/{key}/onus", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		statusFilter := r.URL.Query().Get("status")
		force := r.URL.Query().Get("refresh") == "1"
		onus, status, err := cfg.OLTs.ListONUs(r.Context(), key, statusFilter, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"read_only": true,
			"count":     len(onus),
			"onus":      onus,
		})
	}))

	// Canonical query-param route for single-ONU telemetry: ONU IDs ("X/Y/Z:N")
	// contain slashes that break unescaped path segments and proxies that normalize %2F.
	mux.HandleFunc("GET /olts/{key}/onu", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := strings.TrimSpace(r.URL.Query().Get("onu_id"))
		if onuID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing required query parameter: onu_id"})
			return
		}
		st, status, err := cfg.OLTs.GetONU(r.Context(), key, onuID)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	// Legacy path-segment route retained for backward compatibility (requires %2F-encoded onuID).
	mux.HandleFunc("GET /olts/{key}/onus/{onuID}", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := strings.TrimSpace(r.URL.Query().Get("onu_id"))
		if onuID == "" {
			onuID = r.PathValue("onuID")
		}
		st, status, err := cfg.OLTs.GetONU(r.Context(), key, onuID)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("GET /olts/{key}/unconfigured", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onus, status, err := cfg.OLTs.ListUnconfiguredONUs(r.Context(), key)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":          key,
			"read_only":    true,
			"count":        len(onus),
			"unconfigured": onus,
		})
	}))

	// Catatan: ID ONU berformat "X/Y/Z:N" memuat slash, sehingga TIDAK boleh
	// dipakai sebagai path segment (Go ServeMux tidak meng-decode %2F pada
	// wildcard path). Karena itu onu_id diambil lewat query parameter.
	mux.HandleFunc("GET /olts/{key}/onus/mac", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := r.URL.Query().Get("onu_id")
		rep, status, err := cfg.OLTs.GetONUMAC(r.Context(), key, onuID)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"onu_id":    rep.ONUID,
			"mac_count": rep.Count,
			"macs":      rep.MACs,
			"phase":     rep.Phase,
			"read_only": true,
		})
	}))

	// Catatan: ID ONU berformat "X/Y/Z:N" memuat slash, sehingga TIDAK boleh
	// dipakai sebagai path segment. Karena itu onu_id diambil lewat query parameter.
	mux.HandleFunc("GET /olts/{key}/onu-detail", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := r.URL.Query().Get("onu_id")
		det, status, err := cfg.OLTs.GetONUDetail(r.Context(), key, onuID)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, det)
	}))

	mux.HandleFunc("GET /olts/{key}/config-snapshot", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		snap, status, err := cfg.OLTs.GetConfigSnapshot(r.Context(), key)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	}))

	// Phase 2A extended read-only SmartOLT-parity routes
	mux.HandleFunc("GET /olts/{key}/cards", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		force := r.URL.Query().Get("refresh") == "1"
		cards, status, err := cfg.OLTs.GetCards(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"read_only": true,
			"count":     len(cards),
			"cards":     cards,
		})
	}))

	mux.HandleFunc("GET /olts/{key}/uplinks", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		force := r.URL.Query().Get("refresh") == "1"
		uplinks, status, err := cfg.OLTs.GetUplinks(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"read_only": true,
			"count":     len(uplinks),
			"uplinks":   uplinks,
		})
	}))

	mux.HandleFunc("GET /olts/{key}/profiles", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		force := r.URL.Query().Get("refresh") == "1"
		profs, status, err := cfg.OLTs.GetProfiles(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"read_only": true,
			"profiles":  profs,
		})
	}))

	mux.HandleFunc("GET /olts/{key}/pon/{slot}/{pon}/onus", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		slot, err1 := strconv.Atoi(r.PathValue("slot"))
		pon, err2 := strconv.Atoi(r.PathValue("pon"))
		if err1 != nil || err2 != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid slot or pon integer"})
			return
		}
		onus, status, err := cfg.OLTs.ListPONONUs(r.Context(), key, slot, pon)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"slot":      slot,
			"pon":       pon,
			"read_only": true,
			"count":     len(onus),
			"onus":      onus,
		})
	}))

	mux.HandleFunc("GET /olts/{key}/pon/{slot}/{pon}/empty-ids", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		slot, err1 := strconv.Atoi(r.PathValue("slot"))
		pon, err2 := strconv.Atoi(r.PathValue("pon"))
		if err1 != nil || err2 != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid slot or pon integer"})
			return
		}
		ids, status, err := cfg.OLTs.FindEmptyONUIDs(r.Context(), key, slot, pon)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":       key,
			"slot":      slot,
			"pon":       pon,
			"read_only": true,
			"count":     len(ids),
			"empty_ids": ids,
		})
	}))

	mux.HandleFunc("GET /olts/{key}/remote-onu", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := strings.TrimSpace(r.URL.Query().Get("onu_id"))
		if onuID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing required query parameter: onu_id"})
			return
		}
		info, status, err := cfg.OLTs.GetRemoteONU(r.Context(), key, onuID)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, info)
	}))

	mux.HandleFunc("GET /olts/{key}/mgmt-ips/suggest", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		q := r.URL.Query()
		force := q.Get("refresh") == "1"
		sug, status, err := cfg.OLTs.SuggestMgmtIPs(
			r.Context(), key,
			q.Get("cidr"), q.Get("gateway"), q.Get("start_ip"), q.Get("end_ip"),
			force,
		)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, sug)
	}))

	mux.HandleFunc("GET /olts/{key}/vlans/scan", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		force := r.URL.Query().Get("refresh") == "1"
		scan, status, err := cfg.OLTs.ScanVLANsAndMgmt(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":            key,
			"read_only":      true,
			"scanned_bytes":  scan.ScannedBytes,
			"vlans":          scan.VLANs,
			"onu_mgmt_count": len(scan.ONUMgmt),
			"used_ips_count": len(scan.UsedIPs),
		})
	}))

	mux.HandleFunc("GET /olts/{key}/onu/mgmt-status", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		onuID := strings.TrimSpace(r.URL.Query().Get("onu_id"))
		if onuID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing required query parameter: onu_id"})
			return
		}
		force := r.URL.Query().Get("refresh") == "1"
		scan, status, err := cfg.OLTs.ScanVLANsAndMgmt(r.Context(), key, force)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		st, found := scan.ONUMgmt[onuID]
		if !found {
			st = olt.ONUMgmtStatus{ONUID: onuID, Enabled: false, IPMode: "inactive"}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"key":          key,
			"read_only":    true,
			"found":        found,
			"mgmt_status":  st,
			"ip_profiles":  scan.IPProfiles,
			"vlan_profiles": scan.VLANProfiles,
		})
	}))

	// Read-only CLI simulator (Dry-Run Preview; never opens a write session to OLT).
	mux.HandleFunc("POST /olts/{key}/provision/preview", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		var req olt.ProvisionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		prev, status, err := cfg.OLTs.PreviewProvision(r.Context(), key, req)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, prev)
	}))

	// Phase 2B write guards: blocked (403 Forbidden) whenever OLT_WRITE_ENABLED != true.
	handleGatedWrite := func(forcedAction string) http.HandlerFunc {
		return requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
			if !cfg.WriteEnabled {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":         "write_disabled",
					"write_enabled": false,
					"read_only":     true,
				})
				return
			}
			key := r.PathValue("key")
			var envelope struct {
				ConfirmToken string                `json:"confirm_token"`
				Request      *olt.ProvisionRequest `json:"request"`
				olt.ProvisionRequest
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading request body"})
				return
			}
			if len(strings.TrimSpace(string(body))) > 0 {
				if err := json.Unmarshal(body, &envelope); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
					return
				}
			}
			req := envelope.ProvisionRequest
			if envelope.Request != nil {
				req = *envelope.Request
			}
			if forcedAction != "" {
				req.Action = forcedAction
			}
			if strings.TrimSpace(req.ONUID) == "" {
				if qid := strings.TrimSpace(r.URL.Query().Get("onu_id")); qid != "" {
					req.ONUID = qid
				} else if pid := strings.TrimSpace(r.PathValue("onuID")); pid != "" {
					req.ONUID = pid
				}
			}
			if strings.TrimSpace(req.ConfirmSN) == "" {
				if qcsn := strings.TrimSpace(r.URL.Query().Get("confirm_sn")); qcsn != "" {
					req.ConfirmSN = qcsn
				}
			}
			confirmToken := strings.TrimSpace(envelope.ConfirmToken)
			if confirmToken == "" {
				if htok := strings.TrimSpace(r.Header.Get("X-OLT-Confirm-Token")); htok != "" {
					confirmToken = htok
				} else if qtok := strings.TrimSpace(r.URL.Query().Get("confirm_token")); qtok != "" {
					confirmToken = qtok
				}
			}
			if confirmToken == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing required confirm_token"})
				return
			}
			res, status, err := cfg.OLTs.ApplyProvision(r.Context(), key, req, confirmToken)
			if err != nil {
				writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
				return
			}
			writeJSON(w, http.StatusOK, res)
		})
	}
	mux.HandleFunc("GET /olts/{key}/capabilities", requireBearer(cfg.APIToken, func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		caps, status, err := cfg.OLTs.Capabilities(key)
		if err != nil {
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, caps)
	}))

	mux.HandleFunc("POST /olts/{key}/provision/apply", handleGatedWrite(""))
	mux.HandleFunc("POST /olts/{key}/onu/replace-sn", handleGatedWrite("replace_sn"))
	mux.HandleFunc("PATCH /olts/{key}/onu/service", handleGatedWrite("update_service"))
	mux.HandleFunc("PATCH /olts/{key}/onu/mgmt", handleGatedWrite("update_mgmt_ip"))
	mux.HandleFunc("POST /olts/{key}/onu/port-state", handleGatedWrite("port_state"))
	mux.HandleFunc("POST /olts/{key}/onu/admin-state", handleGatedWrite("onu_admin"))
	mux.HandleFunc("POST /olts/{key}/onu/reboot", handleGatedWrite("reboot"))
	mux.HandleFunc("POST /olts/{key}/onu/factory-reset", handleGatedWrite("factory_reset"))
	mux.HandleFunc("POST /olts/{key}/save-flash", handleGatedWrite("save_flash"))
	mux.HandleFunc("DELETE /olts/{key}/onu", handleGatedWrite("unprovision"))
	// Legacy reboot route gated identically to close unconfirmed bypass.
	mux.HandleFunc("POST /olts/{key}/reboot/{onuID}", handleGatedWrite("reboot"))

	return mux
}

type slogNotifier struct {
	logger *slog.Logger
}

func (n *slogNotifier) Name() string { return "slog" }

func (n *slogNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.logger.Info("notify event dispatched",
		"kind", ev.Kind,
		"severity", ev.Severity,
		"source", ev.Source,
		"message", ev.Message,
	)
	return nil
}

func processEvent(
	ctx context.Context,
	ev eventbus.Event,
	enr *enricher.Enricher,
	eng *rules.Engine,
	notifier notify.Notifier,
	logger *slog.Logger,
) {
	if enr != nil {
		enr.Enrich(ctx, &ev)
	}
	act := eng.Evaluate(ev)

	if act.Type == "fetch_onus" && act.OLTKey != "" {
		adapter, err := olt.New(act.OLTKey)
		if err != nil {
			logger.Warn("worker: unknown OLT adapter", "olt_key", act.OLTKey, "error", err)
		} else if onus, err := adapter.ListONUs(ctx); err != nil {
			logger.Warn("worker: ListONUs failed", "olt_key", act.OLTKey, "error", err)
		} else {
			logger.Info("worker: fetched ONUs", "olt_key", act.OLTKey, "count", len(onus))
		}
	}

	if notifier != nil {
		sev := notify.SeverityInfo
		switch strings.ToLower(ev.Severity) {
		case "high", "disaster", "critical":
			sev = notify.SeverityCritical
		case "warning", "average":
			sev = notify.SeverityWarning
		}
		if err := notifier.Notify(ctx, notify.Event{
			Kind:     ev.Name,
			Severity: sev,
			Source:   "zabbix",
			Message:  act.Message,
			Metadata: buildNotifyMetadata(ev),
		}); err != nil {
			logger.Error("worker: notify failed", "event_id", ev.ID, "error", err)
		}
	}
}

func buildNotifyMetadata(ev eventbus.Event) map[string]string {
	meta := make(map[string]string, len(ev.Tags)+7)
	maps.Copy(meta, ev.Tags)
	meta["host"] = ev.Host
	meta["event_id"] = ev.ID
	meta["status"] = ev.Status
	meta["zabbix_severity"] = ev.Severity
	meta["flow_records"] = strconv.Itoa(len(ev.Flows))
	if ev.Device != nil {
		if ev.Device.Hostname != "" {
			meta["device_hostname"] = ev.Device.Hostname
		}
		if ev.Device.SysName != "" {
			meta["device_sysname"] = ev.Device.SysName
		}
	}
	return meta
}
