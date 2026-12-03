package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/eventbus"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	_ "github.com/G-A-S-UNIVERSE/airing-go/internal/olt/generic"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt/zte"
)

type mockOLT struct{}

func (m *mockOLT) VendorKey() string                                   { return "mock_olt" }
func (m *mockOLT) Connect(_ context.Context) error                     { return nil }
func (m *mockOLT) Disconnect(_ context.Context) error                  { return nil }
func (m *mockOLT) ListONUs(_ context.Context) ([]olt.ONUStatus, error) { return nil, nil }
func (m *mockOLT) GetONU(_ context.Context, onuID string) (*olt.ONUStatus, error) {
	return &olt.ONUStatus{ONUID: onuID, Status: "online", RxPower: -18.5}, nil
}
func (m *mockOLT) RebootONU(_ context.Context, _ string) error { return nil }

func TestServer_HealthAndOLTs(t *testing.T) {
	olt.Register("mock_olt", func() olt.BaseOLTAdapter { return &mockOLT{} })
	bus := eventbus.New(16)
	h := newMux(serverConfig{
		APIToken:      "api-secret",
		WebhookSecret: "wh-secret",
		Bus:           bus,
	})

	// 1. GET /health (no auth)
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /health response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. GET /olts without Bearer token -> 401
	req = httptest.NewRequest(http.MethodGet, "/olts", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 3. GET /olts with Bearer token -> 200 JSON array
	req = httptest.NewRequest(http.MethodGet, "/olts", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var olts []oltSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &olts); err != nil || len(olts) < 2 {
		t.Fatalf("expected >=2 OLT adapters, got %v (err=%v)", olts, err)
	}

	// 4 & 5. Legacy POST /olts/{key}/reboot/{onuID} MUST be blocked (403 write_disabled) when WriteEnabled=false
	for _, key := range []string{"unknown", "mock_olt", "zte_c320"} {
		req = httptest.NewRequest(http.MethodPost, "/olts/"+key+"/reboot/1", nil)
		req.Header.Set("Authorization", "Bearer api-secret")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"write_disabled"`) {
			t.Fatalf("expected 403 write_disabled for /olts/%s/reboot/1, got %d: %s", key, rec.Code, rec.Body.String())
		}
	}

	// 6. POST /webhooks/zabbix with valid HMAC -> 200
	body := `{"event_id":"e1","event_name":"OLT_DOWN","host":"olt-01","status":"PROBLEM"}`
	mac := hmac.New(sha256.New, []byte("wh-secret"))
	mac.Write([]byte(body))
	req = httptest.NewRequest(http.MethodPost, "/webhooks/zabbix", strings.NewReader(body))
	req.Header.Set("X-Zabbix-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for webhook, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. GET /olts/{key}/unconfigured returns 404 for unknown OLT and 200 with UnconfiguredProvider
	mgr, err := NewOLTManager("")
	if err != nil {
		t.Fatalf("NewOLTManager empty: %v", err)
	}
	_ = zte.ErrReadOnlyMode
	h2 := newMux(serverConfig{APIToken: "api-secret", WebhookSecret: "wh-secret", Bus: bus, OLTs: mgr})
	req = httptest.NewRequest(http.MethodGet, "/olts/olt-huntap/unconfigured", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when olt-huntap not configured, got %d", rec.Code)
	}

	// 8. GET /olts/{key}/onu?onu_id=... (canonical query-param route) & legacy /onus/{onuID}
	mgr.units["mock_olt"] = ConfiguredOLT{Key: "mock_olt", Vendor: "mock_olt"}
	mgr.adapters["mock_olt"] = &mockOLT{}

	// Missing onu_id -> 400
	req = httptest.NewRequest(http.MethodGet, "/olts/mock_olt/onu", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when onu_id missing, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid query param with slashes -> 200 and intact onu_id
	req = httptest.NewRequest(http.MethodGet, "/olts/mock_olt/onu?onu_id=1%2F2%2F6%3A52", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"onu_id":"1/2/6:52"`) {
		t.Fatalf("expected 200 with intact onu_id on /onu, got %d: %s", rec.Code, rec.Body.String())
	}

	// Backward-compatible legacy %2F path segment -> 200
	req = httptest.NewRequest(http.MethodGet, "/olts/mock_olt/onus/1%2F2%2F6%3A52", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"onu_id":"1/2/6:52"`) {
		t.Fatalf("expected 200 on legacy /onus/%%2F route, got %d: %s", rec.Code, rec.Body.String())
	}

	// 9. Phase 2B write endpoints MUST return 403 Forbidden when WriteEnabled=false
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/olts/mock_olt/provision/apply"},
		{http.MethodDelete, "/olts/mock_olt/onu?onu_id=1/2/6:52"},
	} {
		req = httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer api-secret")
		rec = httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s expected 403 Forbidden, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 10. Read-only /provision/preview on zte_c320 returns 200 CLI preview without OLT write
	mgr.units["zte-lab"] = ConfiguredOLT{Key: "zte-lab", Vendor: "zte_c320"}
	mgr.adapters["zte-lab"] = zte.New(zte.Config{})
	prevBody := `{"action":"authorize_bridge","onu_id":"1/2/6:52","sn":"RTEGC000001A","name":"TEST_PREVIEW","vlan":100}`
	req = httptest.NewRequest(http.MethodPost, "/olts/zte-lab/provision/preview", strings.NewReader(prevBody))
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vlan port veip_1 mode hybrid") {
		t.Fatalf("expected 200 CLI preview, got %d: %s", rec.Code, rec.Body.String())
	}

	// 11. Capabilities exposes acs_default_configured/url/user without leaking OLT_ACS_PASS
	t.Setenv("OLT_ACS_URL", "http://10.69.69.1:14501")
	t.Setenv("OLT_ACS_USER", "soltcpe")
	t.Setenv("OLT_ACS_PASS", "acs-secret-never-return")
	req = httptest.NewRequest(http.MethodGet, "/olts/zte-lab/capabilities", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"acs_default_configured":true`) {
		t.Fatalf("expected acs_default_configured=true, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "acs-secret-never-return") {
		t.Fatalf("OLT_ACS_PASS leaked in capabilities response: %s", rec.Body.String())
	}

	// 12. GET /olts/{key}/mgmt-ips/suggest computes free IPs from cached scan
	mgr.mu.Lock()
	mgr.mgmtScanCache["zte-lab"] = cachedMgmtScan{
		data: &olt.MgmtIPScanResult{
			Key: "zte-lab",
			UsedIPs: []olt.UsedMgmtIP{
				{IP: "10.3.114.2", ONUID: "1/1/1:1", Mode: "flow_based", VLAN: 777},
			},
			VLANs: []olt.DiscoveredVLAN{
				{VLANID: 777, Name: "MGMT", UplinkTagged: true, ONUCount: 1},
			},
			ONUMgmt: map[string]olt.ONUMgmtStatus{
				"1/1/1:1": {ONUID: "1/1/1:1", Enabled: true, Mode: "flow_based", IPMode: "static", IP: "10.3.114.2", VLAN: 777},
			},
			ReadOnly: true,
		},
		expiresAt: time.Now().Add(time.Minute),
	}
	mgr.mu.Unlock()
	req = httptest.NewRequest(http.MethodGet, "/olts/zte-lab/mgmt-ips/suggest?cidr=10.3.114.0%2F24&gateway=10.3.114.1", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"suggested_ip":"10.3.114.3"`) {
		t.Fatalf("expected suggested_ip=10.3.114.3, got %d: %s", rec.Code, rec.Body.String())
	}

	// 13. GET /olts/{key}/vlans/scan and GET /olts/{key}/onu/mgmt-status read from cached scan
	req = httptest.NewRequest(http.MethodGet, "/olts/zte-lab/vlans/scan", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vlan_id":777`) {
		t.Fatalf("expected 200 vlans scan with 777, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/olts/zte-lab/onu/mgmt-status?onu_id=1%2F1%2F1%3A1", nil)
	req.Header.Set("Authorization", "Bearer api-secret")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"found":true`) || !strings.Contains(rec.Body.String(), `"10.3.114.2"`) {
		t.Fatalf("expected 200 onu mgmt-status, got %d: %s", rec.Code, rec.Body.String())
	}
}
