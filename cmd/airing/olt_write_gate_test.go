package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/eventbus"
)

func TestWriteGateRoutesBlockedWhenDisabledAndRequireConfirmTokenWhenEnabled(t *testing.T) {
	mgrRO, err := NewOLTManagerWithOptions(`[{"key":"zte-lab","vendor":"zte_c320","host":"127.0.0.1","port":2309}]`, false, false)
	if err != nil {
		t.Fatalf("NewOLTManagerWithOptions RO: %v", err)
	}
	hRO := newMux(serverConfig{
		APIToken:     "api-secret",
		Bus:          eventbus.New(4),
		OLTs:         mgrRO,
		WriteEnabled: false,
	})

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/olts/zte-lab/provision/apply", `{}`},
		{http.MethodPost, "/olts/zte-lab/onu/replace-sn", `{}`},
		{http.MethodPatch, "/olts/zte-lab/onu/service", `{}`},
		{http.MethodPatch, "/olts/zte-lab/onu/mgmt", `{}`},
		{http.MethodPost, "/olts/zte-lab/onu/port-state", `{}`},
		{http.MethodPost, "/olts/zte-lab/onu/admin-state", `{}`},
		{http.MethodPost, "/olts/zte-lab/onu/reboot", `{}`},
		{http.MethodPost, "/olts/zte-lab/onu/factory-reset", `{}`},
		{http.MethodPost, "/olts/zte-lab/save-flash", `{}`},
		{http.MethodDelete, "/olts/zte-lab/onu?onu_id=1/1/1:1", ``},
		{http.MethodPost, "/olts/zte-lab/reboot/1-1-1", ``},
	}

	for _, tc := range routes {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer api-secret")
		rec := httptest.NewRecorder()
		hRO.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("RO %s %s expected 403 Forbidden, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "write_disabled" {
			t.Fatalf("RO %s %s expected error=write_disabled, got %v", tc.method, tc.path, resp)
		}
	}

	// When WriteEnabled=true, endpoints MUST still reject requests without valid confirm_token (400).
	mgrRW, err := NewOLTManagerWithOptions(`[{"key":"zte-lab","vendor":"zte_c320","host":"127.0.0.1","port":2309}]`, true, false)
	if err != nil {
		t.Fatalf("NewOLTManagerWithOptions RW: %v", err)
	}
	hRW := newMux(serverConfig{
		APIToken:     "api-secret",
		Bus:          eventbus.New(4),
		OLTs:         mgrRW,
		WriteEnabled: true,
	})

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/olts/zte-lab/onu/reboot", `{"onu_id":"1/1/1:1"}`},
		{http.MethodPatch, "/olts/zte-lab/onu/mgmt", `{"onu_id":"1/1/1:1"}`},
		{http.MethodPost, "/olts/zte-lab/reboot/1%2F1%2F1%3A1", ``},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer api-secret")
		rec := httptest.NewRecorder()
		hRW.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("RW missing token %s %s expected 400 BadRequest, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Capabilities endpoint reflects runtime flags
	capReq := httptest.NewRequest(http.MethodGet, "/olts/zte-lab/capabilities", nil)
	capReq.Header.Set("Authorization", "Bearer api-secret")
	capRec := httptest.NewRecorder()
	hRW.ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusOK {
		t.Fatalf("GET capabilities expected 200, got %d: %s", capRec.Code, capRec.Body.String())
	}
	var caps map[string]any
	if err := json.Unmarshal(capRec.Body.Bytes(), &caps); err != nil || caps["write_enabled"] != true || caps["destructive_write_enabled"] != false {
		t.Fatalf("unexpected capabilities payload: %s (err=%v)", capRec.Body.String(), err)
	}
}
