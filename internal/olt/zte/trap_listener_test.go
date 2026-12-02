package zte

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	"github.com/gosnmp/gosnmp"
)

func TestParseTrapPacketAndWebhookForward(t *testing.T) {
	idSuf, _ := ONUIDSuffix(2, 6)
	sufStr := fmt.Sprintf(".%d.52", idSuf)

	pktOffline := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "test-trap",
		Variables: []gosnmp.SnmpPDU{
			{Name: OIDSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: OIDTrapOnuOffline},
			{Name: OIDPrefixONUName + sufStr, Type: gosnmp.OctetString, Value: []byte("TEST_ONU_52")},
			{Name: OIDPrefixONUSN + sufStr, Type: gosnmp.OctetString, Value: []byte("RTEGC0000052")},
			{Name: OIDPrefixONUStatus + sufStr, Type: gosnmp.Integer, Value: 1},
			{Name: OIDPrefixONUOfflineReason + sufStr, Type: gosnmp.Integer, Value: 9},
		},
	}

	ev := ParseTrapPacket(pktOffline, "192.0.2.10", map[string]string{"192.0.2.10": "olt-test"})
	if ev == nil {
		t.Fatal("expected non-nil TrapEvent")
	}
	if ev.OLTKey != "olt-test" || ev.EventType != "onu_offline" || ev.ONUID != "1/2/6:52" || ev.SN != "RTEGC0000052" || ev.OfflineReason != "dying_gasp" {
		t.Fatalf("unexpected parsed TrapEvent: %+v", ev)
	}

	// Verify async webhook forwarding
	received := make(chan olt.TrapEvent, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var got olt.TrapEvent
		if err := json.NewDecoder(r.Body).Decode(&got); err == nil {
			received <- got
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tl := NewTrapListener(TrapListenerConfig{
		WebhookURL:   srv.URL,
		WebhookToken: "tok-test",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tl.forwardLoop(ctx)

	tl.queue <- ev
	select {
	case got := <-received:
		if got.SN != "RTEGC0000052" || got.EventType != "onu_offline" {
			t.Fatalf("unexpected webhook payload: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for trap webhook")
	}
}
