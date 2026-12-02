package zte

import (
	"context"
	"strings"
	"testing"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

func TestPreviewProvisionModesAndAntiInjection(t *testing.T) {
	ad := New(Config{})

	prev, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:      "authorize_bridge",
		ONUID:       "1/2/6:52",
		SN:          "rtegc000001a",
		ONUType:     "F609",
		Name:        "TEST CUSTOMER 01",
		VLAN:        100,
		UpProfile:   "UP-50M",
		DownProfile: "DOWN-50M",
	})
	if err != nil {
		t.Fatalf("authorize_bridge preview err: %v", err)
	}
	joined := strings.Join(prev.Commands, "\n")
	if !strings.Contains(joined, "onu 52 type F609 sn RTEGC000001A") {
		t.Fatalf("missing normalized onu authorize line:\n%s", joined)
	}
	if !strings.Contains(joined, "vlan port veip_1 mode hybrid") {
		t.Fatalf("missing veip_1 hybrid line:\n%s", joined)
	}
	if !strings.Contains(joined, "name TEST_CUSTOMER_01") {
		t.Fatalf("expected spaces normalized to underscores:\n%s", joined)
	}

	// PPPoE preview
	pppoe, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:    "authorize_pppoe",
		ONUID:     "1/1/1:1",
		SN:        "RTEGC0000002",
		Name:      "TEST_PPPOE",
		VLAN:      200,
		PPPoEUser: "user@test.example",
		PPPoEPass: "secret123",
	})
	if err != nil {
		t.Fatalf("authorize_pppoe preview err: %v", err)
	}
	if !strings.Contains(strings.Join(pppoe.Commands, "\n"), "wan-ip 1 mode pppoe username user@test.example") {
		t.Fatalf("missing pppoe wan-ip command: %v", pppoe.Commands)
	}

	// CLI Injection tests (SEC-01 & SEC-04)
	injectCases := []olt.ProvisionRequest{
		{Action: "authorize_bridge", ONUID: "1/2/6:52\nno onu 1", SN: "RTEGC0000001", Name: "OK", VLAN: 100},
		{Action: "authorize_bridge", ONUID: "1/2/6:52", SN: "RTEG;reload", Name: "OK", VLAN: 100},
		{Action: "authorize_bridge", ONUID: "1/2/6:52", SN: "RTEGC0000001", Name: "BAD|PIPE", VLAN: 100},
		{Action: "authorize_bridge", ONUID: "1/2/6:52", SN: "RTEGC0000001", Name: "BAD$CMD", VLAN: 100},
		{Action: "authorize_bridge", ONUID: "1/2/6:52", SN: "RTEGC0000001", Name: "BAD?HELP", VLAN: 100},
		{Action: "authorize_bridge", ONUID: "1/2/6:52", SN: "RTEGC0000001", Name: "OK", VLAN: 5000},
		{Action: "unprovision", ONUID: "1/2/6:52", SN: "RTEGC0000001", Name: "OK", VLAN: 100},
	}
	for i, tc := range injectCases {
		if _, err := ad.PreviewProvision(context.Background(), tc); err == nil {
			t.Fatalf("case %d: expected injection/validation error, got nil", i)
		}
	}
}
