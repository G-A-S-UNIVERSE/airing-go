package zte

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

func TestRemoteONUParsers(t *testing.T) {
	rawBytes, err := os.ReadFile(filepath.Join("testdata", "remote_onu_sample.txt"))
	if err != nil {
		t.Fatalf("read testdata: %v", err)
	}
	raw := string(rawBytes)

	info := &olt.RemoteONUInfo{ONUID: "1/1/1:1"}
	parseRemoteONUEquip(info, raw)
	parseRemoteONUIPHost(info, raw)
	if info.Model != "F670L" || info.HardwareVer != "V9.0" || info.SoftwareVer != "V9.0.11P1N2" {
		t.Fatalf("unexpected equip parse: %+v", info)
	}
	if info.WANIP != "192.0.2.88" || info.WANGateway != "192.0.2.1" || info.WANMAC != "0011.2233.4455" {
		t.Fatalf("unexpected IP host parse: %+v", info)
	}

	bulk := ParseBulkPONRxOutput(raw)
	if len(bulk) != 2 || bulk["1/1/1:1"] != -19.45 || bulk["1/1/1:2"] != -21.10 {
		t.Fatalf("unexpected bulk rx parse: %+v", bulk)
	}
	if got := cleanRemoteSection("%Code 62310: No related information"); got != "" {
		t.Fatalf("expected empty clean section for OLT code, got %q", got)
	}
	if got := cleanRemoteSection("eth_0/1 unlock up"); !strings.Contains(got, "eth_0/1") {
		t.Fatalf("unexpected clean section: %q", got)
	}
}
