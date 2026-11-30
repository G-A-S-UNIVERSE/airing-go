package zte

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestParseMACOutput_ZeroMAC verifies parsing of the read-only output when the
// ONU has no learned MAC (Total mac address : 0). This is the symptom of a
// third-party modem whose VLAN frames are stuck in the internal VEIP module.
func TestParseMACOutput_ZeroMAC(t *testing.T) {
	raw, err := os.ReadFile("testdata/mac_gpon_onu_zero.txt")
	if err != nil {
		t.Fatalf("baca fixture: %v", err)
	}
	rep := ParseMACOutput(string(raw))
	if rep.Count != 0 {
		t.Fatalf("harus count=0, dapat %d", rep.Count)
	}
	if len(rep.MACs) != 0 {
		t.Fatalf("harus tanpa entri MAC, dapat %d", len(rep.MACs))
	}
}

// TestParseMACOutput_OneMAC verifies parsing of a populated MAC table.
func TestParseMACOutput_OneMAC(t *testing.T) {
	raw, err := os.ReadFile("testdata/mac_gpon_onu_one.txt")
	if err != nil {
		t.Fatalf("baca fixture: %v", err)
	}
	rep := ParseMACOutput(string(raw))
	if rep.Count != 1 {
		t.Fatalf("harus count=1, dapat %d", rep.Count)
	}
	if len(rep.MACs) != 1 {
		t.Fatalf("harus 1 entri, dapat %d", len(rep.MACs))
	}
	e := rep.MACs[0]
	if e.Address != "0011.2233.4455" {
		t.Errorf("MAC salah: %q", e.Address)
	}
	if e.VLAN != "201" {
		t.Errorf("VLAN salah: %q", e.VLAN)
	}
	if e.Type != "Dynamic" {
		t.Errorf("tipe salah: %q", e.Type)
	}
	if e.Port != "gpon-onu_1/2/1:1" {
		t.Errorf("port salah: %q", e.Port)
	}
	if e.VC != "vport" {
		t.Errorf("vc salah: %q", e.VC)
	}
}

// TestParseMACOutput_NoTotalLine verifies fallback when the OLT omits the
// "Total mac address" summary line: count is then derived from the rows.
func TestParseMACOutput_NoTotalLine(t *testing.T) {
	raw := "0011.2233.4455   201   Dynamic   gpon-onu_1/2/1:1   vport 1\n"
	rep := ParseMACOutput(raw)
	if rep.Count != 1 {
		t.Fatalf("harus count=1 (fallback), dapat %d", rep.Count)
	}
}

// TestValidateReadOnlyCommand_MACAllowed memastikan perintah MAC lolos
// allowlist strict read-only (prefix "show ").
func TestValidateReadOnlyCommand_MACAllowed(t *testing.T) {
	cmd := "show mac gpon onu gpon-onu_1/2/6:52"
	if err := ValidateReadOnlyCommand(cmd); err != nil {
		t.Fatalf("perintah MAC harus diizinkan: %v", err)
	}
}

// TestGetONUMAC_InvalidONUID memastikan ID ONU berbahaya ditolaksebelum
// perintah dikirim ke OLT.
func TestGetONUMAC_InvalidONUID(t *testing.T) {
	adapter := New(Config{Host: "192.0.2.10", Port: 23, Username: "ro", Password: "ro"})
	for _, bad := range []string{"", "1/2/6", "1/2/6:52; reboot", "../../etc"} {
		if _, err := adapter.GetONUMAC(context.Background(), bad); err == nil {
			t.Fatalf("onu_id %q seharusnya ditolak", bad)
		}
	}
}

// TestGetONUPhaseState_MockTelnet memverifikasi sintaks read-only yang
// benar: show gpon onu state gpon-olt_<port> <index>.
func TestGetONUPhaseState_MockTelnet(t *testing.T) {
	host, port, stop := startMockZTEServer(t)
	defer stop()
	adapter := New(Config{Host: host, Port: port, Username: "ro", Password: "ro", Timeout: 5 * time.Second})
	phase, err := adapter.GetONUPhaseState(context.Background(), "1/1/1:1")
	if err != nil {
		t.Fatalf("GetONUPhaseState error: %v", err)
	}
	if phase != "working" {
		t.Fatalf("phase harus working, dapat %q", phase)
	}
	if _, err := adapter.GetONUPhaseState(context.Background(), "1/1/1:1; reboot"); err == nil {
		t.Fatal("expected invalid onu_id injection to fail")
	}
}

// TestGetONUMAC_MockTelnet memverifikasi pembacaan tabel MAC via mock.
func TestGetONUMAC_MockTelnet(t *testing.T) {
	host, port, stop := startMockZTEServer(t)
	defer stop()
	adapter := New(Config{Host: host, Port: port, Username: "ro", Password: "ro", Timeout: 5 * time.Second})
	rep, err := adapter.GetONUMAC(context.Background(), "1/1/1:1")
	if err != nil {
		t.Fatalf("GetONUMAC error: %v", err)
	}
	if rep.Count != 1 || len(rep.MACs) != 1 {
		t.Fatalf("unexpected MAC report: %+v", rep)
	}
	if rep.ONUID != "1/1/1:1" {
		t.Fatalf("onu_id salah: %q", rep.ONUID)
	}
	_ = errors.New
	_ = strings.TrimSpace
}
