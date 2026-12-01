package zte

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

// TestParseONUDetailInfo memverifikasi parser output read-only
// "show gpon onu detail-info gpon-onu_X/X/X:Y" terhadap fixture sintetis.
func TestParseONUDetailInfo(t *testing.T) {
	raw, err := os.ReadFile("testdata/onu_detail_info.txt")
	if err != nil {
		t.Fatalf("baca fixture: %v", err)
	}
	det := &olt.ONUDetail{ONUID: "1/2/6:52"}
	applyONUDetailInfo(det, string(raw))

	if det.SN != "RTEGC0000001A" {
		t.Errorf("SN salah: %q", det.SN)
	}
	if det.ONUType != "ALL" {
		t.Errorf("tipe ONU salah: %q", det.ONUType)
	}
	if det.Name != "Pelanggan Uji" {
		t.Errorf("nama salah: %q", det.Name)
	}
	if det.Description != "zona_uji_1:8_sintetis" {
		t.Errorf("deskripsi salah: %q", det.Description)
	}
	if det.PhaseState != "working" {
		t.Errorf("phase state salah: %q", det.PhaseState)
	}
	if det.DistanceM != 315 {
		t.Errorf("jarak salah: %d", det.DistanceM)
	}
	if det.OnlineFor != "56h 23m 58s" {
		t.Errorf("online duration salah: %q", det.OnlineFor)
	}
}

// TestParseONUStatePhase memverifikasi pembacaan kolom Phase State dari
// output "show gpon onu state gpon-olt_<port> <index>".
func TestParseONUStatePhase(t *testing.T) {
	raw, err := os.ReadFile("testdata/onu_state_olt.txt")
	if err != nil {
		t.Fatalf("baca fixture: %v", err)
	}
	phase := parsePhaseState(string(raw))
	if phase != "working" {
		t.Fatalf("phase state harus working, dapat %q", phase)
	}
}

// TestGetONUDetail_MockTelnet memverifikasi snapshot lengkap satu ONU lewat
// mock telnet: state + detail-info + mac + rx power dalam satu sesi.
func TestGetONUDetail_MockTelnet(t *testing.T) {
	host, port, stop := startMockZTEServer(t)
	defer stop()
	adapter := New(Config{Host: host, Port: port, Username: "ro", Password: "ro", Timeout: 5 * time.Second})

	det, err := adapter.GetONUDetail(context.Background(), "1/2/6:52")
	if err != nil {
		t.Fatalf("GetONUDetail error: %v", err)
	}
	if det.ONUID != "1/2/6:52" {
		t.Errorf("onu_id salah: %q", det.ONUID)
	}
	if det.PhaseState != "working" {
		t.Errorf("phase state salah: %q", det.PhaseState)
	}
	if det.SN != "RTEGC0000001A" {
		t.Errorf("SN salah: %q", det.SN)
	}
	if det.ONUType != "ALL" {
		t.Errorf("tipe ONU salah: %q", det.ONUType)
	}
	if det.Name != "Pelanggan Uji" {
		t.Errorf("nama salah: %q", det.Name)
	}
	if det.DistanceM != 315 {
		t.Errorf("jarak salah: %d", det.DistanceM)
	}
	if det.OnlineFor != "56h 23m 58s" {
		t.Errorf("online duration salah: %q", det.OnlineFor)
	}
	if det.RxPower != -21.35 {
		t.Errorf("rx power salah: %v", det.RxPower)
	}
	if det.MACCount != 1 || len(det.MACs) != 1 {
		t.Fatalf("MAC report salah: count=%d len=%d", det.MACCount, len(det.MACs))
	}
	if det.MACs[0].Address != "0011.2233.4455" {
		t.Errorf("MAC salah: %q", det.MACs[0].Address)
	}
	if !det.ReadOnly {
		t.Error("detail harus ditandai read-only")
	}
}

// TestGetONUDetail_PartialWhenDetailInfoFails memastikan ONU tanpa
// detail-info tetap menghasilkan detail parsial (phase_state dari state),
// tanpa error.
func TestGetONUDetail_PartialWhenDetailInfoFails(t *testing.T) {
	host, port, stop := startMockZTEServer(t)
	defer stop()
	adapter := New(Config{Host: host, Port: port, Username: "ro", Password: "ro", Timeout: 5 * time.Second})

	// ONU 1/1/1:1 tidak punya case detail-info di mock -> "%Error".
	det, err := adapter.GetONUDetail(context.Background(), "1/1/1:1")
	if err != nil {
		t.Fatalf("detail-info gagal seharusnya parsial, bukan error: %v", err)
	}
	if det.PhaseState != "working" {
		t.Errorf("phase state parsial salah: %q", det.PhaseState)
	}
	if det.SN != "" {
		t.Errorf("SN seharusnya kosong saat detail-info gagal: %q", det.SN)
	}
}

// TestGetONUDetail_InvalidID memastikan ID ONU berbahaya ditolak sebelum
// perintah dikirim ke OLT.
func TestGetONUDetail_InvalidID(t *testing.T) {
	adapter := New(Config{Host: "192.0.2.10", Port: 23, Username: "ro", Password: "ro"})
	for _, bad := range []string{"", "1/2/6", "1/2/6:52; reboot", "../../etc", "show running-config"} {
		if _, err := adapter.GetONUDetail(context.Background(), bad); err == nil {
			t.Fatalf("onu_id %q seharusnya ditolak", bad)
		}
	}
}

// TestGetConfigSnapshot_MockTelnet memverifikasi potret running-config
// read-only beserta penandaan read-only.
func TestGetConfigSnapshot_MockTelnet(t *testing.T) {
	host, port, stop := startMockZTEServer(t)
	defer stop()
	adapter := New(Config{Host: host, Port: port, Username: "ro", Password: "ro", Timeout: 5 * time.Second})

	snap, err := adapter.GetConfigSnapshot(context.Background())
	if err != nil {
		t.Fatalf("GetConfigSnapshot error: %v", err)
	}
	if !snap.ReadOnly {
		t.Error("snapshot harus ditandai read-only")
	}
	if snap.Truncated {
		t.Error("snapshot pendek tidak boleh terpotong")
	}
	if !strings.Contains(snap.Config, "hostname OLT-LAB-01") {
		t.Errorf("config tidak berisi hostname: %q", snap.Config)
	}
}

// TestTruncateConfig memverifikasi pemotongan konfigurasi pada batas byte.
func TestTruncateConfig(t *testing.T) {
	long := strings.Repeat("a", maxConfigSnapshotBytes+100)
	out, truncated := truncateConfig(long, maxConfigSnapshotBytes)
	if !truncated {
		t.Fatal("harus terpotong")
	}
	if len(out) != maxConfigSnapshotBytes {
		t.Fatalf("panjang potret salah: %d", len(out))
	}

	short := "konfigurasi pendek"
	out, truncated = truncateConfig(short, maxConfigSnapshotBytes)
	if truncated || out != short {
		t.Fatalf("config pendek tidak boleh diubah: %q truncated=%v", out, truncated)
	}
}

func TestParseDistanceMeters(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"315m", 315},
		{"315 m", 315},
		{"1.2km", 1200},
		{"2km", 2000},
		{"0.55 km", 550},
		{"", 0},
		{"unknown", 0},
	}
	for _, tc := range cases {
		if got := parseDistanceMeters(tc.in); got != tc.want {
			t.Errorf("parseDistanceMeters(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
