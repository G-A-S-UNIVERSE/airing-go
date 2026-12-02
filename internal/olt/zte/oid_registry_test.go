package zte

import "testing"

func TestONUSuffixFormulas(t *testing.T) {
	id11, err := ONUIDSuffix(1, 1)
	if err != nil {
		t.Fatalf("ONUIDSuffix(1,1) err: %v", err)
	}
	if id11 != 285278465 {
		t.Fatalf("ONUIDSuffix(1,1) = %d, want 285278465", id11)
	}

	id21, err := ONUIDSuffix(2, 1)
	if err != nil {
		t.Fatalf("ONUIDSuffix(2,1) err: %v", err)
	}
	if id21 != 285278721 {
		t.Fatalf("ONUIDSuffix(2,1) = %d, want 285278721", id21)
	}

	tp11, err := ONUTypeSuffix(1, 1)
	if err != nil {
		t.Fatalf("ONUTypeSuffix(1,1) err: %v", err)
	}
	if tp11 != 268501248 {
		t.Fatalf("ONUTypeSuffix(1,1) = %d, want 268501248", tp11)
	}

	tp21, err := ONUTypeSuffix(2, 1)
	if err != nil {
		t.Fatalf("ONUTypeSuffix(2,1) err: %v", err)
	}
	if tp21 != 268566784 {
		t.Fatalf("ONUTypeSuffix(2,1) = %d, want 268566784", tp21)
	}

	slot, pon, ok := DecodeONUIDSuffix(id21)
	if !ok || slot != 2 || pon != 1 {
		t.Fatalf("DecodeONUIDSuffix(%d) = (%d,%d,%v), want (2,1,true)", id21, slot, pon, ok)
	}

	if _, err := ONUIDSuffix(0, 1); err == nil {
		t.Fatal("expected error for slot=0")
	}
	if _, err := ONUIDSuffix(1, 17); err == nil {
		t.Fatal("expected error for pon=17")
	}
}

func TestOpticalAndStatusDecoders(t *testing.T) {
	// raw = 5000 -> 5000*0.002 - 30 = -20.00 dBm
	rx, ok := ConvertRxPowerV21(5000)
	if !ok || rx != -20.0 {
		t.Fatalf("ConvertRxPowerV21(5000) = (%v, %v), want (-20, true)", rx, ok)
	}
	if _, ok := ConvertRxPowerV21(65535); ok {
		t.Fatal("expected sentinel 65535 to be invalid")
	}
	if rxNeg, ok := ConvertRxPowerV21(-1850); !ok || rxNeg != -18.5 {
		t.Fatalf("ConvertRxPowerV21(-1850) = (%v, %v), want (-18.5, true)", rxNeg, ok)
	}

	if got := DecodeStatusV21(3); got != "online" {
		t.Fatalf("DecodeStatusV21(3) = %q, want online", got)
	}
	if got := DecodeStatusV21(1); got != "los" {
		t.Fatalf("DecodeStatusV21(1) = %q, want los", got)
	}
	if got := DecodeOfflineReason(9); got != "dying_gasp" {
		t.Fatalf("DecodeOfflineReason(9) = %q, want dying_gasp", got)
	}

	// Synthetic 8-byte binary SN: "RTEG" + 0xC0 0x00 0x00 0x1A
	sn := DecodeSNBytes([]byte{'R', 'T', 'E', 'G', 0xC0, 0x00, 0x00, 0x1A})
	if sn != "RTEGC000001A" {
		t.Fatalf("DecodeSNBytes = %q, want RTEGC000001A", sn)
	}
}
