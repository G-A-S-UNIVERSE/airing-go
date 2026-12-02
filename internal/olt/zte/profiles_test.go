package zte

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfilesAndCardTemperatureParsing(t *testing.T) {
	rawBytes, err := os.ReadFile(filepath.Join("testdata", "profiles_sample.txt"))
	if err != nil {
		t.Fatalf("read testdata: %v", err)
	}
	raw := string(rawBytes)

	profs := ParseProfileNames(raw)
	if len(profs) < 4 {
		t.Fatalf("expected >=4 profiles, got %v", profs)
	}

	types := ParseONUTypes(raw)
	foundF609 := false
	for _, tp := range types {
		if tp == "F609" {
			foundF609 = true
		}
	}
	if !foundF609 {
		t.Fatalf("expected F609 in ONUTypes, got %v", types)
	}

	temps := ParseCardTemperatureOutput(raw)
	if temps[1] != 44 || temps[3] != 39 {
		t.Fatalf("unexpected card temps: %+v", temps)
	}

	cards := ParseCardsDetailedOutput(raw, temps)
	if len(cards) != 3 {
		t.Fatalf("expected 3 cards, got %d: %+v", len(cards), cards)
	}
	if cards[0].Slot != 1 || cards[0].CfgType != "GTGH" || cards[0].TempCelsius != 44 || cards[0].Role != "gpon" {
		t.Fatalf("unexpected card[0]: %+v", cards[0])
	}
	if cards[1].Role != "control" || cards[1].TempCelsius != 39 {
		t.Fatalf("unexpected card[1]: %+v", cards[1])
	}
}
