package zte

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseRunningConfigMgmtInventoryAndSuggest(t *testing.T) {
	// Include >210KB padding before ONU entries to verify ParseRunningConfigMgmtInventory
	// does NOT suffer from the 200KB truncation trap.
	var sb strings.Builder
	sb.WriteString(`
onu profile ip 10.3.114.1/1.1.1.1 gateway 10.3.114.1 primary-dns 1.1.1.1
onu profile ip 10.3.112.1/10.3.112.1 gateway 10.3.112.1 primary-dns 8.8.8.8 secondary-dns 8.8.4.4
onu profile vlan vlan777 tag-mode tag cvlan 777
onu profile vlan vlan775 tag-mode tag cvlan 775
`)
	paddingLine := "! padding line for untruncated running config verification 0123456789abcdef0123456789abcdef\n"
	for sb.Len() < 215000 {
		sb.WriteString(paddingLine)
	}
	sb.WriteString(`
pon-onu-mng gpon-onu_1/1/10:10
  service SVC-1-VLAN0205-PAPRINGAN gemport 1 vlan 205
  service VLAN0777 gemport 2 vlan 777
  wan-ip 2 mode static ip-profile 10.3.114.1/1.1.1.1 ip-address 10.3.114.2 mask 255.255.255.0 vlan-profile vlan777 host 2
  wan-ip 2 ping-response enable traceroute-response enable
!
pon-onu-mng gpon-onu_1/1/1:2
  flow 2 pri 2 vlan 777
  ip-host 2 ip 10.3.114.3 mask 255.255.255.0 gateway 10.3.114.1
  vlan-filter iphost 2 pri 2 vlan 777
!
pon-onu-mng gpon-onu_1/2/1:4
  ip-host 2 ip 10.3.112.13 mask 255.255.255.0 gateway 10.3.112.1
  vlan-filter iphost 2 pri 2 vlan 775
!
`)

	scan := ParseRunningConfigMgmtInventory(sb.String())
	scan.Key = "olt-papringan"

	if scan.ScannedBytes < 215000 {
		t.Fatalf("expected scanned_bytes > 215000, got %d", scan.ScannedBytes)
	}
	if len(scan.IPProfiles) != 2 || scan.IPProfiles[0].Name != "10.3.114.1/1.1.1.1" {
		t.Fatalf("unexpected ip profiles: %+v", scan.IPProfiles)
	}
	if len(scan.VLANProfiles) != 2 || scan.VLANProfiles[1].CVLAN != 775 {
		t.Fatalf("unexpected vlan profiles: %+v", scan.VLANProfiles)
	}
	if len(scan.UsedIPs) != 3 {
		t.Fatalf("expected 3 used IPs past 215KB, got %+v", scan.UsedIPs)
	}
	if scan.UsedIPs[0].Mode != "service_based" || scan.UsedIPs[0].VLAN != 777 {
		t.Fatalf("unexpected first used IP: %+v", scan.UsedIPs[0])
	}
	if scan.UsedIPs[1].Mode != "flow_based" || scan.UsedIPs[1].VLAN != 777 {
		t.Fatalf("unexpected second used IP: %+v", scan.UsedIPs[1])
	}
	if scan.UsedIPs[2].VLAN != 775 {
		t.Fatalf("expected huntap VLAN 775, got %+v", scan.UsedIPs[2])
	}

	// Suggest inside 10.3.114.0/24 skipping gateway (.1) and used (.2, .3) -> .4
	sug, err := SuggestFreeMgmtIPs(scan, "10.3.114.0/24", "10.3.114.1", "", "", 10)
	if err != nil {
		t.Fatalf("SuggestFreeMgmtIPs err: %v", err)
	}
	if sug.SuggestedIP != "10.3.114.4" {
		t.Fatalf("expected suggested IP 10.3.114.4, got %q", sug.SuggestedIP)
	}
	if sug.UsedCount != 2 || sug.TotalUsable != 253 || sug.FreeCount != 251 || sug.Mask != "255.255.255.0" {
		t.Fatalf("unexpected suggestion counts/mask: %+v", sug)
	}

	// Custom start/end range (non-777 Huntap subnet)
	sugH, err := SuggestFreeMgmtIPs(scan, "10.3.112.0/24", "10.3.112.1", "10.3.112.12", "10.3.112.20", 10)
	if err != nil {
		t.Fatalf("huntap suggest err: %v", err)
	}
	if sugH.SuggestedIP != "10.3.112.12" || len(sugH.FreeIPs) != 8 {
		t.Fatalf("unexpected custom range result: %+v", sugH)
	}

	// Without CIDR -> returns inventory & no error
	invOnly, err := SuggestFreeMgmtIPs(scan, "", "", "", "", 10)
	if err != nil || invOnly.UsedCount != 3 {
		t.Fatalf("expected empty-CIDR inventory return, got err=%v inv=%+v", err, invOnly)
	}

	// Invalid CIDR / outside-subnet gateway rejected
	for _, tc := range []struct {
		cidr, gw, s, e string
	}{
		{"invalid", "", "", ""},
		{"10.3.114.0/8", "", "", ""},
		{"10.3.114.0/24", "10.3.99.1", "", ""},
		{"10.3.114.0/24", "10.3.114.1", "10.3.114.50", "10.3.114.10"},
	} {
		if _, err := SuggestFreeMgmtIPs(scan, tc.cidr, tc.gw, tc.s, tc.e, 10); err == nil {
			t.Fatalf("expected error for %+v", tc)
		}
	}
}

func TestParseIPProfilesVariants(t *testing.T) {
	raw := fmt.Sprintf(`
Profile name : 10.3.114.1/1.1.1.1
onu profile ip 10.3.112.1/10.3.112.1 gateway 10.3.112.1 primary-dns 10.3.112.1
%%Error 20200: Invalid command
`)
	got := ParseIPProfiles(raw)
	if len(got) != 2 || got[0] != "10.3.114.1/1.1.1.1" || got[1] != "10.3.112.1/10.3.112.1" {
		t.Fatalf("unexpected ParseIPProfiles: %v", got)
	}
}
