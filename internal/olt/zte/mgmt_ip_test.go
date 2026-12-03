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

func TestParseRunningConfigVLANsUplinksAndONUMgmt(t *testing.T) {
	raw := `
vlan database
 vlan 100,111,200-201
!
vlan 777
 name MGMT_TR069
!
interface xgei_1/4/1
 switchport mode trunk
 switchport vlan 200-201,777 tag
!
interface gpon-onu_1/1/10:10
 service-port 1 vport 1 user-vlan 200 vlan 200
 service-port 2 vport 2 user-vlan 777 vlan 777
!
interface gpon-onu_1/1/10:11
 service-port 1 vport 1 user-vlan 200 vlan 200
!
pon-onu-mng gpon-onu_1/1/10:10
 service VLAN0777 gemport 2 vlan 777
 wan-ip 2 mode static ip-profile 10.3.114.1/1.1.1.1 ip-address 10.3.114.242 mask 255.255.255.0 vlan-profile vlan777 host 2
 tr069-mgmt 1 state unlock
 tr069-mgmt 1 acs http://10.69.69.1:14501 validate basic username soltcpe password secret-never-leak
 tr069-mgmt 1 tag pri 0 vlan 777
 security-mgmt 1 state enable mode forward ingress-type lan protocol web https tr069
!
pon-onu-mng gpon-onu_1/1/10:11
 flow 2 switch switch_0/1
 flow mode 2 tag-filter vlan-filter untag-filter discard
 flow 2 pri 2 vlan 775
 gemport 2 flow 2
!
`
	scan := ParseRunningConfigMgmtInventory(raw)
	if len(scan.VLANs) != 6 {
		t.Fatalf("expected 6 VLANs (100,111,200,201,775,777), got %+v", scan.VLANs)
	}
	byID := map[int]struct {
		tagged bool
		onus   int
		name   string
	}{}
	for _, v := range scan.VLANs {
		byID[v.VLANID] = struct {
			tagged bool
			onus   int
			name   string
		}{v.UplinkTagged, v.ONUCount, v.Name}
	}
	if byID[100].tagged || byID[100].onus != 0 {
		t.Fatalf("expected VLAN 100 untagged with 0 ONUs, got %+v", byID[100])
	}
	if !byID[200].tagged || byID[200].onus != 2 {
		t.Fatalf("expected VLAN 200 tagged with 2 ONUs, got %+v", byID[200])
	}
	if !byID[777].tagged || byID[777].onus != 1 || byID[777].name != "MGMT_TR069" {
		t.Fatalf("unexpected VLAN 777 state: %+v", byID[777])
	}

	st10, ok10 := scan.ONUMgmt["1/1/10:10"]
	if !ok10 || !st10.Enabled || st10.Mode != "service_based" || st10.IPMode != "static" || st10.ServicePortOnly {
		t.Fatalf("unexpected ONUMgmt 1/1/10:10: %+v", st10)
	}
	if st10.IP != "10.3.114.242" || st10.VLAN != 777 || !st10.TR069Enabled || st10.TR069VLAN != 777 || !st10.RemoteAccess {
		t.Fatalf("missing fields on 1/1/10:10: %+v", st10)
	}
	if strings.Contains(st10.TR069URL, "secret-never-leak") {
		t.Fatalf("ACS password leaked in TR069URL: %q", st10.TR069URL)
	}

	st11, ok11 := scan.ONUMgmt["1/1/10:11"]
	if !ok11 || !st11.ServicePortOnly || st11.Mode != "flow_based" || st11.IPMode != "inactive" || st11.VLAN != 775 {
		t.Fatalf("expected service_port_only flow_based on 1/1/10:11, got %+v", st11)
	}
}
