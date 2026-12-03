package zte

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var (
	reGlobalIPProfile   = regexp.MustCompile(`(?i)^\s*onu\s+profile\s+ip\s+(\S+)\s+gateway\s+(\d+\.\d+\.\d+\.\d+)(?:\s+primary-dns\s+(\d+\.\d+\.\d+\.\d+))?(?:\s+second(?:ary)?-dns\s+(\d+\.\d+\.\d+\.\d+))?`)
	reGlobalVLANProfile = regexp.MustCompile(`(?i)^\s*onu\s+profile\s+vlan\s+(\S+)\b.*?\bcvlan\s+(\d+)`)
	rePonMngHeader      = regexp.MustCompile(`^pon-onu-mng\s+gpon-onu_(\d+/\d+/\d+:\d+)\b`)
	reWanIPStatic       = regexp.MustCompile(`(?i)\bwan-ip\s+\d+\s+mode\s+static\b.*?\bip-address\s+(\d+\.\d+\.\d+\.\d+)`)
	reIPHostAddr        = regexp.MustCompile(`(?i)\bip-host\s+(\d+)\s+ip\s+(\d+\.\d+\.\d+\.\d+)\b`)
	reServiceGem2VLAN   = regexp.MustCompile(`(?i)\bservice\s+\S+\s+gemport\s+2\s+vlan\s+(\d+)`)
	reVLANFilterIPHost  = regexp.MustCompile(`(?i)\bvlan-filter\s+iphost\s+(\d+)\s+pri\s+\d+\s+vlan\s+(\d+)`)
	reWanIPVLANProfile  = regexp.MustCompile(`(?i)\bvlan-profile\s+(\S+)`)
)

// ScanMgmtIPs reads the FULL untruncated running-config via Telnet CLI (show running-config)
// so management IP inventory never suffers from the 200 KB ConfigSnapshot truncation.
func (a *ZteC320Adapter) ScanMgmtIPs(ctx context.Context) (*olt.MgmtIPScanResult, error) {
	const cmd = "show running-config"
	outputs, err := a.execReadOnly(ctx, []string{cmd})
	if err != nil {
		return nil, err
	}
	res := ParseRunningConfigMgmtInventory(outputs[cmd])
	res.ReadOnly = true
	return res, nil
}

// ParseRunningConfigMgmtInventory extracts global ONU IP/VLAN profiles and assigned management IPs
// across all `pon-onu-mng` blocks from a full ZTE C320 running-config.
func ParseRunningConfigMgmtInventory(raw string) *olt.MgmtIPScanResult {
	res := &olt.MgmtIPScanResult{
		UsedIPs:      make([]olt.UsedMgmtIP, 0),
		IPProfiles:   make([]olt.DiscoveredIPProfile, 0),
		VLANProfiles: make([]olt.DiscoveredVLANProfile, 0),
		ScannedBytes: len(raw),
		ReadOnly:     true,
	}

	seenIPProf := make(map[string]bool)
	seenVLANProf := make(map[string]bool)
	vlanByProfName := make(map[string]int)
	seenUsedIP := make(map[string]bool)

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if m := reGlobalIPProfile.FindStringSubmatch(t); m != nil {
			name := m[1]
			if !seenIPProf[name] {
				seenIPProf[name] = true
				res.IPProfiles = append(res.IPProfiles, olt.DiscoveredIPProfile{
					Name:       name,
					Gateway:    m[2],
					PrimaryDNS: m[3],
					SecondDNS:  m[4],
				})
			}
			continue
		}
		if m := reGlobalVLANProfile.FindStringSubmatch(t); m != nil {
			name := m[1]
			cvlan, _ := strconv.Atoi(m[2])
			if !seenVLANProf[name] {
				seenVLANProf[name] = true
				vlanByProfName[strings.ToLower(name)] = cvlan
				res.VLANProfiles = append(res.VLANProfiles, olt.DiscoveredVLANProfile{
					Name:  name,
					CVLAN: cvlan,
				})
			}
		}
	}

	var curONU string
	var curSvcGem2VLAN int
	var curIPHostVLAN map[string]int
	type pendingUsed struct {
		ip      string
		mode    string
		hostIdx string
		vlan    int
		vprof   string
	}
	var curEntries []pendingUsed

	flushBlock := func() {
		if curONU == "" || len(curEntries) == 0 {
			curONU = ""
			curSvcGem2VLAN = 0
			curIPHostVLAN = nil
			curEntries = nil
			return
		}
		for _, ent := range curEntries {
			if seenUsedIP[ent.ip] {
				continue
			}
			seenUsedIP[ent.ip] = true
			vlan := ent.vlan
			if vlan == 0 && ent.mode == "flow_based" && curIPHostVLAN != nil {
				vlan = curIPHostVLAN[ent.hostIdx]
			}
			if vlan == 0 && ent.mode == "service_based" {
				if v, ok := vlanByProfName[strings.ToLower(ent.vprof)]; ok {
					vlan = v
				} else if curSvcGem2VLAN > 0 {
					vlan = curSvcGem2VLAN
				}
			}
			res.UsedIPs = append(res.UsedIPs, olt.UsedMgmtIP{
				IP:    ent.ip,
				ONUID: curONU,
				Mode:  ent.mode,
				VLAN:  vlan,
			})
		}
		curONU = ""
		curSvcGem2VLAN = 0
		curIPHostVLAN = nil
		curEntries = nil
	}

	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "!" {
			flushBlock()
			continue
		}
		if m := rePonMngHeader.FindStringSubmatch(t); m != nil {
			flushBlock()
			curONU = m[1]
			curIPHostVLAN = make(map[string]int)
			continue
		}
		if curONU == "" {
			continue
		}
		if m := reServiceGem2VLAN.FindStringSubmatch(t); m != nil {
			curSvcGem2VLAN, _ = strconv.Atoi(m[1])
		}
		if m := reVLANFilterIPHost.FindStringSubmatch(t); m != nil {
			if v, err := strconv.Atoi(m[2]); err == nil {
				curIPHostVLAN[m[1]] = v
			}
		}
		if m := reWanIPStatic.FindStringSubmatch(t); m != nil {
			vprof := ""
			if pm := reWanIPVLANProfile.FindStringSubmatch(t); pm != nil {
				vprof = pm[1]
			}
			curEntries = append(curEntries, pendingUsed{
				ip:    m[1],
				mode:  "service_based",
				vprof: vprof,
			})
		}
		if m := reIPHostAddr.FindStringSubmatch(t); m != nil {
			curEntries = append(curEntries, pendingUsed{
				ip:      m[2],
				mode:    "flow_based",
				hostIdx: m[1],
			})
		}
	}
	flushBlock()
	return res
}

// SuggestFreeMgmtIPs computes free management IPs inside a configurable IPv4 CIDR/range
// excluding already-used IPs and the optional gateway address.
func SuggestFreeMgmtIPs(scan *olt.MgmtIPScanResult, cidr, gateway, startIP, endIP string, maxFree int) (*olt.MgmtIPSuggestion, error) {
	if scan == nil {
		scan = &olt.MgmtIPScanResult{ReadOnly: true}
	}
	if maxFree <= 0 {
		maxFree = 64
	}
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return &olt.MgmtIPSuggestion{
			Key:          scan.Key,
			UsedIPs:      scan.UsedIPs,
			FreeIPs:      []string{},
			IPProfiles:   scan.IPProfiles,
			VLANProfiles: scan.VLANProfiles,
			UsedCount:    len(scan.UsedIPs),
			ReadOnly:     true,
		}, nil
	}

	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("zte_c320: invalid mgmt cidr %q", cidr)
	}
	ip4 := ipNet.IP.To4()
	mask4 := net.IP(ipNet.Mask).To4()
	if ip4 == nil || len(mask4) != 4 {
		return nil, fmt.Errorf("zte_c320: mgmt cidr %q must be IPv4", cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return nil, fmt.Errorf("zte_c320: mgmt cidr prefix /%d out of allowed range (/16../30)", ones)
	}

	netU32 := binary.BigEndian.Uint32(ip4)
	maskU32 := binary.BigEndian.Uint32(mask4)
	bcastU32 := netU32 | ^maskU32
	firstHost := netU32 + 1
	lastHost := bcastU32 - 1

	parseInSubnet := func(label, raw string) (uint32, string, error) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return 0, "", nil
		}
		parsed := net.ParseIP(trimmed).To4()
		if parsed == nil {
			return 0, "", fmt.Errorf("zte_c320: invalid %s IP %q", label, raw)
		}
		if !ipNet.Contains(parsed) {
			return 0, "", fmt.Errorf("zte_c320: %s %q is outside cidr %s", label, raw, cidr)
		}
		return binary.BigEndian.Uint32(parsed), parsed.String(), nil
	}

	gwU32, gwNorm, err := parseInSubnet("gateway", gateway)
	if err != nil {
		return nil, err
	}
	startU32, startNorm, err := parseInSubnet("start_ip", startIP)
	if err != nil {
		return nil, err
	}
	endU32, endNorm, err := parseInSubnet("end_ip", endIP)
	if err != nil {
		return nil, err
	}

	rangeStart := firstHost
	if startU32 > rangeStart && startU32 <= lastHost {
		rangeStart = startU32
	}
	rangeEnd := lastHost
	if endU32 >= firstHost && endU32 < rangeEnd {
		rangeEnd = endU32
	}
	if rangeStart > rangeEnd {
		return nil, fmt.Errorf("zte_c320: start_ip %q must be <= end_ip %q within usable host range", startNorm, endNorm)
	}

	usedSet := make(map[uint32]bool)
	usedInSubnet := make([]olt.UsedMgmtIP, 0)
	for _, u := range scan.UsedIPs {
		p := net.ParseIP(u.IP).To4()
		if p == nil || !ipNet.Contains(p) {
			continue
		}
		u32 := binary.BigEndian.Uint32(p)
		usedSet[u32] = true
		usedInSubnet = append(usedInSubnet, u)
	}

	var totalUsable, usedCount, freeCount int
	freeIPs := make([]string, 0, maxFree)
	for cur := rangeStart; cur <= rangeEnd; cur++ {
		if gwNorm != "" && cur == gwU32 {
			continue
		}
		totalUsable++
		if usedSet[cur] {
			usedCount++
			continue
		}
		freeCount++
		if len(freeIPs) < maxFree {
			freeIPs = append(freeIPs, uint32ToIPv4(cur))
		}
	}

	suggested := ""
	if len(freeIPs) > 0 {
		suggested = freeIPs[0]
	}

	return &olt.MgmtIPSuggestion{
		Key:          scan.Key,
		CIDR:         ipNet.String(),
		Gateway:      gwNorm,
		Mask:         fmt.Sprintf("%d.%d.%d.%d", mask4[0], mask4[1], mask4[2], mask4[3]),
		StartIP:      uint32ToIPv4(rangeStart),
		EndIP:        uint32ToIPv4(rangeEnd),
		TotalUsable:  totalUsable,
		UsedCount:    usedCount,
		FreeCount:    freeCount,
		SuggestedIP:  suggested,
		FreeIPs:      freeIPs,
		UsedIPs:      usedInSubnet,
		IPProfiles:   scan.IPProfiles,
		VLANProfiles: scan.VLANProfiles,
		ReadOnly:     true,
	}, nil
}

func uint32ToIPv4(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IP(b[:]).String()
}
