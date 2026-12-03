package zte

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var (
	reGlobalIPProfile   = regexp.MustCompile(`(?i)^\s*onu\s+profile\s+ip\s+(\S+)\s+gateway\s+(\d+\.\d+\.\d+\.\d+)(?:\s+primary-dns\s+(\d+\.\d+\.\d+\.\d+))?(?:\s+second(?:ary)?-dns\s+(\d+\.\d+\.\d+\.\d+))?`)
	reGlobalVLANProfile = regexp.MustCompile(`(?i)^\s*onu\s+profile\s+vlan\s+(\S+)\b.*?\bcvlan\s+(\d+)`)
	rePonMngHeader      = regexp.MustCompile(`^pon-onu-mng\s+gpon-onu_(\d+/\d+/\d+:\d+)\b`)
	reIfGponONUHeader   = regexp.MustCompile(`^interface\s+gpon-onu_(\d+/\d+/\d+:\d+)\b`)
	reIfServicePortVLAN = regexp.MustCompile(`(?i)\bservice-port\s+\d+\s+vport\s+\d+\s+user-vlan\s+\d+\s+vlan\s+(\d+)`)
	reGlobalVLANBlock   = regexp.MustCompile(`(?i)^vlan\s+(\d+)$`)
	reVLANDatabaseList  = regexp.MustCompile(`(?i)^vlan\s+([0-9,\-\s]+)$`)
	reVLANNameLine      = regexp.MustCompile(`(?i)^name\s+(.+)$`)
	reUplinkIfHeader    = regexp.MustCompile(`(?i)^interface\s+((?:gei|xgei|smartgroup)[0-9_/\.-]+)\b`)
	reSwitchportVLANTag = regexp.MustCompile(`(?i)\bswitchport\s+vlan\s+([0-9,\-]+)\s+tag\b`)
	reWanIPStatic       = regexp.MustCompile(`(?i)\bwan-ip\s+\d+\s+mode\s+static\b.*?\bip-address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+mask\s+(\d+\.\d+\.\d+\.\d+))?`)
	reWanIPStaticProf   = regexp.MustCompile(`(?i)\bwan-ip\s+\d+\s+mode\s+static\s+ip-profile\s+(\S+)`)
	reWanIPDHCP         = regexp.MustCompile(`(?i)\bwan-ip\s+\d+\s+mode\s+dhcp\b`)
	reIPHostAddr        = regexp.MustCompile(`(?i)\bip-host\s+(\d+)\s+ip\s+(\d+\.\d+\.\d+\.\d+)(?:\s+mask\s+(\d+\.\d+\.\d+\.\d+))?(?:\s+gateway\s+(\d+\.\d+\.\d+\.\d+))?`)
	reIPHostDHCP        = regexp.MustCompile(`(?i)\bip-host\s+(\d+)\s+dhcp-enable\s+true\b`)
	reServiceGem2VLAN   = regexp.MustCompile(`(?i)\bservice\s+\S+\s+gemport\s+2\s+vlan\s+(\d+)`)
	reFlow2VLAN         = regexp.MustCompile(`(?i)\bflow\s+2\s+pri\s+\d+\s+vlan\s+(\d+)`)
	reVLANFilterIPHost  = regexp.MustCompile(`(?i)\bvlan-filter\s+iphost\s+(\d+)\s+pri\s+\d+\s+vlan\s+(\d+)`)
	reWanIPVLANProfile  = regexp.MustCompile(`(?i)\bvlan-profile\s+(\S+)`)
	reSecurityMgmt      = regexp.MustCompile(`(?i)\bsecurity-mgmt\s+\d+\s+state\s+enable\b`)
	reTR069ACSLine      = regexp.MustCompile(`(?i)\btr069-mgmt\s+\d+\s+acs\s+(\S+)`)
	reTR069TagLine      = regexp.MustCompile(`(?i)\btr069-mgmt\s+\d+\s+tag\s+pri\s+\d+\s+vlan\s+(\d+)`)
	reTR069UnlockLine   = regexp.MustCompile(`(?i)\btr069-mgmt\s+\d+\s+state\s+unlock\b`)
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

// ParseRunningConfigMgmtInventory extracts global ONU IP/VLAN profiles, VLAN registry state
// (uplink tagging + per-VLAN ONU counts), and assigned management/TR-069 settings across all
// `pon-onu-mng` blocks from a full ZTE C320 running-config in a single pass.
func ParseRunningConfigMgmtInventory(raw string) *olt.MgmtIPScanResult {
	res := &olt.MgmtIPScanResult{
		UsedIPs:      make([]olt.UsedMgmtIP, 0),
		IPProfiles:   make([]olt.DiscoveredIPProfile, 0),
		VLANProfiles: make([]olt.DiscoveredVLANProfile, 0),
		VLANs:        make([]olt.DiscoveredVLAN, 0),
		ONUMgmt:      make(map[string]olt.ONUMgmtStatus),
		ScannedBytes: len(raw),
		ReadOnly:     true,
	}

	seenIPProf := make(map[string]bool)
	seenVLANProf := make(map[string]bool)
	vlanByProfName := make(map[string]int)
	seenUsedIP := make(map[string]bool)

	type vlanAcc struct {
		name        string
		uplinkPorts map[string]bool
		onus        map[string]bool
	}
	vlanMap := make(map[int]*vlanAcc)
	ensureVLAN := func(vid int) *vlanAcc {
		if vid < 1 || vid > 4094 {
			return nil
		}
		v, ok := vlanMap[vid]
		if !ok {
			v = &vlanAcc{
				uplinkPorts: make(map[string]bool),
				onus:        make(map[string]bool),
			}
			vlanMap[vid] = v
		}
		return v
	}

	lines := strings.Split(raw, "\n")

	// Pass 1a: Global sections (vlan database, vlan <id>, uplink switchport, interface gpon-onu, IP/VLAN profiles).
	inVLANDb := false
	curGlobalVLAN := 0
	curUplinkPort := ""
	curIfONU := ""

	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if t == "!" {
			inVLANDb = false
			curGlobalVLAN = 0
			curUplinkPort = ""
			curIfONU = ""
			continue
		}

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
			continue
		}

		low := strings.ToLower(t)
		if low == "vlan database" {
			inVLANDb = true
			curGlobalVLAN = 0
			curUplinkPort = ""
			curIfONU = ""
			continue
		}
		if m := reUplinkIfHeader.FindStringSubmatch(t); m != nil {
			curUplinkPort = m[1]
			inVLANDb = false
			curGlobalVLAN = 0
			curIfONU = ""
			continue
		}
		if m := reIfGponONUHeader.FindStringSubmatch(t); m != nil {
			curIfONU = m[1]
			inVLANDb = false
			curGlobalVLAN = 0
			curUplinkPort = ""
			continue
		}

		// Inside vlan <id> block
		if curGlobalVLAN > 0 {
			if m := reVLANNameLine.FindStringSubmatch(t); m != nil {
				if acc := ensureVLAN(curGlobalVLAN); acc != nil && acc.name == "" {
					acc.name = strings.TrimSpace(m[1])
				}
			}
			continue
		}

		// Single `vlan <id>` block header OR `vlan 100,200-205` inside `vlan database`
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if m := reGlobalVLANBlock.FindStringSubmatch(t); m != nil {
				vid, _ := strconv.Atoi(m[1])
				ensureVLAN(vid)
				curGlobalVLAN = vid
				inVLANDb = false
				curUplinkPort = ""
				curIfONU = ""
				continue
			}
		}
		if inVLANDb {
			if m := reVLANDatabaseList.FindStringSubmatch(t); m != nil {
				for _, vid := range parseVLANTokenList(m[1]) {
					ensureVLAN(vid)
				}
			}
			continue
		}

		// Uplink tagged VLAN detection
		if curUplinkPort != "" {
			if m := reSwitchportVLANTag.FindStringSubmatch(t); m != nil {
				for _, vid := range parseVLANTokenList(m[1]) {
					if acc := ensureVLAN(vid); acc != nil {
						acc.uplinkPorts[curUplinkPort] = true
					}
				}
			}
			continue
		}

		// Per-ONU service-port VLAN usage count
		if curIfONU != "" {
			if m := reIfServicePortVLAN.FindStringSubmatch(t); m != nil {
				vid, _ := strconv.Atoi(m[1])
				if acc := ensureVLAN(vid); acc != nil {
					acc.onus[curIfONU] = true
				}
			}
			continue
		}
	}

	// Pass 1b: Parse `pon-onu-mng` blocks for used management IPs & per-ONU management/TR-069 state.
	var curONU string
	var curSvcGem2VLAN int
	var curFlow2VLAN int
	var curIPHostVLAN map[string]int
	var curStatus olt.ONUMgmtStatus
	var hasGem2OrFlow2 bool
	var hasAnyIPHostOrWan bool
	type pendingUsed struct {
		ip      string
		mode    string
		hostIdx string
		vlan    int
		vprof   string
	}
	var curEntries []pendingUsed

	flushBlock := func() {
		if curONU == "" {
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
			if curStatus.VLAN == 0 && vlan > 0 {
				curStatus.VLAN = vlan
			}
		}
		if curStatus.VLAN == 0 {
			if curStatus.Mode == "flow_based" {
				if v := curIPHostVLAN["2"]; v > 0 {
					curStatus.VLAN = v
				} else if curFlow2VLAN > 0 {
					curStatus.VLAN = curFlow2VLAN
				}
			} else if curSvcGem2VLAN > 0 {
				curStatus.VLAN = curSvcGem2VLAN
			}
		}
		if hasGem2OrFlow2 && !hasAnyIPHostOrWan {
			curStatus.Enabled = true
			curStatus.ServicePortOnly = true
			if curStatus.IPMode == "" {
				curStatus.IPMode = "inactive"
			}
		}
		if curStatus.Enabled || curStatus.TR069Enabled || curStatus.RemoteAccess {
			if curStatus.IPMode == "" {
				curStatus.IPMode = "inactive"
			}
			res.ONUMgmt[curONU] = curStatus
		}
		if curStatus.VLAN > 0 {
			if acc := ensureVLAN(curStatus.VLAN); acc != nil {
				acc.onus[curONU] = true
			}
		}
		if curStatus.TR069VLAN > 0 {
			if acc := ensureVLAN(curStatus.TR069VLAN); acc != nil {
				acc.onus[curONU] = true
			}
		}

		curONU = ""
		curSvcGem2VLAN = 0
		curFlow2VLAN = 0
		curIPHostVLAN = nil
		curEntries = nil
		curStatus = olt.ONUMgmtStatus{}
		hasGem2OrFlow2 = false
		hasAnyIPHostOrWan = false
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
			curStatus = olt.ONUMgmtStatus{ONUID: curONU}
			continue
		}
		if curONU == "" {
			continue
		}
		if m := reServiceGem2VLAN.FindStringSubmatch(t); m != nil {
			curSvcGem2VLAN, _ = strconv.Atoi(m[1])
			hasGem2OrFlow2 = true
			if curStatus.Mode == "" {
				curStatus.Mode = "service_based"
			}
			if curStatus.VLAN == 0 {
				curStatus.VLAN = curSvcGem2VLAN
			}
		}
		if m := reFlow2VLAN.FindStringSubmatch(t); m != nil {
			curFlow2VLAN, _ = strconv.Atoi(m[1])
			hasGem2OrFlow2 = true
			if curStatus.Mode == "" {
				curStatus.Mode = "flow_based"
			}
			if curStatus.VLAN == 0 {
				curStatus.VLAN = curFlow2VLAN
			}
		}
		if m := reVLANFilterIPHost.FindStringSubmatch(t); m != nil {
			if v, err := strconv.Atoi(m[2]); err == nil {
				curIPHostVLAN[m[1]] = v
				if m[1] == "2" && curStatus.VLAN == 0 {
					curStatus.VLAN = v
				}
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
			hasAnyIPHostOrWan = true
			curStatus.Enabled = true
			curStatus.Mode = "service_based"
			curStatus.IPMode = "static"
			curStatus.IP = m[1]
			curStatus.Mask = m[2]
			curStatus.VLANProfile = vprof
			if pm := reWanIPStaticProf.FindStringSubmatch(t); pm != nil {
				curStatus.IPProfile = pm[1]
			}
		} else if reWanIPDHCP.MatchString(t) {
			hasAnyIPHostOrWan = true
			curStatus.Enabled = true
			curStatus.Mode = "service_based"
			curStatus.IPMode = "dhcp"
			if pm := reWanIPVLANProfile.FindStringSubmatch(t); pm != nil {
				curStatus.VLANProfile = pm[1]
				if v, ok := vlanByProfName[strings.ToLower(pm[1])]; ok && curStatus.VLAN == 0 {
					curStatus.VLAN = v
				}
			}
		}
		if m := reIPHostAddr.FindStringSubmatch(t); m != nil {
			curEntries = append(curEntries, pendingUsed{
				ip:      m[2],
				mode:    "flow_based",
				hostIdx: m[1],
			})
			if m[1] == "2" || curStatus.IP == "" {
				hasAnyIPHostOrWan = true
				curStatus.Enabled = true
				curStatus.Mode = "flow_based"
				curStatus.IPMode = "static"
				curStatus.IP = m[2]
				if m[3] != "" {
					curStatus.Mask = m[3]
				}
				if m[4] != "" {
					curStatus.Gateway = m[4]
				}
			}
		} else if m := reIPHostDHCP.FindStringSubmatch(t); m != nil {
			if m[1] == "2" || curStatus.IPMode == "" {
				hasAnyIPHostOrWan = true
				curStatus.Enabled = true
				curStatus.Mode = "flow_based"
				curStatus.IPMode = "dhcp"
			}
		}
		if reSecurityMgmt.MatchString(t) {
			curStatus.RemoteAccess = true
		}
		if reTR069UnlockLine.MatchString(t) {
			curStatus.TR069Enabled = true
		}
		if m := reTR069ACSLine.FindStringSubmatch(t); m != nil {
			curStatus.TR069Enabled = true
			curStatus.TR069URL = sanitizeTR069URL(m[1])
		}
		if m := reTR069TagLine.FindStringSubmatch(t); m != nil {
			curStatus.TR069Enabled = true
			if v, err := strconv.Atoi(m[1]); err == nil {
				curStatus.TR069VLAN = v
			}
		}
	}
	flushBlock()

	// Build sorted DiscoveredVLAN slice
	vids := make([]int, 0, len(vlanMap))
	for vid := range vlanMap {
		vids = append(vids, vid)
	}
	sort.Ints(vids)
	for _, vid := range vids {
		acc := vlanMap[vid]
		ports := make([]string, 0, len(acc.uplinkPorts))
		for p := range acc.uplinkPorts {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		res.VLANs = append(res.VLANs, olt.DiscoveredVLAN{
			VLANID:       vid,
			Name:         acc.name,
			UplinkTagged: len(ports) > 0,
			UplinkPorts:  ports,
			ONUCount:     len(acc.onus),
		})
	}

	return res
}

func parseVLANTokenList(raw string) []int {
	var out []int
	seen := make(map[int]bool)
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && a >= 1 && b <= 4094 && a <= b && (b-a) <= 4094 {
				for v := a; v <= b; v++ {
					if !seen[v] {
						seen[v] = true
						out = append(out, v)
					}
				}
			}
			continue
		}
		if v, err := strconv.Atoi(tok); err == nil && v >= 1 && v <= 4094 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func sanitizeTR069URL(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "@"); idx != -1 {
		if schemeIdx := strings.Index(s, "://"); schemeIdx != -1 && schemeIdx+3 < idx {
			return s[:schemeIdx+3] + s[idx+1:]
		}
	}
	return s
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
