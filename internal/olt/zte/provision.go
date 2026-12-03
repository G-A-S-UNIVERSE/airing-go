package zte

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

const confirmTokenTTL = 5 * time.Minute

var (
	reWritePromptLine    = regexp.MustCompile(`(?m)^[A-Za-z][A-Za-z0-9_.\-/]*(?:\([^)]+\))?[#>\]]\s*$`)
	reConfirmYesNoPrompt = regexp.MustCompile(`(?i)(confirm[^?\n]*\?\s*\[yes/no\]|\[yes/no\]\s*:?\s*$|please input yes or no)`)
	reStrictPortList     = regexp.MustCompile(`^[0-9,\s]{1,32}$`)
)

type previewTokenEntry struct {
	previewID string
	action    string
	onuID     string
	cmdHash   string
	expiresAt time.Time
	used      bool
}

type previewTokenStore struct {
	mu      sync.Mutex
	entries map[string]previewTokenEntry
}

func newPreviewTokenStore() *previewTokenStore {
	return &previewTokenStore{
		entries: make(map[string]previewTokenEntry),
	}
}

func (a *ZteC320Adapter) tokens() *previewTokenStore {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	if a.tokenStore == nil {
		a.tokenStore = newPreviewTokenStore()
	}
	return a.tokenStore
}

func (s *previewTokenStore) Save(token, previewID, action, onuID, cmdHash string, expiresAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for k, v := range s.entries {
		if now.After(v.expiresAt) || v.used {
			delete(s.entries, k)
		}
	}
	s.entries[token] = previewTokenEntry{
		previewID: previewID,
		action:    action,
		onuID:     onuID,
		cmdHash:   cmdHash,
		expiresAt: expiresAt,
	}
}

// Consume atomically verifies single-use, TTL, action, onu_id, and SHA-256 command binding.
func (s *previewTokenStore) Consume(token, action, onuID, cmdHash string) bool {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.entries[tok]
	if !ok || ent.used || time.Now().UTC().After(ent.expiresAt) {
		return false
	}
	if ent.action != action || ent.onuID != onuID {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(ent.cmdHash), []byte(cmdHash)) != 1 {
		return false
	}
	ent.used = true
	s.entries[tok] = ent
	return true
}

func commandsSHA256(cmds []string) string {
	sum := sha256.Sum256([]byte(strings.Join(cmds, "\n")))
	return hex.EncodeToString(sum[:])
}

func validateACSBlock(req olt.ProvisionRequest) ([]string, error) {
	rawURL := strings.TrimSpace(req.ACSURL)
	if hasForbiddenCLIControl(rawURL) || strings.ContainsAny(rawURL, " \t") {
		return nil, fmt.Errorf("zte_c320: invalid acs_url")
	}
	u, err := url.ParseRequestURI(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("zte_c320: invalid acs_url %q", req.ACSURL)
	}
	acsUser := strings.TrimSpace(req.ACSUser)
	if hasForbiddenCLIControl(acsUser) || !reStrictUser.MatchString(acsUser) {
		return nil, fmt.Errorf("zte_c320: invalid acs_user %q", req.ACSUser)
	}
	acsPass := strings.TrimSpace(req.ACSPass)
	if acsPass == "" || hasForbiddenCLIControl(acsPass) || strings.ContainsAny(acsPass, " \t") {
		return nil, fmt.Errorf("zte_c320: invalid acs_pass")
	}
	trVLAN := req.TR069VLAN
	if trVLAN == 0 {
		trVLAN = req.VLAN
	}
	if trVLAN < 1 || trVLAN > 4094 {
		return nil, fmt.Errorf("zte_c320: invalid tr069_vlan %d", req.TR069VLAN)
	}

	brand := strings.ToLower(strings.TrimSpace(req.ONTBrand))
	if brand == "" {
		brand = "zte"
	}
	var out []string
	switch brand {
	case "zte":
		out = append(out, "  wan-ip 1 service TR069")
	case "fiberhome":
		vlist := strings.TrimSpace(req.VLANList)
		if vlist == "" {
			vlist = strconv.Itoa(trVLAN)
		}
		if hasForbiddenCLIControl(vlist) || !reStrictVList.MatchString(vlist) {
			return nil, fmt.Errorf("zte_c320: invalid vlan_list for fiberhome TR-069")
		}
		out = append(out,
			fmt.Sprintf("  vlan port veip_1 mode hybrid def-vlan %d", trVLAN),
			fmt.Sprintf("  vlan port veip_1 vlan %s", vlist),
		)
	case "huawei":
	default:
		return nil, fmt.Errorf("zte_c320: unsupported ont_brand %q", req.ONTBrand)
	}
	out = append(out,
		"  tr069-mgmt 1 state unlock",
		fmt.Sprintf("  tr069-mgmt 1 acs %s validate basic username %s password %s", rawURL, acsUser, acsPass),
	)
	return out, nil
}

func renderProvisionCommands(req olt.ProvisionRequest) (action, onuID string, cmds []string, destructive, requireExistingBackup bool, err error) {
	action = strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "authorize_bridge", "authorize_pppoe", "authorize_trunk":
		slotPon, idx, sn, onuType, name, desc, upProf, downProf, verr := validateProvisionCommon(req)
		if verr != nil {
			return "", "", nil, false, false, verr
		}
		onuID = slotPon + ":" + idx
		cmds = append(cmds,
			"configure terminal",
			fmt.Sprintf("interface gpon-olt_%s", slotPon),
			fmt.Sprintf("  onu %s type %s sn %s", idx, onuType, sn),
			"exit",
			fmt.Sprintf("interface gpon-onu_%s", onuID),
			fmt.Sprintf("  name %s", name),
			fmt.Sprintf("  description %s", desc),
			"  sn-bind enable sn",
		)
		var acsCmds []string
		if req.ACSEnable {
			acsCmds, err = validateACSBlock(req)
			if err != nil {
				return "", "", nil, false, false, err
			}
		}

		switch action {
		case "authorize_bridge":
			rawTarget := strings.ToLower(strings.TrimSpace(req.PortTarget))
			switch rawTarget {
			case "", "eth", "veip", "both":
			default:
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid port_target %q (expected eth, veip, or both)", req.PortTarget)
			}
			rawMode := strings.ToLower(strings.TrimSpace(req.PortMode))
			switch rawMode {
			case "", "tag", "trunk", "hybrid", "transparent":
			default:
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid port_mode %q (expected tag, trunk, hybrid, or transparent)", req.PortMode)
			}
			ports, perr := parseEthPorts(req.EthPort, req.EthPorts)
			if perr != nil {
				return "", "", nil, false, false, perr
			}
			mode := rawMode
			if mode == "" {
				mode = "tag"
			}
			target := rawTarget
			if target == "" {
				if len(ports) > 0 {
					target = "both"
				} else {
					target = "veip"
				}
			}
			if (target == "eth" || target == "both") && len(ports) == 0 {
				return "", "", nil, false, false, fmt.Errorf("zte_c320: eth_port or eth_ports (1..8) is required for port_target %q", target)
			}

			vlans := []int{req.VLAN}
			vlist := strconv.Itoa(req.VLAN)
			if (mode == "trunk" || mode == "hybrid") || (rawMode != "" && (strings.TrimSpace(req.VLANList) != "" || req.VLAN2 != 0)) {
				if req.VLAN2 != 0 && (req.VLAN2 < 1 || req.VLAN2 > 4094) {
					return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid vlan_2 %d (expected 1..4094)", req.VLAN2)
				}
				var verr error
				vlans, vlist, verr = parseTrunkVLANs(req.VLAN, req.VLAN2, req.VLANList)
				if verr != nil {
					return "", "", nil, false, false, verr
				}
			}

			cmds = append(cmds,
				fmt.Sprintf("  tcont 1 name HSI profile %s", upProf),
				"  gemport 1 tcont 1",
				fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
			)
			for i, tv := range vlans {
				cmds = append(cmds, fmt.Sprintf("  service-port %d vport 1 user-vlan %d vlan %d", i+1, tv, tv))
			}
			cmds = append(cmds,
				"exit",
				fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
			)
			if len(vlans) == 1 {
				cmds = append(cmds, fmt.Sprintf("  service 1 gemport 1 vlan %d", vlans[0]))
			} else {
				for i, tv := range vlans {
					cmds = append(cmds, fmt.Sprintf("  service SVC%d gemport 1 vlan %d", i+1, tv))
				}
			}
			cmds = appendZTEPortVLANCommands(cmds, target, mode, req.VLAN, vlist, ports)
		case "authorize_pppoe":
			user := strings.TrimSpace(req.PPPoEUser)
			if hasForbiddenCLIControl(user) || !reStrictUser.MatchString(user) {
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid pppoe_user %q", req.PPPoEUser)
			}
			pass := strings.TrimSpace(req.PPPoEPass)
			if pass == "" || hasForbiddenCLIControl(pass) || strings.ContainsAny(pass, " \t") {
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid pppoe_pass")
			}
			vlanProf := strings.TrimSpace(req.VLANProfile)
			if vlanProf == "" {
				vlanProf = fmt.Sprintf("vlan%d", req.VLAN)
			}
			if hasForbiddenCLIControl(vlanProf) || !reStrictIdent.MatchString(vlanProf) {
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid vlan_profile %q", req.VLANProfile)
			}
			cmds = append(cmds,
				fmt.Sprintf("  tcont 1 name PPPoE profile %s", upProf),
				"  gemport 1 name INTERNET tcont 1",
				fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
				fmt.Sprintf("  service-port 1 vport 1 user-vlan %d vlan %d", req.VLAN, req.VLAN),
				"exit",
				fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
				fmt.Sprintf("  service PPPoE gemport 1 vlan %d", req.VLAN),
				fmt.Sprintf("  wan-ip 1 mode pppoe username %s password %s vlan-profile %s host 1", user, pass, vlanProf),
				"  wan-ip 1 ping-response enable traceroute-response enable",
				"  security-mgmt 212 state enable mode forward protocol web",
			)
		case "authorize_trunk":
			ports, perr := parseEthPorts(req.EthPort, req.EthPorts)
			if perr != nil || len(ports) == 0 {
				if perr != nil {
					return "", "", nil, false, false, perr
				}
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid eth_port %d (expected 1..8)", req.EthPort)
			}
			mode := strings.ToLower(strings.TrimSpace(req.PortMode))
			if mode == "" {
				mode = "hybrid"
			}
			switch mode {
			case "hybrid", "trunk", "transparent":
			default:
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid port_mode %q for authorize_trunk (expected hybrid, trunk, or transparent)", req.PortMode)
			}
			if req.VLAN2 != 0 && (req.VLAN2 < 1 || req.VLAN2 > 4094) {
				return "", "", nil, false, false, fmt.Errorf("zte_c320: invalid vlan_2 %d (expected 1..4094)", req.VLAN2)
			}
			trunkVLANs, vlist, verr := parseTrunkVLANs(req.VLAN, req.VLAN2, req.VLANList)
			if verr != nil {
				return "", "", nil, false, false, verr
			}
			cmds = append(cmds,
				fmt.Sprintf("  tcont 1 name TRUNK profile %s", upProf),
				"  gemport 1 name G1 tcont 1",
				fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
			)
			for i, tv := range trunkVLANs {
				cmds = append(cmds, fmt.Sprintf("  service-port %d vport 1 user-vlan %d vlan %d", i+1, tv, tv))
			}
			cmds = append(cmds,
				"exit",
				fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
			)
			for i, tv := range trunkVLANs {
				cmds = append(cmds, fmt.Sprintf("  service SVC%d gemport 1 vlan %d", i+1, tv))
			}
			cmds = appendZTEPortVLANCommands(cmds, "eth", mode, req.VLAN, vlist, ports)
		}
		if len(acsCmds) > 0 {
			cmds = append(cmds, acsCmds...)
		}
		cmds = append(cmds, "exit")

	case "update_service":
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, false, true, err
		}
		if req.VLAN < 1 || req.VLAN > 4094 {
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid vlan %d (expected 1..4094)", req.VLAN)
		}
		upProf := strings.TrimSpace(req.UpProfile)
		if upProf == "" {
			upProf = "UP-DEFAULT"
		}
		if hasForbiddenCLIControl(upProf) || !reStrictIdent.MatchString(upProf) {
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid up_profile %q", req.UpProfile)
		}
		downProf := strings.TrimSpace(req.DownProfile)
		if downProf == "" {
			downProf = "DOWN-DEFAULT"
		}
		if hasForbiddenCLIControl(downProf) || !reStrictIdent.MatchString(downProf) {
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid down_profile %q", req.DownProfile)
		}
		cmds = append(cmds,
			"configure terminal",
			fmt.Sprintf("interface gpon-onu_%s", onuID),
		)
		if strings.TrimSpace(req.Name) != "" {
			name, serr := sanitizeCLILabel(req.Name)
			if serr != nil {
				return "", "", nil, false, true, serr
			}
			cmds = append(cmds, fmt.Sprintf("  name %s", name))
		}
		cmds = append(cmds,
			fmt.Sprintf("  tcont 1 profile %s", upProf),
			fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
			"  no service-port 1",
			fmt.Sprintf("  service-port 1 vport 1 user-vlan %d vlan %d", req.VLAN, req.VLAN),
			"exit",
		)

	case "replace_sn":
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, false, true, err
		}
		sn, serr := validateSNStrict(req.SN)
		if serr != nil {
			return "", "", nil, false, true, serr
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("interface gpon-onu_%s", onuID),
			fmt.Sprintf("  registration-method sn %s", sn),
			"exit",
		}

	case "port_state":
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, false, true, err
		}
		if req.EthPort < 1 || req.EthPort > 8 {
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid eth_port %d (expected 1..8)", req.EthPort)
		}
		st := strings.ToLower(strings.TrimSpace(req.PortState))
		if st != "lock" && st != "unlock" {
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid port_state %q (expected lock or unlock)", req.PortState)
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
			fmt.Sprintf("  interface eth eth_0/%d state %s", req.EthPort, st),
			"exit",
		}

	case "onu_admin":
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, false, true, err
		}
		rawState := strings.ToLower(strings.TrimSpace(req.AdminState))
		if rawState == "" {
			rawState = strings.ToLower(strings.TrimSpace(req.PortState))
		}
		var adminCmd string
		switch rawState {
		case "enable", "unlock", "up", "no shutdown", "no_shutdown":
			adminCmd = "  no shutdown"
		case "disable", "lock", "down", "shutdown":
			adminCmd = "  shutdown"
		default:
			return "", "", nil, false, true, fmt.Errorf("zte_c320: invalid admin_state %q (expected enable or disable)", req.AdminState)
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("interface gpon-onu_%s", onuID),
			adminCmd,
			"exit",
		}

	case "save_flash":
		destructive = false
		requireExistingBackup = false
		onuID = ""
		cmds = []string{"write"}

	case "reboot":
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, false, true, err
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
			"  reboot",
			"exit",
		}

	case "unprovision":
		destructive = true
		requireExistingBackup = true
		var slotPon, idx string
		slotPon, idx, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, true, true, err
		}
		sn, serr := validateSNStrict(req.SN)
		if serr != nil {
			return "", "", nil, true, true, serr
		}
		csn := strings.ToUpper(strings.TrimSpace(req.ConfirmSN))
		if csn == "" || csn != sn {
			return "", "", nil, true, true, fmt.Errorf("zte_c320: confirm_sn must exactly match sn for destructive unprovision")
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("interface gpon-olt_%s", slotPon),
			fmt.Sprintf("  no onu %s", idx),
			"exit",
		}

	case "factory_reset":
		destructive = true
		requireExistingBackup = true
		_, _, onuID, err = validateONUIDStrict(req.ONUID)
		if err != nil {
			return "", "", nil, true, true, err
		}
		sn, serr := validateSNStrict(req.SN)
		if serr != nil {
			return "", "", nil, true, true, serr
		}
		csn := strings.ToUpper(strings.TrimSpace(req.ConfirmSN))
		if csn == "" || csn != sn {
			return "", "", nil, true, true, fmt.Errorf("zte_c320: confirm_sn must exactly match sn for destructive factory_reset")
		}
		cmds = []string{
			"configure terminal",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuID),
			"  restore factory",
			"exit",
		}

	default:
		return "", "", nil, false, false, fmt.Errorf("zte_c320: unsupported provision action %q", req.Action)
	}

	if action != "save_flash" {
		cmds = append(cmds, "end")
		if req.SaveFlash {
			cmds = append(cmds, "write")
		}
	}
	if err := ValidateWriteCommands(cmds); err != nil {
		return "", "", nil, destructive, requireExistingBackup, err
	}
	return action, onuID, cmds, destructive, requireExistingBackup, nil
}

func parseTrunkVLANs(primary, secondary int, rawList string) ([]int, string, error) {
	trimmed := strings.TrimSpace(rawList)
	var candidate []int
	if trimmed != "" {
		if hasForbiddenCLIControl(trimmed) || !reStrictVList.MatchString(trimmed) {
			return nil, "", fmt.Errorf("zte_c320: invalid vlan_list %q", rawList)
		}
		for _, tok := range strings.Split(trimmed, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			v, perr := strconv.Atoi(tok)
			if perr != nil || v < 1 || v > 4094 {
				return nil, "", fmt.Errorf("zte_c320: invalid vlan in vlan_list %q", tok)
			}
			candidate = append(candidate, v)
		}
	} else {
		candidate = append(candidate, primary)
		if secondary > 0 {
			candidate = append(candidate, secondary)
		}
	}
	seen := make(map[int]bool, len(candidate))
	out := make([]int, 0, len(candidate)+1)
	if !seen[primary] {
		seen[primary] = true
		out = append(out, primary)
	}
	for _, v := range candidate {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) > 8 {
			return nil, "", fmt.Errorf("zte_c320: trunk vlan_list exceeds max 8 VLANs")
		}
	}
	strs := make([]string, len(out))
	for i, v := range out {
		strs[i] = strconv.Itoa(v)
	}
	return out, strings.Join(strs, ","), nil
}

func parseEthPorts(single int, rawList string) ([]int, error) {
	trimmed := strings.TrimSpace(rawList)
	if trimmed != "" {
		if hasForbiddenCLIControl(trimmed) || !reStrictPortList.MatchString(trimmed) {
			return nil, fmt.Errorf("zte_c320: invalid eth_ports %q (expected CSV 1..8)", rawList)
		}
		seen := make(map[int]bool, 8)
		out := make([]int, 0, 8)
		for _, tok := range strings.Split(trimmed, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > 8 {
				return nil, fmt.Errorf("zte_c320: invalid eth port in eth_ports %q (expected 1..8)", tok)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("zte_c320: invalid eth_ports %q (expected at least one port 1..8)", rawList)
		}
		return out, nil
	}
	if single == 0 {
		return nil, nil
	}
	if single < 1 || single > 8 {
		return nil, fmt.Errorf("zte_c320: invalid eth_port %d (expected 1..8)", single)
	}
	return []int{single}, nil
}

func appendZTEPortVLANCommands(cmds []string, target, mode string, primaryVLAN int, vlist string, ports []int) []string {
	if target == "veip" || target == "both" {
		cmds = append(cmds, "  veip 1 state unlock")
		if mode == "transparent" {
			cmds = append(cmds, "  vlan port veip_1 mode transparent")
		} else {
			cmds = append(cmds, "  vlan port veip_1 mode hybrid")
		}
	}
	if target == "eth" || target == "both" {
		for _, p := range ports {
			switch mode {
			case "tag":
				cmds = append(cmds, fmt.Sprintf("  vlan port eth_0/%d mode tag vlan %d", p, primaryVLAN))
			case "trunk":
				cmds = append(cmds,
					fmt.Sprintf("  vlan port eth_0/%d mode trunk", p),
					fmt.Sprintf("  vlan port eth_0/%d vlan %s", p, vlist),
				)
			case "hybrid":
				cmds = append(cmds,
					fmt.Sprintf("  vlan port eth_0/%d mode hybrid def-vlan %d", p, primaryVLAN),
					fmt.Sprintf("  vlan port eth_0/%d vlan %s", p, vlist),
				)
			case "transparent":
				cmds = append(cmds, fmt.Sprintf("  vlan port eth_0/%d mode transparent", p))
			}
		}
	}
	return cmds
}

// ValidateWriteCommands ensures rendered CLI lines contain no injection characters or chassis-wide dangerous commands.
func ValidateWriteCommands(cmds []string) error {
	if len(cmds) == 0 {
		return errors.New("zte_c320: empty write command batch")
	}
	for _, cmd := range cmds {
		if strings.TrimSpace(cmd) == "" {
			return errors.New("zte_c320: blank write command rejected")
		}
		if hasForbiddenCLIControl(cmd) {
			return fmt.Errorf("zte_c320: forbidden control character in write command %q", cmd)
		}
		low := strings.ToLower(strings.TrimSpace(cmd))
		if low == "reload" ||
			strings.HasPrefix(low, "reload ") ||
			strings.HasPrefix(low, "erase ") ||
			strings.HasPrefix(low, "format ") ||
			strings.HasPrefix(low, "delete ") ||
			low == "write erase" ||
			low == "write default" {
			return fmt.Errorf("zte_c320: chassis-destructive command %q blocked", cmd)
		}
	}
	return nil
}

// ApplyProvision executes a gated Phase 2B write transaction after verifying write policy,
// strict input allowlist, single-use confirm_token binding, and pre-write ONU config backup.
func (a *ZteC320Adapter) ApplyProvision(ctx context.Context, req olt.ProvisionRequest, confirmToken string) (*olt.ProvisionResult, error) {
	if !a.writeEnabled {
		return nil, ErrReadOnlyMode
	}
	action, onuID, cmds, destructive, requireExistingBackup, err := renderProvisionCommands(req)
	if err != nil {
		return nil, err
	}
	if destructive && !a.destructiveWriteEnabled {
		return nil, ErrDestructiveWriteDisabled
	}
	if !a.tokens().Consume(confirmToken, action, onuID, commandsSHA256(cmds)) {
		return nil, ErrInvalidConfirmToken
	}

	var backupCfg string
	if action != "save_flash" && onuID != "" {
		backupCmds := []string{
			"show running-config interface gpon-onu_" + onuID,
			"show onu running config gpon-onu_" + onuID,
		}
		backupOutputs, berr := a.execReadOnly(ctx, backupCmds)
		if berr != nil {
			if requireExistingBackup {
				return nil, fmt.Errorf("%w: %v", ErrPreWriteBackupFailed, berr)
			}
		} else {
			var sb strings.Builder
			for _, bc := range backupCmds {
				sb.WriteString("! ")
				sb.WriteString(bc)
				sb.WriteString("\n")
				sb.WriteString(strings.TrimSpace(backupOutputs[bc]))
				sb.WriteString("\n")
			}
			backupCfg = strings.TrimSpace(sb.String())
		}
	}

	allowConfirmYes := action == "reboot" || action == "factory_reset"
	out, werr := a.execWrite(ctx, cmds, allowConfirmYes)
	if werr != nil {
		return &olt.ProvisionResult{
			OK:           false,
			Action:       action,
			ONUID:        onuID,
			BackupConfig: backupCfg,
			Output:       out,
			SavedFlash:   false,
		}, werr
	}
	return &olt.ProvisionResult{
		OK:           true,
		Action:       action,
		ONUID:        onuID,
		BackupConfig: backupCfg,
		Output:       out,
		SavedFlash:   req.SaveFlash,
	}, nil
}

func (a *ZteC320Adapter) execWrite(ctx context.Context, cmds []string, allowConfirmYes bool) (string, error) {
	if a.host == "" {
		return "", errors.New("zte_c320: host not configured")
	}
	if err := ValidateWriteCommands(cmds); err != nil {
		return "", err
	}

	addr := net.JoinHostPort(a.host, strconv.Itoa(a.port))
	d := net.Dialer{Timeout: a.timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("zte_c320: dial %s: %w", addr, err)
	}
	defer func() {
		_, _ = conn.Write([]byte("end\r\nexit\r\n"))
		_ = conn.Close()
	}()

	deadline := time.Now().Add(a.timeout * 3)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if _, err := readUntil(conn, func(s string) bool {
		return reTelnetPrompts.user.MatchString(strings.TrimRight(s, " "))
	}, a.timeout); err != nil {
		return "", fmt.Errorf("zte_c320: waiting username prompt: %w", err)
	}
	if _, err := conn.Write([]byte(a.user + "\r\n")); err != nil {
		return "", fmt.Errorf("zte_c320: write username: %w", err)
	}
	if _, err := readUntil(conn, func(s string) bool {
		return reTelnetPrompts.pass.MatchString(strings.TrimRight(s, " "))
	}, a.timeout); err != nil {
		return "", fmt.Errorf("zte_c320: waiting password prompt: %w", err)
	}
	if _, err := conn.Write([]byte(a.pass + "\r\n")); err != nil {
		return "", fmt.Errorf("zte_c320: write password: %w", err)
	}
	authOut, err := readUntil(conn, func(s string) bool {
		return rePromptLine.MatchString(s) || reTelnetPrompts.err.MatchString(s)
	}, a.timeout)
	if err != nil {
		return "", fmt.Errorf("zte_c320: auth timeout: %w", err)
	}
	if reTelnetPrompts.err.MatchString(authOut) {
		return "", errors.New("zte_c320: authentication failed")
	}

	_, _ = runSingleWriteCmd(conn, "terminal length 0", a.timeout, false)

	var outLog strings.Builder
	for _, cmd := range cmds {
		res, cerr := runSingleWriteCmd(conn, cmd, a.timeout, allowConfirmYes)
		if res != "" {
			outLog.WriteString(res)
			outLog.WriteString("\n")
		}
		if cerr != nil {
			return strings.TrimSpace(outLog.String()), fmt.Errorf("zte_c320: write command %q failed: %w", cmd, cerr)
		}
		lowRes := strings.ToLower(res)
		if strings.Contains(lowRes, "%error") || strings.Contains(lowRes, "% invalid") {
			return strings.TrimSpace(outLog.String()), fmt.Errorf("zte_c320: OLT rejected command %q: %s", cmd, strings.TrimSpace(res))
		}
	}
	return strings.TrimSpace(outLog.String()), nil
}

func runSingleWriteCmd(conn net.Conn, cmd string, stepTimeout time.Duration, allowConfirmYes bool) (string, error) {
	if _, err := conn.Write([]byte(cmd + "\r\n")); err != nil {
		return "", err
	}
	var all strings.Builder
	confirmed := false
	for i := 0; i < 64; i++ {
		chunk, err := readUntil(conn, func(s string) bool {
			return reWritePromptLine.MatchString(s) || strings.Contains(s, "--More--") || reConfirmYesNoPrompt.MatchString(s)
		}, stepTimeout)
		all.WriteString(chunk)
		if err != nil {
			return all.String(), err
		}
		if reConfirmYesNoPrompt.MatchString(chunk) {
			if !allowConfirmYes || confirmed {
				_, _ = conn.Write([]byte("no\r\n"))
				return all.String(), errors.New("unexpected confirmation prompt rejected")
			}
			confirmed = true
			if _, werr := conn.Write([]byte("yes\r\n")); werr != nil {
				return all.String(), werr
			}
			continue
		}
		if reWritePromptLine.MatchString(chunk) {
			break
		}
		if strings.Contains(chunk, "--More--") {
			if _, werr := conn.Write([]byte(" ")); werr != nil {
				return all.String(), werr
			}
		}
	}
	return cleanCLIOutput(all.String(), cmd), nil
}
