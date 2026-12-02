package zte

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var (
	reStrictONUID = regexp.MustCompile(`^1/([1-9]|[12][0-9]|30)/([1-9]|1[0-6]):([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$`)
	reStrictSN    = regexp.MustCompile(`^[A-Z0-9]{8,16}$`)
	reStrictIdent = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reStrictType  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	reStrictUser  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	reStrictVList = regexp.MustCompile(`^[0-9,]{1,64}$`)
)

func hasForbiddenCLIControl(s string) bool {
	if strings.ContainsAny(s, "\r\n;|&`$?") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeCLILabel(raw string) (string, error) {
	if hasForbiddenCLIControl(raw) {
		return "", fmt.Errorf("zte_c320: forbidden control characters in input")
	}
	norm := strings.ReplaceAll(strings.TrimSpace(raw), " ", "_")
	if !reStrictIdent.MatchString(norm) {
		return "", fmt.Errorf("zte_c320: invalid identifier %q", raw)
	}
	return norm, nil
}

func validateProvisionCommon(req olt.ProvisionRequest) (slotPon, idx, sn, onuType, name, desc, upProf, downProf string, err error) {
	onuID := strings.TrimSpace(req.ONUID)
	if hasForbiddenCLIControl(onuID) || !reStrictONUID.MatchString(onuID) {
		err = fmt.Errorf("zte_c320: invalid onu_id %q (expected 1/<1..30>/<1..16>:<1..128>)", req.ONUID)
		return
	}
	parts := strings.SplitN(onuID, ":", 2)
	slotPon, idx = parts[0], parts[1]

	sn = strings.ToUpper(strings.TrimSpace(req.SN))
	if hasForbiddenCLIControl(sn) || !reStrictSN.MatchString(sn) {
		err = fmt.Errorf("zte_c320: invalid serial number %q", req.SN)
		return
	}

	onuType = strings.TrimSpace(req.ONUType)
	if onuType == "" {
		onuType = "ALL"
	}
	if hasForbiddenCLIControl(onuType) || !reStrictType.MatchString(onuType) {
		err = fmt.Errorf("zte_c320: invalid onu_type %q", req.ONUType)
		return
	}

	if req.Name == "" {
		err = fmt.Errorf("zte_c320: name is required")
		return
	}
	if name, err = sanitizeCLILabel(req.Name); err != nil {
		return
	}
	if strings.TrimSpace(req.Description) != "" {
		if desc, err = sanitizeCLILabel(req.Description); err != nil {
			return
		}
	} else {
		desc = name
	}

	if req.VLAN < 1 || req.VLAN > 4094 {
		err = fmt.Errorf("zte_c320: invalid vlan %d (expected 1..4094)", req.VLAN)
		return
	}

	upProf = strings.TrimSpace(req.UpProfile)
	if upProf == "" {
		upProf = "UP-DEFAULT"
	}
	if hasForbiddenCLIControl(upProf) || !reStrictIdent.MatchString(upProf) {
		err = fmt.Errorf("zte_c320: invalid up_profile %q", req.UpProfile)
		return
	}

	downProf = strings.TrimSpace(req.DownProfile)
	if downProf == "" {
		downProf = "DOWN-DEFAULT"
	}
	if hasForbiddenCLIControl(downProf) || !reStrictIdent.MatchString(downProf) {
		err = fmt.Errorf("zte_c320: invalid down_profile %q", req.DownProfile)
		return
	}
	return
}

// PreviewProvision validates inputs against strict allowlists and generates a read-only
// ZTE C320 CLI dry-run preview without executing any write commands against the OLT.
func (a *ZteC320Adapter) PreviewProvision(_ context.Context, req olt.ProvisionRequest) (*olt.ProvisionPreview, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "authorize_bridge", "authorize_pppoe", "authorize_trunk":
	default:
		return nil, fmt.Errorf("zte_c320: unsupported preview action %q", req.Action)
	}

	slotPon, idx, sn, onuType, name, desc, upProf, downProf, err := validateProvisionCommon(req)
	if err != nil {
		return nil, err
	}
	onuFull := slotPon + ":" + idx

	var cmds []string
	cmds = append(cmds,
		"configure terminal",
		fmt.Sprintf("interface gpon-olt_%s", slotPon),
		fmt.Sprintf("  onu %s type %s sn %s", idx, onuType, sn),
		"exit",
		fmt.Sprintf("interface gpon-onu_%s", onuFull),
		fmt.Sprintf("  name %s", name),
		fmt.Sprintf("  description %s", desc),
		"  sn-bind enable sn",
	)

	switch action {
	case "authorize_bridge":
		cmds = append(cmds,
			fmt.Sprintf("  tcont 1 name HSI profile %s", upProf),
			"  gemport 1 tcont 1",
			fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
			fmt.Sprintf("  service-port 1 vport 1 user-vlan %d vlan %d", req.VLAN, req.VLAN),
			"exit",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuFull),
			fmt.Sprintf("  service 1 gemport 1 vlan %d", req.VLAN),
			"  veip 1 state unlock",
			"  vlan port veip_1 mode hybrid",
		)
		if req.EthPort >= 1 && req.EthPort <= 8 {
			cmds = append(cmds, fmt.Sprintf("  vlan port eth_0/%d mode tag vlan %d", req.EthPort, req.VLAN))
		}
		cmds = append(cmds, "exit")

	case "authorize_pppoe":
		user := strings.TrimSpace(req.PPPoEUser)
		if hasForbiddenCLIControl(user) || !reStrictUser.MatchString(user) {
			return nil, fmt.Errorf("zte_c320: invalid pppoe_user %q", req.PPPoEUser)
		}
		pass := strings.TrimSpace(req.PPPoEPass)
		if pass == "" || hasForbiddenCLIControl(pass) || strings.ContainsAny(pass, " \t") {
			return nil, fmt.Errorf("zte_c320: invalid pppoe_pass")
		}
		vlanProf := strings.TrimSpace(req.VLANProfile)
		if vlanProf == "" {
			vlanProf = fmt.Sprintf("VLAN-%d", req.VLAN)
		}
		if hasForbiddenCLIControl(vlanProf) || !reStrictIdent.MatchString(vlanProf) {
			return nil, fmt.Errorf("zte_c320: invalid vlan_profile %q", req.VLANProfile)
		}
		cmds = append(cmds,
			fmt.Sprintf("  tcont 1 name PPPoE profile %s", upProf),
			"  gemport 1 name INTERNET tcont 1",
			fmt.Sprintf("  gemport 1 traffic-limit downstream %s", downProf),
			fmt.Sprintf("  service-port 1 vport 1 user-vlan %d vlan %d", req.VLAN, req.VLAN),
			"exit",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuFull),
			fmt.Sprintf("  service PPPoE gemport 1 vlan %d", req.VLAN),
			fmt.Sprintf("  wan-ip 1 mode pppoe username %s password %s vlan-profile %s host 1", user, pass, vlanProf),
			"  wan-ip 1 ping-response enable traceroute-response enable",
			"  security-mgmt 212 state enable mode forward protocol web",
			"exit",
		)

	case "authorize_trunk":
		ethPort := req.EthPort
		if ethPort < 1 || ethPort > 8 {
			return nil, fmt.Errorf("zte_c320: invalid eth_port %d (expected 1..8)", req.EthPort)
		}
		vlan2 := req.VLAN2
		if vlan2 < 1 || vlan2 > 4094 {
			return nil, fmt.Errorf("zte_c320: invalid vlan_2 %d (expected 1..4094)", req.VLAN2)
		}
		vlist := strings.TrimSpace(req.VLANList)
		if vlist == "" {
			vlist = fmt.Sprintf("%d,%d", req.VLAN, vlan2)
		}
		if hasForbiddenCLIControl(vlist) || !reStrictVList.MatchString(vlist) {
			return nil, fmt.Errorf("zte_c320: invalid vlan_list %q", req.VLANList)
		}
		cmds = append(cmds,
			fmt.Sprintf("  tcont 1 name TRUNK profile %s", upProf),
			"  gemport 1 name G1 tcont 1",
			fmt.Sprintf("  service-port 1 vport 1 user-vlan %d vlan %d", req.VLAN, req.VLAN),
			fmt.Sprintf("  service-port 2 vport 1 user-vlan %d vlan %d", vlan2, vlan2),
			"exit",
			fmt.Sprintf("pon-onu-mng gpon-onu_%s", onuFull),
			fmt.Sprintf("  service SVC1 gemport 1 vlan %d", req.VLAN),
			fmt.Sprintf("  service SVC2 gemport 1 vlan %d", vlan2),
			fmt.Sprintf("  vlan port eth_0/%d mode hybrid def-vlan %d", ethPort, req.VLAN),
			fmt.Sprintf("  vlan port eth_0/%d vlan %s", ethPort, vlist),
			"exit",
		)
	}

	if req.SaveFlash {
		cmds = append(cmds, "write")
	}

	return &olt.ProvisionPreview{
		PreviewID:    "prev_" + randomHex(6),
		ConfirmToken: "tok_" + randomHex(12),
		Commands:     cmds,
		ExpiresAt:    time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339),
	}, nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
