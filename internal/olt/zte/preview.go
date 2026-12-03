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
	reStrictONUID     = regexp.MustCompile(`^1/([1-9]|[12][0-9]|30)/([1-9]|1[0-6]):([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$`)
	reStrictSN        = regexp.MustCompile(`^[A-Z0-9]{8,16}$`)
	reStrictIdent     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reStrictIPProfile = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,64}$`)
	reStrictType      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	reStrictUser      = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	reStrictVList     = regexp.MustCompile(`^[0-9,]{1,64}$`)
	reMaskACSPass     = regexp.MustCompile(`(tr069-mgmt\s+1\s+acs\s+\S+\s+validate\s+basic\s+username\s+\S+\s+password\s+)\S+`)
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

func validateONUIDStrict(raw string) (slotPon, idx, onuFull string, err error) {
	onuID := strings.TrimSpace(raw)
	if hasForbiddenCLIControl(onuID) || !reStrictONUID.MatchString(onuID) {
		return "", "", "", fmt.Errorf("zte_c320: invalid onu_id %q (expected 1/<1..30>/<1..16>:<1..128>)", raw)
	}
	parts := strings.SplitN(onuID, ":", 2)
	return parts[0], parts[1], onuID, nil
}

func validateSNStrict(raw string) (string, error) {
	sn := strings.ToUpper(strings.TrimSpace(raw))
	if hasForbiddenCLIControl(sn) || !reStrictSN.MatchString(sn) {
		return "", fmt.Errorf("zte_c320: invalid serial number %q", raw)
	}
	return sn, nil
}

func validateProvisionCommon(req olt.ProvisionRequest) (slotPon, idx, sn, onuType, name, desc, upProf, downProf string, err error) {
	slotPon, idx, _, err = validateONUIDStrict(req.ONUID)
	if err != nil {
		return
	}
	sn, err = validateSNStrict(req.SN)
	if err != nil {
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

// PreviewProvision validates inputs against strict allowlists, binds a single-use 5m confirm_token
// in memory, and generates a read-only ZTE C320 CLI dry-run preview without touching the OLT.
func (a *ZteC320Adapter) PreviewProvision(_ context.Context, req olt.ProvisionRequest) (*olt.ProvisionPreview, error) {
	action, onuID, cmds, _, _, err := renderProvisionCommands(req)
	if err != nil {
		return nil, err
	}
	previewID := "prev_" + randomHex(6)
	confirmToken := "tok_" + randomHex(12)
	exp := time.Now().UTC().Add(confirmTokenTTL)
	a.tokens().Save(confirmToken, previewID, action, onuID, commandsSHA256(cmds), exp)

	return &olt.ProvisionPreview{
		PreviewID:    previewID,
		ConfirmToken: confirmToken,
		Commands:     maskProvisionPreviewCommands(cmds, req.UseDefaultACS),
		ExpiresAt:    exp.Format(time.RFC3339),
	}, nil
}

func maskProvisionPreviewCommands(cmds []string, useDefaultACS bool) []string {
	if !useDefaultACS {
		return cmds
	}
	masked := make([]string, len(cmds))
	for i, c := range cmds {
		masked[i] = reMaskACSPass.ReplaceAllString(c, "${1}********")
	}
	return masked
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
