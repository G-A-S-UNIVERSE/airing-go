package zte

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var (
	reProfileNameLine = regexp.MustCompile(`(?i)^\s*Profile\s+name\s*:\s*(.+)$`)
	reCardTempLine    = regexp.MustCompile(`^\s*\d+\s+\d+\s+(\d+)\s+\S+.*?(-?\d+)\s*(?:C|°C)?\s*$`)
)

// ListProfiles fetches TCONT, Traffic, VLAN, IP profiles, and supported ONU types in one read-only Telnet session.
func (a *ZteC320Adapter) ListProfiles(ctx context.Context) (*olt.OLTProfiles, error) {
	cmds := []string{
		"show gpon profile tcont",
		"show gpon profile traffic",
		"show gpon onu profile vlan",
		"show onu-type gpon",
		"show gpon onu profile ip",
	}
	outputs, err := a.execReadOnly(ctx, cmds)
	if err != nil {
		return nil, err
	}
	return &olt.OLTProfiles{
		Tconts:     ParseProfileNames(outputs[cmds[0]]),
		Traffics:   ParseProfileNames(outputs[cmds[1]]),
		VLANs:      ParseVLANProfiles(outputs[cmds[2]]),
		ONUTypes:   ParseONUTypes(outputs[cmds[3]]),
		IPProfiles: ParseIPProfiles(outputs[cmds[4]]),
	}, nil
}

// ParseIPProfiles parses `show gpon onu profile ip` output across ZTE C3xx firmware variants.
func ParseIPProfiles(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "%") {
			continue
		}
		if m := reProfileNameLine.FindStringSubmatch(trimmed); m != nil {
			name := strings.TrimSpace(m[1])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 4 && strings.EqualFold(fields[0], "onu") && strings.EqualFold(fields[1], "profile") && strings.EqualFold(fields[2], "ip") {
			name := strings.TrimSpace(fields[3])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
			continue
		}
		if len(fields) >= 2 && strings.EqualFold(fields[0], "name") {
			name := strings.TrimSpace(fields[len(fields)-1])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// ParseProfileNames parses `show gpon profile tcont` or `show gpon profile traffic` output.
func ParseProfileNames(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		if m := reProfileNameLine.FindStringSubmatch(line); m != nil {
			name := strings.TrimSpace(m[1])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// ParseVLANProfiles parses `show gpon onu profile vlan` output.
func ParseVLANProfiles(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "%") {
			continue
		}
		if m := reProfileNameLine.FindStringSubmatch(trimmed); m != nil {
			name := strings.TrimSpace(m[1])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "name") {
			name := strings.TrimSpace(fields[len(fields)-1])
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// ParseONUTypes parses `show onu-type gpon` output (supports both C320 V2.1.0 multiline blocks and legacy table format).
func ParseONUTypes(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "%") {
			continue
		}
		if strings.Contains(trimmed, ":") {
			if idx := strings.Index(trimmed, ":"); idx > 0 {
				k := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
				v := strings.TrimSpace(trimmed[idx+1:])
				if (k == "onu type name" || k == "onu type" || k == "type" || k == "type name") && v != "" && !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
			continue
		}
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "onu type") || strings.HasPrefix(low, "pon type") || strings.HasPrefix(low, "type name") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 1 {
			cand := fields[0]
			if cand != "" && !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
			}
		}
	}
	return out
}

// ParseCardTemperatureOutput parses `show card-temperature` output into a map[slot]tempC.
func ParseCardTemperatureOutput(raw string) map[int]int {
	temps := make(map[int]int)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(strings.ToLower(trimmed), "rack") {
			continue
		}
		if m := reCardTempLine.FindStringSubmatch(trimmed); m != nil {
			slot, err1 := strconv.Atoi(m[1])
			temp, err2 := strconv.Atoi(m[2])
			if err1 == nil && err2 == nil && slot > 0 {
				temps[slot] = temp
			}
		}
	}
	return temps
}

// ParseCardsDetailedOutput parses `show card` table into []olt.OLTCard with optional temperatures.
func ParseCardsDetailedOutput(raw string, temps map[int]int) []olt.OLTCard {
	out := make([]olt.OLTCard, 0)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		fields := strings.Fields(trimmed)
		if len(fields) < 8 {
			continue
		}
		rack, err1 := strconv.Atoi(fields[0])
		shelf, err2 := strconv.Atoi(fields[1])
		slot, err3 := strconv.Atoi(fields[2])
		ports, err4 := strconv.Atoi(fields[5])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		status := ""
		softVer := ""
		for i := 6; i < len(fields); i++ {
			up := strings.ToUpper(fields[i])
			switch up {
			case "INSERVICE", "OFFLINE", "STANDBY", "FAIL", "HWONLINE":
				status = up
				if i > 6 {
					softVer = fields[i-1]
				}
			}
			if status != "" {
				break
			}
		}
		if status == "" {
			continue
		}
		card := olt.OLTCard{
			Rack:     rack,
			Shelf:    shelf,
			Slot:     slot,
			CfgType:  fields[3],
			RealType: fields[4],
			Ports:    ports,
			SoftVer:  softVer,
			Status:   status,
			Role:     inferCardRole(fields[3] + " " + fields[4]),
		}
		if t, ok := temps[slot]; ok {
			card.TempCelsius = t
		}
		out = append(out, card)
	}
	return out
}

func inferCardRole(cfgType string) string {
	up := strings.ToUpper(cfgType)
	switch {
	case strings.Contains(up, "GTGH") || strings.Contains(up, "GTGO") || strings.Contains(up, "GPON"):
		return "gpon"
	case strings.Contains(up, "SMXA") || strings.Contains(up, "SCXN") || strings.Contains(up, "SCXM"):
		return "control"
	case strings.Contains(up, "HUTQ") || strings.Contains(up, "GUFQ") || strings.Contains(up, "XUTQ") || strings.Contains(up, "PRWG"):
		return "uplink"
	default:
		return ""
	}
}
