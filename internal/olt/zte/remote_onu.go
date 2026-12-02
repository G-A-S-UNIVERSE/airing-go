package zte

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var reBulkPONPowerLine = regexp.MustCompile(`^(?:gpon-onu_)?(\d+/\d+/\d+:\d+)\s+(-?\d+(?:\.\d+)?)\s*\(dbm\)`)

// GetRemoteONUInfo inspects OMCI device hardware/SW, WAN IP host, ETH ports, and Wi-Fi status
// for one ONU in a single read-only Telnet session.
func (a *ZteC320Adapter) GetRemoteONUInfo(ctx context.Context, onuID string) (*olt.RemoteONUInfo, error) {
	if err := validateONUID(onuID); err != nil {
		return nil, err
	}
	cleanID := strings.TrimSpace(onuID)
	iface := "gpon-onu_" + cleanID
	cmds := []string{
		"show gpon remote-onu equip " + iface,
		"show gpon remote-onu ip-host " + iface,
		"show gpon remote-onu interface eth " + iface,
		"show gpon remote-onu interface wifi " + iface,
	}
	outputs, err := a.execReadOnly(ctx, cmds)
	if err != nil {
		return nil, err
	}
	info := &olt.RemoteONUInfo{ONUID: cleanID}
	parseRemoteONUEquip(info, outputs[cmds[0]])
	parseRemoteONUIPHost(info, outputs[cmds[1]])
	info.EthPortsRaw = cleanRemoteSection(outputs[cmds[2]])
	info.WifiRaw = cleanRemoteSection(outputs[cmds[3]])
	return info, nil
}

func parseRemoteONUEquip(info *olt.RemoteONUInfo, raw string) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		switch k {
		case "model", "equipment id", "product name":
			if info.Model == "" {
				info.Model = v
			}
		case "hardware version", "hw version":
			info.HardwareVer = v
		case "software version", "sw version", "firmware version":
			if info.SoftwareVer == "" {
				info.SoftwareVer = v
			}
		}
	}
}

func parseRemoteONUIPHost(info *olt.RemoteONUInfo, raw string) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		switch k {
		case "current ip", "ip address", "wan ip":
			if info.WANIP == "" && v != "0.0.0.0" {
				info.WANIP = v
			}
		case "current gateway", "gateway":
			if info.WANGateway == "" && v != "0.0.0.0" {
				info.WANGateway = v
			}
		case "mac address":
			if info.WANMAC == "" {
				info.WANMAC = v
			}
		}
	}
}

func cleanRemoteSection(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "%Error") || strings.HasPrefix(trimmed, "%Code") {
		return ""
	}
	return trimmed
}

func splitKV(line string) (key, val string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" {
		return "", "", false
	}
	sep := strings.Index(t, ":")
	if sep <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(t[:sep]))
	val = strings.TrimSpace(t[sep+1:])
	if val == "" {
		return "", "", false
	}
	return key, val, true
}

// ParseBulkPONRxOutput parses `show pon power onu-rx gpon-olt_<slot_port>` into map[onuID]rxDBm.
func ParseBulkPONRxOutput(raw string) map[string]float64 {
	res := make(map[string]float64)
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if m := reBulkPONPowerLine.FindStringSubmatch(t); m != nil {
			if val, err := strconv.ParseFloat(m[2], 64); err == nil {
				res[m[1]] = val
			}
		}
	}
	return res
}
