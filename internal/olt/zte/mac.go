package zte

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

var (
	// reMACTotal menangkap baris ringkasan "Total mac address : N".
	reMACTotal = regexp.MustCompile(`(?i)Total\s+mac\s+address\s*:\s*(\d+)`)
	// reMACEntry menangkap satu baris tabel MAC:
	//   <mac> <vlan> <type> <port> <vc>
	reMACEntry = regexp.MustCompile(`^([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)`)
)

// ParseMACOutput meng-parse output read-only `show mac gpon onu gpon-onu_X/X/X:Y`.
//
// Format yang sudah diverifikasi empiris di OLT.RINGNET-HUNTAP (C320 V2.1.0):
//
// Total mac address : 0
//
// atau
//
// Total mac address : 1
//
// Mac address      Vlan  Type      Port	                  Vc
// 74b5.7e8a.7c1d   201   Dynamic   gpon-onu_1/2/1:1         vport 1
//
// Count diambil dari baris "Total mac address" (authoritative dari OLT);
// bila baris itu tidak ada, count diturunkan dari jumlah entri MAC.
func ParseMACOutput(raw string) *olt.ONUMACReport {
	rep := &olt.ONUMACReport{MACs: []olt.MACEntry{}}
	totalSeen := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := reMACTotal.FindStringSubmatch(trimmed); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				rep.Count = n
				totalSeen = true
			}
			continue
		}
		// lewati header tabel dan garis pemisah
		if strings.HasPrefix(trimmed, "Mac address") || strings.HasPrefix(trimmed, "---") {
			continue
		}
		m := reMACEntry.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		rep.MACs = append(rep.MACs, olt.MACEntry{
			Address: strings.ToLower(m[1]),
			VLAN:    m[2],
			Type:    m[3],
			Port:    m[4],
			VC:      m[5],
		})
	}
	if !totalSeen {
		rep.Count = len(rep.MACs)
	}
	return rep
}

// GetONUMAC menjalankan query read-only tabel MAC untuk satu ONU.
//
// Perintah: show mac gpon onu gpon-onu_<rack/slot/port>:<index>
//
// Command ini lolos allowlist strict read-only ValidateReadOnlyCommand
// (prefix "show "), sehingga tidak mungkin menjadi jalur write/config.
//
// Phase state ONU diambil pada SESI TELNET YANG SAMA (1 login, 2 perintah)
// lewat "show gpon onu state gpon-olt_<port> <index>". Phase state dipakai
// untuk membedakan dua kondisi yang berbeda:
//   - ONU working + MAC 0 -> indikasi frame tertahan di VEIP modem
//     (lihat KNOWLEDGE_OMCI_VEIP_OLT_ZTE_HUNTAP_PAPRINGAN.md).
//   - ONU LOS/offline + MAC 0 -> kondisi optik, bukan VEIP.
func (a *ZteC320Adapter) GetONUMAC(ctx context.Context, onuID string) (*olt.ONUMACReport, error) {
	if err := validateONUID(onuID); err != nil {
		return nil, err
	}
	cleanID := strings.TrimSpace(onuID)
	port, idx, err := splitONUID(cleanID)
	if err != nil {
		return nil, err
	}
	cmdMAC := "show mac gpon onu gpon-onu_" + cleanID
	cmdState := "show gpon onu state gpon-olt_" + port + " " + idx
	outputs, err := a.execReadOnly(ctx, []string{cmdMAC, cmdState})
	if err != nil {
		return nil, err
	}
	rep := ParseMACOutput(outputs[cmdMAC])
	rep.ONUID = cleanID
	rep.Phase = parsePhaseState(outputs[cmdState])
	return rep, nil
}

// parsePhaseState mengambil kolom Phase State dari output
// "show gpon onu state gpon-olt_<port> <index>".
//
// Baris tabel pada C320: "<onuindex> <admin> <omcc> <phase> <channel>"
func parsePhaseState(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if !strings.Contains(fields[0], ":") {
			continue
		}
		return fields[3]
	}
	return ""
}

// GetONUPhaseState mengembalikan phase state satu ONU (mis. "working").
//
// Perintah yang dipakai: show gpon onu state gpon-olt_<rack/slot/port> <index>
//
// CATATAN: bentuk "show gpon onu state gpon-onu_X/X/X:Y" TIDAK valid di
// C320 V2.1.0 (menghasilkan %Error 20202 Invalid input). Sintaks yang benar
// adalah gpon-olt_<port> <index>. Hal ini sudah diverifikasi live.
func (a *ZteC320Adapter) GetONUPhaseState(ctx context.Context, onuID string) (string, error) {
	if err := validateONUID(onuID); err != nil {
		return "", err
	}
	port, idx, err := splitONUID(strings.TrimSpace(onuID))
	if err != nil {
		return "", err
	}
	cmd := "show gpon onu state gpon-olt_" + port + " " + idx
	outputs, err := a.execReadOnly(ctx, []string{cmd})
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(outputs[cmd], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// baris tabel: <onuindex> <admin> <omcc> <phase> <channel>
		if !strings.Contains(fields[0], ":") {
			continue
		}
		return fields[3], nil
	}
	return "", nil
}

// splitONUID memisahkan "rack/slot/port:index" menjadi port dan index.
func splitONUID(onuID string) (string, string, error) {
	parts := strings.Split(onuID, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("zte_c320: invalid onu_id %q", onuID)
	}
	return parts[0], parts[1], nil
}
