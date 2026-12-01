package zte

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

// maxConfigSnapshotBytes membatasi ukuran potret running-config yang dikirim
// ke klien, agar respons API tidak membanjiri memori gateway.
const maxConfigSnapshotBytes = 200000

var (
	// reDetailDistance menangkap nilai "ONU Distance" seperti "315m" atau "1.2km".
	reDetailDistance = regexp.MustCompile(`(?i)^([0-9]+(?:[.][0-9]+)?) *(km|m)`)
)

// GetONUDetail mengambil snapshot lengkap satu ONU dalam SATU sesi telnet.
//
// Perintah read-only (semua lolos allowlist strict ValidateReadOnlyCommand):
//
//	show gpon onu state gpon-olt_<port> <index>   -> phase_state
//	show gpon onu detail-info gpon-onu_<onuID>    -> sn, type, name, desc, distance, uptime
//	show mac gpon onu gpon-onu_<onuID>            -> mac_count + macs
//	show pon power onu-rx gpon-onu_<onuID>        -> rx_power_dbm (spesifik ONU target)
//
// Bila perintah detail-info gagal (mis. ONU tidak terdaftar), fungsi tetap
// mengembalikan detail parsial (phase_state dari perintah state) tanpa error.
// Error HANYA dikembalikan bila ID ONU tidak valid.
func (a *ZteC320Adapter) GetONUDetail(ctx context.Context, onuID string) (*olt.ONUDetail, error) {
	if err := validateONUID(onuID); err != nil {
		return nil, err
	}
	cleanID := strings.TrimSpace(onuID)
	port, idx, err := splitONUID(cleanID)
	if err != nil {
		return nil, err
	}

	cmdState := "show gpon onu state gpon-olt_" + port + " " + idx
	cmdDetail := "show gpon onu detail-info gpon-onu_" + cleanID
	cmdMAC := "show mac gpon onu gpon-onu_" + cleanID
	cmdPower := "show pon power onu-rx gpon-onu_" + cleanID

	// SATU sesi telnet untuk keempat perintah. Kegagalan CLI pada
	// detail-info (mis. "%Error 20202") TIDAK menggagalkan perintah lain,
	// sehingga detail tetap dikembalikan parsial.
	outputs, err := a.execReadOnly(ctx, []string{cmdState, cmdDetail, cmdMAC, cmdPower})
	if err != nil {
		return nil, err
	}

	det := &olt.ONUDetail{ONUID: cleanID, ReadOnly: true, MACs: []olt.MACEntry{}}

	if raw, ok := outputs[cmdDetail]; ok {
		applyONUDetailInfo(det, raw)
	}
	if raw, ok := outputs[cmdState]; ok {
		if phase := parsePhaseState(raw); phase != "" {
			det.PhaseState = phase
		}
		det.RawState = strings.TrimSpace(raw)
	}
	if raw, ok := outputs[cmdMAC]; ok {
		rep := ParseMACOutput(raw)
		det.MACCount = rep.Count
		if len(rep.MACs) > 0 {
			det.MACs = rep.MACs
		}
	}
	if raw, ok := outputs[cmdPower]; ok {
		if rx, valid := parseRxPowerDBm(raw); valid {
			det.RxPower = rx
		}
	}
	return det, nil
}

// GetConfigSnapshot mengambil potret read-only running-config OLT.
//
// Perintah: show running-config (read-only, lolos allowlist strict).
// Potret dipotong maximum maxConfigSnapshotBytes byte; bila terpotong maka
// Truncated = true.
func (a *ZteC320Adapter) GetConfigSnapshot(ctx context.Context) (*olt.ConfigSnapshot, error) {
	const cmd = "show running-config"
	outputs, err := a.execReadOnly(ctx, []string{cmd})
	if err != nil {
		return nil, err
	}
	raw := outputs[cmd]
	snap := &olt.ConfigSnapshot{ReadOnly: true}
	snap.Config, snap.Truncated = truncateConfig(raw, maxConfigSnapshotBytes)
	return snap, nil
}

// applyONUDetailInfo mengisi field detail dari output
// "show gpon onu detail-info gpon-onu_<onuID>".
//
// Format baris pada C320 (spasi kolom tidak rata antar versi firmware):
//
//	Name:                Pelanggan Uji
//	Serial number:       RTEGC0000001A
//	ONU Distance:        315m
//
// Parser memisahkan key/value pada titik dua PERTAMA, sehingga nilai yang
// mengandung titik dua (mis. deskripsi berisi "olt_1:8") tetap utuh.
func applyONUDetailInfo(det *olt.ONUDetail, raw string) {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		sep := strings.Index(trimmed, ":")
		if sep <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:sep]))
		value := strings.TrimSpace(trimmed[sep+1:])
		if value == "" {
			continue
		}
		switch key {
		case "serial number":
			det.SN = value
		case "type":
			det.ONUType = value
		case "name":
			det.Name = value
		case "description":
			det.Description = value
		case "phase state":
			if det.PhaseState == "" {
				det.PhaseState = value
			}
		case "onu distance":
			det.DistanceM = parseDistanceMeters(value)
		case "online duration":
			det.OnlineFor = value
		}
	}
}

// parseDistanceMeters mengubah nilai "ONU Distance" ("315m", "1.2km")
// menjadi meter.
func parseDistanceMeters(value string) int {
	m := reDetailDistance.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return 0
	}
	num, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	if strings.EqualFold(m[2], "km") {
		num *= 1000
	}
	return int(num)
}

// truncateConfig memotong teks konfigurasi maximum maxBytes byte tanpa
// memotong karakter UTF-8 di tengah. Mengembalikan (potret, terpotong).
func truncateConfig(raw string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", len(raw) > 0
	}
	if len(raw) <= maxBytes {
		return raw, false
	}
	cut := raw[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut, true
}
