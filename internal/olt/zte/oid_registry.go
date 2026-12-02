package zte

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Firmware profile constants supported by ZteC320Adapter.
const (
	FirmwareProfileV21  = "c320_v21"
	FirmwareProfileV125 = "c320_v125"

	MaxSlotC320  = 30
	MaxPONC320   = 16
	MaxONUPerPON = 128
)

// ZTE C320/C300 SNMP Enterprise & Standard MIB OID constants.
const (
	BaseOID1 = ".1.3.6.1.4.1.3902.1082"
	BaseOID2 = ".1.3.6.1.4.1.3902.1012"

	// V2.1.0 ONU-ID space prefixes (under BaseOID1).
	OIDPrefixONUName          = BaseOID1 + ".500.10.2.3.3.1.2"
	OIDPrefixONUDesc          = BaseOID1 + ".500.10.2.3.3.1.3"
	OIDPrefixONUSN            = BaseOID1 + ".500.10.2.3.3.1.18"
	OIDPrefixONUStatus        = BaseOID1 + ".500.10.2.3.8.1.4"
	OIDPrefixONULastOnline    = BaseOID1 + ".500.10.2.3.8.1.5"
	OIDPrefixONULastOffline   = BaseOID1 + ".500.10.2.3.8.1.6"
	OIDPrefixONUOfflineReason = BaseOID1 + ".500.10.2.3.8.1.7"
	OIDPrefixONUDistance      = BaseOID1 + ".500.10.2.3.10.1.2"
	OIDPrefixONURxPower       = BaseOID1 + ".500.20.2.2.2.1.10"

	// V2.1.0 TYPE space prefixes (under BaseOID2).
	OIDPrefixONUType    = BaseOID2 + ".3.50.11.2.1.17"
	OIDPrefixONUTxPower = BaseOID2 + ".3.50.12.1.1.14"
	OIDPrefixONUIPAddr  = BaseOID2 + ".3.50.16.1.1.10"

	// V1.2.5 fallback OIDs (under BaseOID2).
	OIDPrefixV125ONUName    = BaseOID2 + ".3.28.1.1.2"
	OIDPrefixV125ONURxPower = BaseOID2 + ".3.50.12.1.1.10"

	// Standard MIBs (IF-MIB & ENTITY-MIB).
	OIDIfName           = ".1.3.6.1.2.1.31.1.1.1.1"
	OIDIfAdminStatus    = ".1.3.6.1.2.1.2.2.1.7"
	OIDIfOperStatus     = ".1.3.6.1.2.1.2.2.1.8"
	OIDIfHighSpeed      = ".1.3.6.1.2.1.31.1.1.1.15"
	OIDIfHCInOctets     = ".1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets    = ".1.3.6.1.2.1.31.1.1.1.10"
	OIDEntPhysicalDescr = ".1.3.6.1.2.1.47.1.1.1.1.2"
	OIDEntPhysicalClass = ".1.3.6.1.2.1.47.1.1.1.1.5"

	// SNMP Trap OIDs (SNMPv2).
	OIDSnmpTrapOID    = ".1.3.6.1.6.3.1.1.4.1.0"
	OIDTrapOnuOffline = BaseOID1 + ".500.10.3.1.9"
	OIDTrapOnuOnline  = BaseOID1 + ".500.10.3.1.10"
)

// ONUIDSuffix computes the ZTE C320/C300 V2.1.0 BaseOID1 suffix for a slot and PON port.
// Formula: 0x11010000 + (slot * 0x100) + pon.
func ONUIDSuffix(slot, pon int) (uint32, error) {
	if slot < 1 || slot > MaxSlotC320 {
		return 0, fmt.Errorf("zte_c320: invalid slot %d (expected 1..%d)", slot, MaxSlotC320)
	}
	if pon < 1 || pon > MaxPONC320 {
		return 0, fmt.Errorf("zte_c320: invalid pon %d (expected 1..%d)", pon, MaxPONC320)
	}
	return 0x11010000 + uint32(slot)*0x100 + uint32(pon), nil
}

// ONUTypeSuffix computes the ZTE C320/C300 BaseOID2 suffix for a slot and PON port.
// Formula: 0x10000000 + (slot * 0x10000) + (pon * 0x100).
func ONUTypeSuffix(slot, pon int) (uint32, error) {
	if slot < 1 || slot > MaxSlotC320 {
		return 0, fmt.Errorf("zte_c320: invalid slot %d (expected 1..%d)", slot, MaxSlotC320)
	}
	if pon < 1 || pon > MaxPONC320 {
		return 0, fmt.Errorf("zte_c320: invalid pon %d (expected 1..%d)", pon, MaxPONC320)
	}
	return 0x10000000 + uint32(slot)*0x10000 + uint32(pon)*0x100, nil
}

// DecodeONUIDSuffix reverses a V2.1.0 BaseOID1 suffix into (slot, pon, ok).
func DecodeONUIDSuffix(suffix uint32) (slot, pon int, ok bool) {
	if suffix < 0x11010101 || (suffix&0xFFFF0000) != 0x11010000 {
		return 0, 0, false
	}
	slot = int((suffix >> 8) & 0xFF)
	pon = int(suffix & 0xFF)
	if slot < 1 || slot > MaxSlotC320 || pon < 1 || pon > MaxPONC320 {
		return 0, 0, false
	}
	return slot, pon, true
}

// ConvertRxPowerV21 converts raw ZTE V2.1.0 optical power integer (0.002 dBm - 30 dBm offset or 0.01 dBm)
// into dBm rounded to 2 decimal places. Sentinel values (>= 60000 or == 0xFFFFFFFF or -80000) return 0, false.
func ConvertRxPowerV21(raw int) (float64, bool) {
	if raw == 0 || raw == 65535 || raw == 65534 || raw <= -80000 || raw >= 60000 {
		return 0, false
	}
	// ZTE V2.1.0 BaseOID1 .500.20.2.2.2.1.10 reports raw = int(dBm * 500 + 15000) OR tenths/hundredths depending on card:
	// Values in [1..30000] follow (raw * 0.002) - 30.0 dBm when calibrated for 0.002 step (typical range 2000..15000 => -26..-0 dBm),
	// whereas signed negative values (e.g. -1850) represent 0.01 dBm units.
	var dbm float64
	if raw < 0 {
		if raw < -1000 {
			dbm = float64(raw) * 0.01
		} else {
			dbm = float64(raw) * 0.1
		}
	} else {
		dbm = float64(raw)*0.002 - 30.0
	}
	if dbm < -45.0 || dbm > 10.0 {
		return 0, false
	}
	return math.Round(dbm*100) / 100, true
}

// ConvertTxPowerV21 converts raw ZTE BaseOID2 TX power integer (0.002 dBm - 30 dBm or 0.01 dBm) into dBm.
func ConvertTxPowerV21(raw int) (float64, bool) {
	if raw == 0 || raw == 65535 || raw == 65534 || raw <= -80000 || raw >= 60000 {
		return 0, false
	}
	var dbm float64
	if raw < 0 {
		dbm = float64(raw) * 0.01
	} else {
		dbm = float64(raw)*0.002 - 30.0
	}
	if dbm < -20.0 || dbm > 15.0 {
		return 0, false
	}
	return math.Round(dbm*100) / 100, true
}

// DecodeStatusV21 maps ZTE C320 SNMP ONU status integers to canonical status strings.
func DecodeStatusV21(code int) string {
	switch code {
	case 3, 4: // working / synMib
		return "online"
	case 1: // los
		return "los"
	case 2: // dyingGasp / waitSync
		return "dying_gasp"
	case 0, 5, 6: // offline / authFailed / waitReg
		return "offline"
	default:
		return "unknown"
	}
}

// DecodeOfflineReason maps ZTE SNMP offline reason integers to human-readable labels.
func DecodeOfflineReason(code int) string {
	switch code {
	case 1:
		return "unknown"
	case 2:
		return "los"
	case 3:
		return "losi"
	case 4:
		return "lofi"
	case 5:
		return "sfi"
	case 6:
		return "loai"
	case 7:
		return "loami"
	case 8:
		return "auth_fail"
	case 9:
		return "dying_gasp"
	case 10:
		return "deactive_success"
	case 11:
		return "deactive_fail"
	case 12:
		return "reboot"
	case 13:
		return "shutdown"
	default:
		if code <= 0 {
			return ""
		}
		return "code_" + strconv.Itoa(code)
	}
}

// NormalizeOID adds a leading dot so comparisons match gosnmp dot-prefixed OIDs.
func NormalizeOID(oid string) string {
	s := strings.TrimSpace(oid)
	if s != "" && !strings.HasPrefix(s, ".") {
		return "." + s
	}
	return s
}

// DecodeSNBytes converts SNMP OCTET STRING serial numbers (ASCII or 8-byte binary ZTE SN) into canonical string.
func DecodeSNBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) == 8 {
		vendorOK := true
		for i := 0; i < 4; i++ {
			if b[i] < 'A' || b[i] > 'Z' {
				vendorOK = false
				break
			}
		}
		if vendorOK {
			return fmt.Sprintf("%s%02X%02X%02X%02X", string(b[:4]), b[4], b[5], b[6], b[7])
		}
	}
	s := strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
	if s == "" {
		return ""
	}
	sn, _ := normalizeZTESerial(strings.ToUpper(s))
	return sn
}
