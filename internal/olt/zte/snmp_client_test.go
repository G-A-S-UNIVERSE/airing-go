package zte

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type mockSNMPWalker struct {
	data map[string][]snmpPDU
}

func (m *mockSNMPWalker) Walk(_ context.Context, rootOID string) ([]snmpPDU, error) {
	if pdus, ok := m.data[rootOID]; ok {
		return pdus, nil
	}
	return nil, nil
}

func TestSNMPTelemetryV21AndV125Fallback(t *testing.T) {
	idSuf, _ := ONUIDSuffix(1, 2)
	tpSuf, _ := ONUTypeSuffix(1, 2)
	idStr := fmt.Sprintf(".%d", idSuf)
	tpStr := fmt.Sprintf(".%d", tpSuf)

	mock := &mockSNMPWalker{
		data: map[string][]snmpPDU{
			OIDPrefixONUStatus + idStr: {
				{OID: OIDPrefixONUStatus + idStr + ".1", Value: 3},
				{OID: OIDPrefixONUStatus + idStr + ".5", Value: 1},
			},
			OIDPrefixONUName + idStr: {
				{OID: OIDPrefixONUName + idStr + ".1", Value: "TEST_ONU_01"},
				{OID: OIDPrefixONUName + idStr + ".5", Value: "TEST_ONU_05"},
			},
			OIDPrefixONUSN + idStr: {
				{OID: OIDPrefixONUSN + idStr + ".1", Value: []byte{'R', 'T', 'E', 'G', 0x00, 0x00, 0x00, 0x01}},
				{OID: OIDPrefixONUSN + idStr + ".5", Value: "RTEGC0000005"},
			},
			OIDPrefixONURxPower + idStr: {
				{OID: OIDPrefixONURxPower + idStr + ".1", Value: 5000}, // -20.0 dBm
				{OID: OIDPrefixONURxPower + idStr + ".5", Value: 65535},
			},
			OIDPrefixONUDistance + idStr: {
				{OID: OIDPrefixONUDistance + idStr + ".1", Value: 320},
			},
			OIDPrefixONUOfflineReason + idStr: {
				{OID: OIDPrefixONUOfflineReason + idStr + ".5", Value: 2},
			},
			OIDPrefixONUType + tpStr: {
				{OID: OIDPrefixONUType + tpStr + ".1", Value: "F609"},
			},
			OIDPrefixONUTxPower + tpStr: {
				{OID: OIDPrefixONUTxPower + tpStr + ".1.1", Value: 16000}, // +2.0 dBm
			},
			OIDPrefixONUIPAddr + tpStr: {
				{OID: OIDPrefixONUIPAddr + tpStr + ".1.1", Value: "192.0.2.50"},
			},
			OIDIfName: {
				{OID: OIDIfName + ".101", Value: "xgei_1/4/1"},
				{OID: OIDIfName + ".102", Value: "gpon-olt_1/2/1"},
			},
			OIDIfAdminStatus: {
				{OID: OIDIfAdminStatus + ".101", Value: 1},
			},
			OIDIfOperStatus: {
				{OID: OIDIfOperStatus + ".101", Value: 1},
			},
			OIDIfHighSpeed: {
				{OID: OIDIfHighSpeed + ".101", Value: 10000},
			},
			OIDEntPhysicalClass: {
				{OID: OIDEntPhysicalClass + ".1", Value: 3},
				{OID: OIDEntPhysicalClass + ".2", Value: 9},
			},
			OIDEntPhysicalDescr: {
				{OID: OIDEntPhysicalDescr + ".1", Value: "GTGH"},
				{OID: OIDEntPhysicalDescr + ".2", Value: "FAN"},
			},
		},
	}

	ad := New(Config{SNMPCommunity: "test-ro"})
	ad.snmpWalker = mock

	cards, uplinks, err := ad.GetCardsAndUplinks(context.Background())
	if err != nil {
		t.Fatalf("GetCardsAndUplinks err: %v", err)
	}
	if len(cards) != 1 || cards[0].CfgType != "GTGH" || cards[0].Role != "gpon" {
		t.Fatalf("unexpected cards: %+v", cards)
	}
	if len(uplinks) != 1 || uplinks[0].Name != "xgei_1/4/1" || uplinks[0].SpeedMbps != 10000 || uplinks[0].OperStatus != "up" {
		t.Fatalf("unexpected uplinks: %+v", uplinks)
	}

	onus, err := ad.ListPONONUsSNMP(context.Background(), 1, 2)
	if err != nil {
		t.Fatalf("ListPONONUsSNMP err: %v", err)
	}
	if len(onus) != 2 {
		t.Fatalf("want 2 ONUs, got %d: %+v", len(onus), onus)
	}
	if onus[0].ONUID != "1/1/2:1" || onus[0].Status != "online" || onus[0].RxPower != -20.0 || onus[0].TxPower != 2.0 || onus[0].ONUType != "F609" || onus[0].IPAddress != "192.0.2.50" {
		t.Fatalf("unexpected ONU[0]: %+v", onus[0])
	}
	if onus[1].Status != "los" || onus[1].OfflineReason != "los" || !strings.HasPrefix(onus[1].SerialNumber, "RTEG") {
		t.Fatalf("unexpected ONU[1]: %+v", onus[1])
	}

	empty, err := ad.FindEmptyONUIDs(context.Background(), 1, 2)
	if err != nil {
		t.Fatalf("FindEmptyONUIDs err: %v", err)
	}
	if len(empty) != 126 || empty[0] != 2 || empty[3] != 6 {
		t.Fatalf("unexpected empty IDs count=%d head=%v", len(empty), empty[:5])
	}

	// Test V1.2.5 fallback profile
	ad125 := New(Config{SNMPCommunity: "test-ro", FirmwareProfile: FirmwareProfileV125})
	ad125.snmpWalker = &mockSNMPWalker{
		data: map[string][]snmpPDU{
			OIDPrefixV125ONUName + tpStr: {
				{OID: OIDPrefixV125ONUName + tpStr + ".7", Value: "LEGACY_ONU_07"},
			},
			OIDPrefixV125ONURxPower + tpStr: {
				{OID: OIDPrefixV125ONURxPower + tpStr + ".7.1", Value: -1950},
			},
		},
	}
	onus125, err := ad125.ListPONONUsSNMP(context.Background(), 1, 2)
	if err != nil {
		t.Fatalf("ListPONONUsSNMP v125 err: %v", err)
	}
	if len(onus125) != 1 || onus125[0].ONUID != "1/1/2:7" || onus125[0].RxPower != -19.5 || onus125[0].Status != "online" {
		t.Fatalf("unexpected v125 ONU: %+v", onus125)
	}
}
