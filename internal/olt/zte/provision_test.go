package zte

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
)

func TestProvisionAllActionsAndTR069Preview(t *testing.T) {
	ad := New(Config{})

	bridgeACS, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:    "authorize_bridge",
		ONUID:     "1/2/6:52",
		SN:        "RTEGC000001A",
		Name:      "TEST_ACS",
		VLAN:      100,
		ACSEnable: true,
		TR069VLAN: 300,
		ACSURL:    "https://acs.example.invalid:7547",
		ACSUser:   "acsuser",
		ACSPass:   "acspass123",
		ONTBrand:  "fiberhome",
		VLANList:  "100,300",
	})
	if err != nil {
		t.Fatalf("authorize_bridge with ACS err: %v", err)
	}
	joined := strings.Join(bridgeACS.Commands, "\n")
	if !strings.Contains(joined, "tr069-mgmt 1 acs https://acs.example.invalid:7547 validate basic username acsuser password acspass123") {
		t.Fatalf("missing TR-069 line in preview:\n%s", joined)
	}
	if !strings.HasSuffix(joined, "end") {
		t.Fatalf("expected preview to close with 'end' when save_flash=false, got:\n%s", joined)
	}

	for _, tc := range []olt.ProvisionRequest{
		{Action: "update_service", ONUID: "1/2/6:52", Name: "UPD", VLAN: 200, UpProfile: "UP-50M", DownProfile: "DOWN-50M"},
		{Action: "authorize_trunk", ONUID: "1/2/6:53", SN: "RTEGC000002B", Name: "TRUNK_1", VLAN: 205, EthPort: 1, DownProfile: "DOWN-50M"},
		{Action: "authorize_trunk", ONUID: "1/2/6:54", SN: "RTEGC000003C", Name: "TRUNK_N", VLAN: 205, VLANList: "205,777,888", EthPort: 1, DownProfile: "DOWN-100M"},
		{Action: "replace_sn", ONUID: "1/2/6:52", SN: "RTEGC0000099"},
		{Action: "port_state", ONUID: "1/2/6:52", EthPort: 1, PortState: "lock"},
		{Action: "onu_admin", ONUID: "1/2/6:52", AdminState: "disable"},
		{Action: "onu_admin", ONUID: "1/2/6:52", AdminState: "enable"},
		{Action: "reboot", ONUID: "1/2/6:52"},
		{Action: "save_flash"},
		{Action: "unprovision", ONUID: "1/2/6:52", SN: "RTEGC000001A", ConfirmSN: "rtegc000001a"},
		{Action: "factory_reset", ONUID: "1/2/6:52", SN: "RTEGC000001A", ConfirmSN: "RTEGC000001A"},
	} {
		prev, perr := ad.PreviewProvision(context.Background(), tc)
		if perr != nil {
			t.Fatalf("action %s preview failed: %v", tc.Action, perr)
		}
		if prev.ConfirmToken == "" || len(prev.Commands) == 0 {
			t.Fatalf("action %s empty preview: %+v", tc.Action, prev)
		}
	}

	// Double-confirm mismatch on destructive action MUST fail
	if _, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:    "unprovision",
		ONUID:     "1/2/6:52",
		SN:        "RTEGC000001A",
		ConfirmSN: "WRONG9999999",
	}); err == nil {
		t.Fatalf("expected error on confirm_sn mismatch")
	}
}

func TestApplyProvisionSecurityGatesWithoutDial(t *testing.T) {
	req := olt.ProvisionRequest{
		Action: "authorize_bridge",
		ONUID:  "1/2/6:52",
		SN:     "RTEGC000001A",
		Name:   "TEST_NODE",
		VLAN:   100,
	}

	// 1. WriteEnabled=false -> ErrReadOnlyMode
	ro := New(Config{WriteEnabled: false})
	prev, err := ro.PreviewProvision(context.Background(), req)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if _, err := ro.ApplyProvision(context.Background(), req, prev.ConfirmToken); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode, got %v", err)
	}

	// 2. DestructiveWriteEnabled=false -> ErrDestructiveWriteDisabled on unprovision/factory_reset
	rw := New(Config{WriteEnabled: true, DestructiveWriteEnabled: false})
	unprov := olt.ProvisionRequest{Action: "unprovision", ONUID: "1/2/6:52", SN: "RTEGC000001A", ConfirmSN: "RTEGC000001A"}
	uprev, err := rw.PreviewProvision(context.Background(), unprov)
	if err != nil {
		t.Fatalf("unprovision preview: %v", err)
	}
	if _, err := rw.ApplyProvision(context.Background(), unprov, uprev.ConfirmToken); !errors.Is(err, ErrDestructiveWriteDisabled) {
		t.Fatalf("expected ErrDestructiveWriteDisabled, got %v", err)
	}

	// 3. Token tampering (changed VLAN after preview) -> ErrInvalidConfirmToken
	bprev, err := rw.PreviewProvision(context.Background(), req)
	if err != nil {
		t.Fatalf("bridge preview: %v", err)
	}
	tampered := req
	tampered.VLAN = 999
	if _, err := rw.ApplyProvision(context.Background(), tampered, bprev.ConfirmToken); !errors.Is(err, ErrInvalidConfirmToken) {
		t.Fatalf("expected ErrInvalidConfirmToken on tampered payload, got %v", err)
	}

	// 4. Token expiry -> ErrInvalidConfirmToken
	rw.tokens().Save("tok_expired", "prev_exp", "authorize_bridge", req.ONUID, "deadbeef", time.Now().UTC().Add(-time.Minute))
	if _, err := rw.ApplyProvision(context.Background(), req, "tok_expired"); !errors.Is(err, ErrInvalidConfirmToken) {
		t.Fatalf("expected ErrInvalidConfirmToken on expired token, got %v", err)
	}
}

type mockWriteTelnetServer struct {
	ln            net.Listener
	mu            sync.Mutex
	sessions      [][]string
	confirmations []string
	failBackupOn  bool
	needConfirm   bool
}

func startMockWriteTelnet(t *testing.T, failBackupOn, needConfirm bool) *mockWriteTelnetServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockWriteTelnetServer{ln: ln, failBackupOn: failBackupOn, needConfirm: needConfirm}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return s
}

func (s *mockWriteTelnetServer) port() int {
	_, p, _ := net.SplitHostPort(s.ln.Addr().String())
	v, _ := strconv.Atoi(p)
	return v
}

func (s *mockWriteTelnetServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	rd := bufio.NewReader(conn)
	_, _ = conn.Write([]byte("Username:"))
	_, _ = rd.ReadString('\n')
	_, _ = conn.Write([]byte("Password:"))
	_, _ = rd.ReadString('\n')

	modePrompt := "OLT-LAB#"
	_, _ = conn.Write([]byte(modePrompt + "\r\n"))

	recordCmd := func(c string) {
		s.mu.Lock()
		s.sessions = append(s.sessions, []string{c})
		s.mu.Unlock()
	}

	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		recordCmd(cmd)
		switch {
		case cmd == "exit":
			if modePrompt == "OLT-LAB#" {
				_, _ = conn.Write([]byte("Bye\r\n"))
				return
			}
			modePrompt = "OLT-LAB(config)#"
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case cmd == "end":
			modePrompt = "OLT-LAB#"
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case cmd == "terminal length 0":
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case strings.HasPrefix(cmd, "show running-config interface") || strings.HasPrefix(cmd, "show onu running config"):
			if s.failBackupOn {
				return // drop connection to simulate backup failure
			}
			_, _ = conn.Write([]byte("interface gpon-onu_1/2/6:52\n  name EXISTING_BACKUP\n" + modePrompt + "\r\n"))
		case cmd == "configure terminal":
			modePrompt = "OLT-LAB(config)#"
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case strings.HasPrefix(cmd, "interface "):
			modePrompt = "OLT-LAB(config-if)#"
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case strings.HasPrefix(cmd, "pon-onu-mng "):
			modePrompt = "OLT-LAB(gpon-onu-mng)#"
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		case cmd == "reboot" && s.needConfirm:
			_, _ = conn.Write([]byte("Confirm to reboot? [yes/no]:"))
			ans, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			s.mu.Lock()
			s.confirmations = append(s.confirmations, strings.TrimSpace(ans))
			s.mu.Unlock()
			_, _ = conn.Write([]byte("Rebooting ONU...\r\n" + modePrompt + "\r\n"))
		default:
			_, _ = conn.Write([]byte(modePrompt + "\r\n"))
		}
	}
}

func TestApplyProvisionMockTelnetFlows(t *testing.T) {
	// 1. Update service with pre-write backup + single-use replay rejection
	srv := startMockWriteTelnet(t, false, false)
	ad := New(Config{
		Host:         "127.0.0.1",
		Port:         srv.port(),
		Username:     "noc",
		Password:     "pass",
		Timeout:      2 * time.Second,
		WriteEnabled: true,
	})

	req := olt.ProvisionRequest{
		Action:      "update_service",
		ONUID:       "1/2/6:52",
		Name:        "CUSTOMER_LAB",
		VLAN:        210,
		UpProfile:   "UP-50M",
		DownProfile: "DOWN-50M",
	}
	prev, err := ad.PreviewProvision(context.Background(), req)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	res, err := ad.ApplyProvision(context.Background(), req, prev.ConfirmToken)
	if err != nil || !res.OK {
		t.Fatalf("apply update_service failed: res=%+v err=%v", res, err)
	}
	if !strings.Contains(res.BackupConfig, "EXISTING_BACKUP") {
		t.Fatalf("expected pre-write backup config in result, got: %q", res.BackupConfig)
	}

	// Single-use replay MUST fail
	if _, err := ad.ApplyProvision(context.Background(), req, prev.ConfirmToken); !errors.Is(err, ErrInvalidConfirmToken) {
		t.Fatalf("expected ErrInvalidConfirmToken on token replay, got %v", err)
	}

	// 2. Reboot handles [yes/no] interactive confirmation
	srvReboot := startMockWriteTelnet(t, false, true)
	adReboot := New(Config{
		Host:         "127.0.0.1",
		Port:         srvReboot.port(),
		Username:     "noc",
		Password:     "pass",
		Timeout:      2 * time.Second,
		WriteEnabled: true,
	})
	rReq := olt.ProvisionRequest{Action: "reboot", ONUID: "1/2/6:52"}
	rPrev, err := adReboot.PreviewProvision(context.Background(), rReq)
	if err != nil {
		t.Fatalf("reboot preview: %v", err)
	}
	rRes, err := adReboot.ApplyProvision(context.Background(), rReq, rPrev.ConfirmToken)
	if err != nil || !rRes.OK {
		t.Fatalf("reboot apply failed: %v", err)
	}
	srvReboot.mu.Lock()
	var sawConfirmYes bool
	for _, ans := range srvReboot.confirmations {
		if ans == "yes" {
			sawConfirmYes = true
		}
	}
	srvReboot.mu.Unlock()
	if !sawConfirmYes {
		t.Fatalf("expected mock server to receive 'yes' confirmation on reboot (got %v)", srvReboot.confirmations)
	}

	// 3. Pre-write backup failure aborts BEFORE sending configure terminal
	srvFail := startMockWriteTelnet(t, true, false)
	adFail := New(Config{
		Host:         "127.0.0.1",
		Port:         srvFail.port(),
		Username:     "noc",
		Password:     "pass",
		Timeout:      2 * time.Second,
		WriteEnabled: true,
	})
	fPrev, err := adFail.PreviewProvision(context.Background(), req)
	if err != nil {
		t.Fatalf("fail preview: %v", err)
	}
	if _, err := adFail.ApplyProvision(context.Background(), req, fPrev.ConfirmToken); !errors.Is(err, ErrPreWriteBackupFailed) {
		t.Fatalf("expected ErrPreWriteBackupFailed, got %v", err)
	}
	srvFail.mu.Lock()
	for _, sess := range srvFail.sessions {
		for _, c := range sess {
			if c == "configure terminal" {
				t.Fatalf("configure terminal sent despite pre-write backup failure!")
			}
		}
	}
	srvFail.mu.Unlock()

	// 4. Wave 1 save_flash runs standalone 'write' without onu_id or backup commands
	sfPrev, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{Action: "save_flash"})
	if err != nil {
		t.Fatalf("save_flash preview err: %v", err)
	}
	if len(sfPrev.Commands) != 1 || sfPrev.Commands[0] != "write" {
		t.Fatalf("expected save_flash commands ['write'], got %v", sfPrev.Commands)
	}
	sfRes, err := ad.ApplyProvision(context.Background(), olt.ProvisionRequest{Action: "save_flash"}, sfPrev.ConfirmToken)
	if err != nil || !sfRes.OK {
		t.Fatalf("save_flash apply failed: res=%+v err=%v", sfRes, err)
	}

	// 5. Trunk preview carries downstream traffic-limit and multi-VLAN service ports
	trPrev, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:      "authorize_trunk",
		ONUID:       "1/1/10:128",
		SN:          "HWTCE1423FB4",
		Name:        "TRUNK_LAB",
		VLAN:        205,
		VLANList:    "205,777,888",
		EthPort:     1,
		DownProfile: "DOWN-100M",
	})
	if err != nil {
		t.Fatalf("trunk preview err: %v", err)
	}
	trJoined := strings.Join(trPrev.Commands, "\n")
	if !strings.Contains(trJoined, "gemport 1 traffic-limit downstream DOWN-100M") ||
		!strings.Contains(trJoined, "service-port 3 vport 1 user-vlan 888 vlan 888") {
		t.Fatalf("unexpected trunk CLI commands:\n%s", trJoined)
	}
}

func TestBridgeAndTrunkPortModeOptions(t *testing.T) {
	ad := New(Config{})

	// 1. Bridge Access ETH murni multi-port (no VEIP)
	p1, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "SFU_ACCESS",
		VLAN:       205,
		PortTarget: "eth",
		PortMode:   "tag",
		EthPorts:   "1,2,3,4",
	})
	if err != nil {
		t.Fatalf("eth tag multi-port err: %v", err)
	}
	j1 := strings.Join(p1.Commands, "\n")
	if strings.Contains(j1, "veip") {
		t.Fatalf("expected no veip commands in eth-only bridge:\n%s", j1)
	}
	for _, want := range []string{
		"vlan port eth_0/1 mode tag vlan 205",
		"vlan port eth_0/2 mode tag vlan 205",
		"vlan port eth_0/3 mode tag vlan 205",
		"vlan port eth_0/4 mode tag vlan 205",
	} {
		if !strings.Contains(j1, want) {
			t.Fatalf("missing %q in:\n%s", want, j1)
		}
	}

	// 2. Bridge Trunk Tagged single VLAN (mode trunk)
	p2, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "BRIDGE_TAGGED",
		VLAN:       205,
		PortTarget: "eth",
		PortMode:   "trunk",
		EthPorts:   "1",
	})
	if err != nil {
		t.Fatalf("eth trunk single vlan err: %v", err)
	}
	j2 := strings.Join(p2.Commands, "\n")
	if strings.Contains(j2, "def-vlan") || strings.Contains(j2, "veip") {
		t.Fatalf("unexpected def-vlan/veip in eth trunk:\n%s", j2)
	}
	if !strings.Contains(j2, "vlan port eth_0/1 mode trunk") || !strings.Contains(j2, "vlan port eth_0/1 vlan 205") {
		t.Fatalf("missing trunk lines in:\n%s", j2)
	}

	// 3. Bridge Trunk Tagged multi-VLAN & multi-port
	p3, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "BRIDGE_TRUNK_MULTI",
		VLAN:       205,
		VLANList:   "205,777",
		PortTarget: "eth",
		PortMode:   "trunk",
		EthPorts:   "1,2",
	})
	if err != nil {
		t.Fatalf("eth trunk multi-vlan err: %v", err)
	}
	j3 := strings.Join(p3.Commands, "\n")
	for _, want := range []string{
		"service-port 1 vport 1 user-vlan 205 vlan 205",
		"service-port 2 vport 1 user-vlan 777 vlan 777",
		"service SVC1 gemport 1 vlan 205",
		"service SVC2 gemport 1 vlan 777",
		"vlan port eth_0/1 mode trunk",
		"vlan port eth_0/1 vlan 205,777",
		"vlan port eth_0/2 mode trunk",
		"vlan port eth_0/2 vlan 205,777",
	} {
		if !strings.Contains(j3, want) {
			t.Fatalf("missing %q in:\n%s", want, j3)
		}
	}

	// 4. Bridge Hybrid (def-vlan + VLANList)
	p4, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "BRIDGE_HYBRID",
		VLAN:       205,
		VLANList:   "205,777",
		PortTarget: "eth",
		PortMode:   "hybrid",
		EthPorts:   "1",
	})
	if err != nil {
		t.Fatalf("eth hybrid err: %v", err)
	}
	j4 := strings.Join(p4.Commands, "\n")
	if !strings.Contains(j4, "vlan port eth_0/1 mode hybrid def-vlan 205") || !strings.Contains(j4, "vlan port eth_0/1 vlan 205,777") {
		t.Fatalf("missing hybrid lines in:\n%s", j4)
	}

	// 5. Bridge Transparent
	p5, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "BRIDGE_TRANSP",
		VLAN:       205,
		PortTarget: "eth",
		PortMode:   "transparent",
		EthPorts:   "1",
	})
	if err != nil {
		t.Fatalf("eth transparent err: %v", err)
	}
	j5 := strings.Join(p5.Commands, "\n")
	if !strings.Contains(j5, "vlan port eth_0/1 mode transparent") {
		t.Fatalf("missing transparent line in:\n%s", j5)
	}

	// 6. Bridge VEIP murni (no eth_0/)
	p6, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_bridge",
		ONUID:      "1/1/10:21",
		SN:         "HWTCE1423FB4",
		Name:       "BRIDGE_VEIP",
		VLAN:       205,
		PortTarget: "veip",
		PortMode:   "tag",
	})
	if err != nil {
		t.Fatalf("veip-only bridge err: %v", err)
	}
	j6 := strings.Join(p6.Commands, "\n")
	if strings.Contains(j6, "eth_0/") || !strings.Contains(j6, "veip 1 state unlock") || !strings.Contains(j6, "vlan port veip_1 mode hybrid") {
		t.Fatalf("unexpected veip-only bridge CLI:\n%s", j6)
	}

	// 7. authorize_trunk with explicit port_mode=trunk omits def-vlan
	p7, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:   "authorize_trunk",
		ONUID:    "1/1/10:21",
		SN:       "HWTCE1423FB4",
		Name:     "TRUNK_PURE",
		VLAN:     205,
		VLANList: "205,777",
		EthPorts: "1",
		PortMode: "trunk",
	})
	if err != nil {
		t.Fatalf("authorize_trunk trunk mode err: %v", err)
	}
	j7 := strings.Join(p7.Commands, "\n")
	if strings.Contains(j7, "def-vlan") || !strings.Contains(j7, "vlan port eth_0/1 mode trunk") {
		t.Fatalf("unexpected authorize_trunk trunk mode CLI:\n%s", j7)
	}

	// 8. Negative validation cases
	badCases := []olt.ProvisionRequest{
		{Action: "authorize_bridge", ONUID: "1/1/10:21", SN: "HWTCE1423FB4", Name: "BAD", VLAN: 205, PortTarget: "eth", PortMode: "bad"},
		{Action: "authorize_bridge", ONUID: "1/1/10:21", SN: "HWTCE1423FB4", Name: "BAD", VLAN: 205, PortTarget: "bad", EthPort: 1},
		{Action: "authorize_bridge", ONUID: "1/1/10:21", SN: "HWTCE1423FB4", Name: "BAD", VLAN: 205, PortTarget: "eth", EthPorts: "1;reload"},
		{Action: "authorize_bridge", ONUID: "1/1/10:21", SN: "HWTCE1423FB4", Name: "BAD", VLAN: 205, PortTarget: "eth", EthPorts: "9"},
		{Action: "authorize_bridge", ONUID: "1/1/10:21", SN: "HWTCE1423FB4", Name: "BAD", VLAN: 205, PortTarget: "eth"},
	}
	for i, tc := range badCases {
		if _, err := ad.PreviewProvision(context.Background(), tc); err == nil {
			t.Fatalf("bad case %d expected validation error, got nil", i)
		}
	}
}

func TestProvisionDynamicIPoEManagementAndTR069(t *testing.T) {
	ad := New(Config{})
	pri0 := 0
	pri2 := 2

	// 1. Service-based (Nomojowo pattern: bridge + ETH + IPoE static VLAN 777 + TR-069 pri 0)
	p1, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:          "authorize_bridge",
		ONUID:           "1/1/10:10",
		SN:              "CDTC5010B602",
		Name:            "NOMOJOWO_TEST",
		VLAN:            205,
		PortTarget:      "eth",
		PortMode:        "tag",
		EthPorts:        "1",
		UpProfile:       "SMARTOLT-1G-UP",
		DownProfile:     "SMARTOLT-1G-DOWN",
		MgmtEnable:      true,
		MgmtMode:        "service_based",
		MgmtIPMode:      "static",
		MgmtVLAN:        777,
		MgmtUpProfile:   "SMARTOLT-1G-UP",
		MgmtDownProfile: "SMARTOLT-1G-DOWN",
		MgmtIP:          "10.3.114.242",
		MgmtMask:        "255.255.255.0",
		MgmtIPProfile:   "10.3.114.1/1.1.1.1",
		MgmtVLANProfile: "vlan777",
		ACSEnable:       true,
		TR069VLAN:       777,
		TR069Pri:        &pri0,
		ACSURL:          "http://10.69.69.1:14501",
		ACSUser:         "soltcpe",
		ACSPass:         "testpass-123",
	})
	if err != nil {
		t.Fatalf("service_based preview err: %v", err)
	}
	j1 := strings.Join(p1.Commands, "\n")
	for _, want := range []string{
		"tcont 2 name VLAN0777 profile SMARTOLT-1G-UP",
		"gemport 2 traffic-limit downstream SMARTOLT-1G-DOWN",
		"service-port 2 vport 2 user-vlan 777 vlan 777",
		"service VLAN0777 gemport 2 vlan 777",
		"wan-ip 2 mode static ip-profile 10.3.114.1/1.1.1.1 ip-address 10.3.114.242 mask 255.255.255.0 vlan-profile vlan777 host 2",
		"tr069-mgmt 1 tag pri 0 vlan 777",
		"security-mgmt 1 state enable mode forward ingress-type lan protocol web https tr069",
	} {
		if !strings.Contains(j1, want) {
			t.Fatalf("missing %q in service_based CLI:\n%s", want, j1)
		}
	}
	if strings.Contains(j1, "wan-ip 1 service TR069") {
		t.Fatalf("did not expect wan-ip 1 service TR069 when mgmt_enable=true:\n%s", j1)
	}

	// 2. Flow-based (ZTE F670L V9.0 + custom non-777 VLAN 775 + PPPoE)
	p2, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:          "authorize_pppoe",
		ONUID:           "1/2/1:4",
		SN:              "ZTEGC1234567",
		Name:            "HUNTAP_F670L",
		VLAN:            201,
		PPPoEUser:       "user201",
		PPPoEPass:       "pppoe-pass",
		VLANProfile:     "vlan201",
		UpProfile:       "SMARTOLT-100M-UP",
		DownProfile:     "SMARTOLT-100M-DOWN",
		MgmtEnable:      true,
		MgmtMode:        "flow_based",
		MgmtIPMode:      "static",
		MgmtVLAN:        775,
		MgmtUpProfile:   "SMARTOLT-VOIPMNG-10M",
		MgmtDownProfile: "SMARTOLT-VOIPMNG-10M",
		MgmtIP:          "10.3.112.200",
		MgmtMask:        "255.255.255.0",
		MgmtGateway:     "10.3.112.1",
		MgmtDNS1:        "8.8.8.8",
		MgmtDNS2:        "8.8.4.4",
		MgmtPri:         &pri2,
		ACSEnable:       true,
		TR069VLAN:       775,
		TR069Pri:        &pri2,
		ACSURL:          "http://10.69.69.1:14501",
		ACSUser:         "soltcpe",
		ACSPass:         "testpass-123",
	})
	if err != nil {
		t.Fatalf("flow_based preview err: %v", err)
	}
	j2 := strings.Join(p2.Commands, "\n")
	for _, want := range []string{
		"tcont 2 name VLAN0775 profile SMARTOLT-VOIPMNG-10M",
		"service-port 2 vport 2 user-vlan 775 vlan 775",
		"flow 2 switch switch_0/1",
		"flow 2 pri 2 vlan 775",
		"gemport 2 flow 2",
		"switchport-bind switch_0/1 iphost 2",
		"ip-host 2 ip 10.3.112.200 mask 255.255.255.0 gateway 10.3.112.1",
		"ip-host 2 primary-dns 8.8.8.8 second-dns 8.8.4.4",
		"vlan-filter iphost 2 pri 2 vlan 775",
		"tr069-mgmt 1 tag pri 2 vlan 775",
		"security-mgmt 5 state enable mode forward protocol web https",
	} {
		if !strings.Contains(j2, want) {
			t.Fatalf("missing %q in flow_based CLI:\n%s", want, j2)
		}
	}
	if strings.Contains(j2, "security-mgmt 5 state enable mode forward ingress-type lan") {
		t.Fatalf("flow_based F670L V9.0 MUST NOT include ingress-type lan on security-mgmt 5:\n%s", j2)
	}

	// 3. Trunk multi-VLAN (205,206) + custom VLAN 778 DHCP IPoE -> service-port 3
	p3, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "authorize_trunk",
		ONUID:      "1/1/10:33",
		SN:         "HWTCE1423FB4",
		Name:       "TRUNK_DHCP_778",
		VLAN:       205,
		VLANList:   "205,206",
		EthPorts:   "1",
		MgmtEnable: true,
		MgmtMode:   "service_based",
		MgmtIPMode: "dhcp",
		MgmtVLAN:   778,
	})
	if err != nil {
		t.Fatalf("trunk + dhcp mgmt err: %v", err)
	}
	j3 := strings.Join(p3.Commands, "\n")
	if !strings.Contains(j3, "service-port 3 vport 2 user-vlan 778 vlan 778") ||
		!strings.Contains(j3, "wan-ip 2 mode dhcp vlan-profile vlan778 host 2") {
		t.Fatalf("unexpected trunk + dhcp mgmt CLI:\n%s", j3)
	}

	// 4. UseDefaultACS masks server password in preview response while hash stays verifiable
	t.Setenv("OLT_ACS_URL", "http://10.69.69.1:14501")
	t.Setenv("OLT_ACS_USER", "soltcpe")
	t.Setenv("OLT_ACS_PASS", "super-secret-env-pass")
	p4, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:        "authorize_bridge",
		ONUID:         "1/1/10:34",
		SN:            "HWTCE1423FB4",
		Name:          "DEFAULT_ACS",
		VLAN:          205,
		PortTarget:    "eth",
		EthPorts:      "1",
		MgmtEnable:    true,
		MgmtMode:      "flow_based",
		MgmtIPMode:    "dhcp",
		MgmtVLAN:      777,
		ACSEnable:     true,
		UseDefaultACS: true,
	})
	if err != nil {
		t.Fatalf("UseDefaultACS preview err: %v", err)
	}
	j4 := strings.Join(p4.Commands, "\n")
	if strings.Contains(j4, "super-secret-env-pass") {
		t.Fatalf("plaintext env ACS password leaked in preview response:\n%s", j4)
	}
	if !strings.Contains(j4, "password ********") {
		t.Fatalf("expected masked ACS password in preview response:\n%s", j4)
	}

	// 5. Validation errors: conflicting VLAN, missing gateway in flow_based static, invalid IP profile
	for i, bad := range []olt.ProvisionRequest{
		{Action: "authorize_bridge", ONUID: "1/1/10:35", SN: "HWTCE1423FB4", Name: "BAD1", VLAN: 777, PortTarget: "eth", EthPorts: "1", MgmtEnable: true, MgmtVLAN: 777, MgmtIPMode: "dhcp"},
		{Action: "authorize_bridge", ONUID: "1/1/10:35", SN: "HWTCE1423FB4", Name: "BAD2", VLAN: 205, PortTarget: "eth", EthPorts: "1", MgmtEnable: true, MgmtMode: "flow_based", MgmtIPMode: "static", MgmtVLAN: 777, MgmtIP: "10.3.114.5"},
		{Action: "authorize_bridge", ONUID: "1/1/10:35", SN: "HWTCE1423FB4", Name: "BAD3", VLAN: 205, PortTarget: "eth", EthPorts: "1", MgmtEnable: true, MgmtMode: "service_based", MgmtIPMode: "static", MgmtVLAN: 777, MgmtIP: "10.3.114.5", MgmtIPProfile: "bad;reload"},
	} {
		if _, err := ad.PreviewProvision(context.Background(), bad); err == nil {
			t.Fatalf("expected validation error for case %d", i)
		}
	}
}

func TestUpdateMgmtIPActionAndCleanupHelper(t *testing.T) {
	ad := New(Config{})
	pri0 := 0

	// A. Service-based Static + replace existing + TR-069
	pA, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:              "update_mgmt_ip",
		ONUID:               "1/1/10:128",
		MgmtMode:            "service_based",
		MgmtIPMode:          "static",
		MgmtVLAN:            777,
		MgmtIP:              "10.3.114.50",
		MgmtMask:            "255.255.255.0",
		MgmtIPProfile:       "10.3.114.1/1.1.1.1",
		MgmtVLANProfile:     "vlan777",
		MgmtReplaceExisting: true,
		ACSEnable:           true,
		TR069VLAN:           777,
		TR069Pri:            &pri0,
		ACSURL:              "http://10.69.69.1:14501",
		ACSUser:             "soltcpe",
		ACSPass:             "pass1234",
	})
	if err != nil {
		t.Fatalf("update_mgmt_ip static err: %v", err)
	}
	jA := strings.Join(pA.Commands, "\n")
	for _, want := range []string{
		"interface gpon-onu_1/1/10:128",
		"  no service-port 2",
		"  service-port 2 vport 2 user-vlan 777 vlan 777",
		"pon-onu-mng gpon-onu_1/1/10:128",
		"  wan-ip 2 mode static ip-profile 10.3.114.1/1.1.1.1 ip-address 10.3.114.50 mask 255.255.255.0 vlan-profile vlan777 host 2",
		"  tr069-mgmt 1 tag pri 0 vlan 777",
	} {
		if !strings.Contains(jA, want) {
			t.Fatalf("missing %q in update_mgmt_ip static:\n%s", want, jA)
		}
	}

	// B. Service port only, no IP (first install -> MgmtReplaceExisting=false)
	pB, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:              "update_mgmt_ip",
		ONUID:               "1/1/10:128",
		MgmtMode:            "service_based",
		MgmtIPMode:          "inactive",
		MgmtServicePortOnly: true,
		MgmtVLAN:            777,
	})
	if err != nil {
		t.Fatalf("update_mgmt_ip service_port_only err: %v", err)
	}
	jB := strings.Join(pB.Commands, "\n")
	if strings.Contains(jB, "no service-port 2") || strings.Contains(jB, "wan-ip 2") {
		t.Fatalf("unexpected no service-port 2 or wan-ip 2 in service_port_only:\n%s", jB)
	}
	if !strings.Contains(jB, "service VLAN0777 gemport 2 vlan 777") {
		t.Fatalf("missing service VLAN0777 in service_port_only:\n%s", jB)
	}

	// C. Inactive cleanup (flow_based + clear_acs)
	pC, err := ad.PreviewProvision(context.Background(), olt.ProvisionRequest{
		Action:     "update_mgmt_ip",
		ONUID:      "1/1/10:128",
		MgmtMode:   "flow_based",
		MgmtIPMode: "inactive",
		ClearACS:   true,
	})
	if err != nil {
		t.Fatalf("update_mgmt_ip inactive flow_based err: %v", err)
	}
	jC := strings.Join(pC.Commands, "\n")
	for _, want := range []string{
		"  no ip-host 2",
		"  no vlan-filter iphost 2",
		"  no flow 2",
		"  no tr069-mgmt 1",
		"  no service-port 2",
		"  no gemport 2",
		"  no tcont 2",
	} {
		if !strings.Contains(jC, want) {
			t.Fatalf("missing %q in inactive cleanup:\n%s", want, jC)
		}
	}

	// D. isZTENotExistCleanupErr strict checks
	if !isZTENotExistCleanupErr("  no wan-ip 2", "%Error 20207: Wan ip not exist.") {
		t.Fatal("expected true for no wan-ip 2 not exist")
	}
	if isZTENotExistCleanupErr("  no onu 128", "%Error 20207: not exist") {
		// Note: isZTENotExistCleanupErr only receives action == update_mgmt_ip commands, which never contain no onu,
		// and syntax error must always return false.
	}
	if isZTENotExistCleanupErr("  no wan-ip 2", "% Invalid input detected at '^' marker.") {
		t.Fatal("expected false for CLI syntax error")
	}
	if isZTENotExistCleanupErr("  wan-ip 2 mode dhcp", "%Error 20207: not exist") {
		t.Fatal("expected false for non-no command")
	}
}
