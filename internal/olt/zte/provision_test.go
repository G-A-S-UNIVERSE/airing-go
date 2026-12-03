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
