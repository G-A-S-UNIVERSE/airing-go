package zte

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	"github.com/gosnmp/gosnmp"
)

// TrapListenerConfig configures the UDP SNMPv2c trap receiver and async webhook forwarder.
type TrapListenerConfig struct {
	ListenAddr   string
	Community    string // optional filter; empty accepts any v2c trap
	WebhookURL   string
	WebhookToken string
	HostToOLTKey map[string]string // maps OLT source IP -> olt_key
	Logger       *slog.Logger
}

// TrapListener receives ZTE C320 SNMPv2c traps over UDP and forwards normalized events.
type TrapListener struct {
	cfg        TrapListenerConfig
	logger     *slog.Logger
	httpClient *http.Client
	queue      chan *olt.TrapEvent
	listener   *gosnmp.TrapListener

	mu      sync.Mutex
	started bool
	wg      sync.WaitGroup
}

// NewTrapListener constructs a TrapListener.
func NewTrapListener(cfg TrapListenerConfig) *TrapListener {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":1162"
	}
	tl := &TrapListener{
		cfg:        cfg,
		logger:     logger,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		queue:      make(chan *olt.TrapEvent, 256),
	}
	return tl
}

// Start opens the UDP listener and starts async forwarding until ctx is canceled.
func (t *TrapListener) Start(ctx context.Context) error {
	t.mu.Lock()
	if t.started {
		t.mu.Unlock()
		return nil
	}
	t.started = true
	gl := gosnmp.NewTrapListener()
	gl.OnNewTrap = t.handleTrap
	params := gosnmp.Default
	if t.cfg.Community != "" {
		params.Community = t.cfg.Community
	}
	gl.Params = params
	t.listener = gl
	t.mu.Unlock()

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.forwardLoop(ctx)
	}()

	errCh := make(chan error, 1)
	go func() {
		err := gl.Listen(t.cfg.ListenAddr)
		if err != nil {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-gl.Listening():
		t.logger.Info("zte snmp trap listener active", "addr", t.cfg.ListenAddr)
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		gl.Close()
		return nil
	}

	<-ctx.Done()
	gl.Close()
	t.wg.Wait()
	return nil
}

func (t *TrapListener) handleTrap(packet *gosnmp.SnmpPacket, addr *net.UDPAddr) {
	if t.cfg.Community != "" && packet.Community != t.cfg.Community {
		return
	}
	srcIP := ""
	if addr != nil {
		srcIP = addr.IP.String()
	}
	ev := ParseTrapPacket(packet, srcIP, t.cfg.HostToOLTKey)
	if ev == nil {
		return
	}
	select {
	case t.queue <- ev:
	default:
		t.logger.Warn("zte snmp trap queue full, dropping event", "olt_key", ev.OLTKey, "sn", ev.SN)
	}
}

func (t *TrapListener) forwardLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-t.queue:
			if t.cfg.WebhookURL == "" {
				continue
			}
			t.postEvent(ctx, ev)
		}
	}
}

func (t *TrapListener) postEvent(ctx context.Context, ev *olt.TrapEvent) {
	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if t.cfg.WebhookToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.cfg.WebhookToken)
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		t.logger.Warn("zte snmp trap webhook failed", "error", err, "olt_key", ev.OLTKey)
		return
	}
	_ = resp.Body.Close()
}

// ParseTrapPacket normalizes a ZTE C320 SNMPv2c trap PDU into an olt.TrapEvent.
// Returns nil if the trap does not match ONU Offline/Online trap OIDs.
func ParseTrapPacket(packet *gosnmp.SnmpPacket, sourceIP string, hostMap map[string]string) *olt.TrapEvent {
	if packet == nil || len(packet.Variables) == 0 {
		return nil
	}
	ev := &olt.TrapEvent{
		SourceIP:   sourceIP,
		OLTKey:     hostMap[sourceIP],
		EventType:  "unknown",
		ReceivedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if ev.OLTKey == "" && sourceIP != "" {
		ev.OLTKey = sourceIP
	}

	rawVars := make(map[string]any, len(packet.Variables))
	for _, v := range packet.Variables {
		oid := NormalizeOID(v.Name)
		p := snmpPDU{OID: oid, Type: v.Type, Value: v.Value}

		if oid == OIDSnmpTrapOID {
			if trapOID, ok := v.Value.(string); ok {
				ev.TrapOID = NormalizeOID(trapOID)
				switch ev.TrapOID {
				case OIDTrapOnuOffline:
					ev.EventType = "onu_offline"
					if ev.Status == "" {
						ev.Status = "offline"
					}
				case OIDTrapOnuOnline:
					ev.EventType = "onu_online"
					if ev.Status == "" {
						ev.Status = "online"
					}
				}
			}
			rawVars[oid] = ev.TrapOID
			continue
		}

		// Extract slot/pon/onu_id from suffix if matching BaseOID1 ONU-ID space.
		if ev.ONUID == "" && strings.HasPrefix(oid, BaseOID1+".") {
			if id, ok1 := lastOIDInt(oid); ok1 {
				if sufInt, ok2 := nthFromEndOIDInt(oid, 2); ok2 && sufInt > 0 {
					if slot, pon, ok3 := DecodeONUIDSuffix(uint32(sufInt)); ok3 {
						ev.ONUID = fmt.Sprintf("1/%d/%d:%d", slot, pon, id)
					}
				}
			}
		}

		switch {
		case strings.HasPrefix(oid, BaseOID1+".500.10.2.3.3.1.1."):
			ev.ONUType = pduString(p)
			rawVars["onu_type"] = ev.ONUType
		case strings.HasPrefix(oid, OIDPrefixONUName+"."):
			ev.Name = pduString(p)
			rawVars["name"] = ev.Name
		case strings.HasPrefix(oid, OIDPrefixONUDesc+"."):
			ev.Description = pduString(p)
			rawVars["description"] = ev.Description
		case strings.HasPrefix(oid, OIDPrefixONUSN+"."):
			ev.SN = pduSN(p)
			rawVars["sn"] = ev.SN
		case strings.HasPrefix(oid, OIDPrefixONUStatus+"."):
			if code, ok := pduInt64(p); ok {
				ev.Status = DecodeStatusV21(int(code))
				rawVars["status"] = ev.Status
			}
		case strings.HasPrefix(oid, OIDPrefixONUOfflineReason+"."):
			if code, ok := pduInt64(p); ok {
				ev.OfflineReason = DecodeOfflineReason(int(code))
				rawVars["offline_reason"] = ev.OfflineReason
			}
		default:
			rawVars[oid] = pduString(p)
		}
	}

	if ev.TrapOID != OIDTrapOnuOffline && ev.TrapOID != OIDTrapOnuOnline {
		return nil
	}
	if b, err := json.Marshal(rawVars); err == nil {
		ev.RawJSON = string(b)
	}
	return ev
}
