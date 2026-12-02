package zte

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	"github.com/gosnmp/gosnmp"
)

type snmpPDU struct {
	OID   string
	Type  gosnmp.Asn1BER
	Value any
}

type snmpWalker interface {
	Walk(ctx context.Context, rootOID string) ([]snmpPDU, error)
}

type gosnmpWalker struct {
	host      string
	port      uint16
	community string
	timeout   time.Duration
}

func (w *gosnmpWalker) Walk(ctx context.Context, rootOID string) ([]snmpPDU, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := &gosnmp.GoSNMP{
		Target:         w.host,
		Port:           w.port,
		Community:      w.community,
		Version:        gosnmp.Version2c,
		Timeout:        w.timeout,
		Retries:        1,
		MaxOids:        gosnmp.MaxOids,
		MaxRepetitions: 20,
		Context:        ctx,
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("zte_c320 snmp connect %s:%d: %w", w.host, w.port, err)
	}
	defer func() { _ = g.Conn.Close() }()

	var out []snmpPDU
	err := g.BulkWalk(rootOID, func(pdu gosnmp.SnmpPDU) error {
		out = append(out, snmpPDU{
			OID:   NormalizeOID(pdu.Name),
			Type:  pdu.Type,
			Value: pdu.Value,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("zte_c320 snmp walk %s: %w", rootOID, err)
	}
	return out, nil
}

// singleflightGroup deduplicates concurrent telemetry walks sharing the same key.
type singleflightGroup struct {
	mu    sync.Mutex
	calls map[string]*sfCall
}

type sfCall struct {
	wg  sync.WaitGroup
	val any
	err error
}

func (g *singleflightGroup) Do(key string, fn func() (any, error)) (any, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*sfCall)
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := &sfCall{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		c.wg.Done()
	}()

	c.val, c.err = fn()
	return c.val, c.err
}

func (a *ZteC320Adapter) walker() snmpWalker {
	if a.snmpWalker != nil {
		return a.snmpWalker
	}
	if a.snmpCommunity == "" || a.host == "" {
		return nil
	}
	to := a.timeout
	if to <= 0 || to > 5*time.Second {
		to = 4 * time.Second
	}
	return &gosnmpWalker{
		host:      a.host,
		port:      uint16(a.snmpPort),
		community: a.snmpCommunity,
		timeout:   to,
	}
}

// GetCardsAndUplinks returns chassis card inventory (with temperatures when available)
// and physical uplink interfaces. Uses SNMP IF-MIB + ENTITY-MIB when configured,
// and enriches/falls back to read-only CLI `show card` + `show card-temperature`.
func (a *ZteC320Adapter) GetCardsAndUplinks(ctx context.Context) ([]olt.OLTCard, []olt.UplinkPort, error) {
	v, err := a.snmpSF.Do("cards_uplinks", func() (any, error) {
		return a.loadCardsAndUplinks(ctx)
	})
	if err != nil {
		return nil, nil, err
	}
	res := v.(cardsUplinksResult)
	return res.cards, res.uplinks, nil
}

type cardsUplinksResult struct {
	cards   []olt.OLTCard
	uplinks []olt.UplinkPort
}

func (a *ZteC320Adapter) loadCardsAndUplinks(ctx context.Context) (cardsUplinksResult, error) {
	var res cardsUplinksResult
	var cliErr error
	temps := map[int]int{}

	// Read-only CLI enrichment provides exact slot status, ports, SW version, and temperature.
	if a.host != "" && a.user != "" {
		outputs, err := a.execReadOnly(ctx, []string{"show card", "show card-temperature"})
		if err != nil {
			cliErr = err
		} else {
			temps = ParseCardTemperatureOutput(outputs["show card-temperature"])
			res.cards = ParseCardsDetailedOutput(outputs["show card"], temps)
		}
	}

	if w := a.walker(); w != nil {
		uplinks, err := a.walkUplinksSNMP(ctx, w)
		if err == nil {
			res.uplinks = uplinks
		} else if cliErr != nil && len(res.cards) == 0 {
			return res, err
		}
		if len(res.cards) == 0 {
			if snmpCards, err := a.walkCardsEntityMIB(ctx, w, temps); err == nil {
				res.cards = snmpCards
			}
		}
	} else if cliErr != nil && len(res.cards) == 0 {
		return res, cliErr
	}

	if res.cards == nil {
		res.cards = []olt.OLTCard{}
	}
	if res.uplinks == nil {
		res.uplinks = []olt.UplinkPort{}
	}
	return res, nil
}

func (a *ZteC320Adapter) walkUplinksSNMP(ctx context.Context, w snmpWalker) ([]olt.UplinkPort, error) {
	names, err := w.Walk(ctx, OIDIfName)
	if err != nil {
		return nil, err
	}
	uplinkMap := make(map[int]*olt.UplinkPort)
	var indices []int
	for _, p := range names {
		idx, ok := lastOIDInt(p.OID)
		if !ok {
			continue
		}
		name := pduString(p)
		low := strings.ToLower(name)
		if !strings.HasPrefix(low, "gei_") && !strings.HasPrefix(low, "xgei_") && !strings.HasPrefix(low, "smartgroup") {
			continue
		}
		uplinkMap[idx] = &olt.UplinkPort{IfIndex: idx, Name: name}
		indices = append(indices, idx)
	}
	if len(uplinkMap) == 0 {
		return []olt.UplinkPort{}, nil
	}
	sort.Ints(indices)

	walkFillInt := func(root string, apply func(u *olt.UplinkPort, val int64)) {
		pdus, err := w.Walk(ctx, root)
		if err != nil {
			return
		}
		for _, p := range pdus {
			if idx, ok := lastOIDInt(p.OID); ok {
				if u, exists := uplinkMap[idx]; exists {
					if v, ok := pduInt64(p); ok {
						apply(u, v)
					}
				}
			}
		}
	}
	walkFillInt(OIDIfAdminStatus, func(u *olt.UplinkPort, v int64) { u.AdminStatus = ifStatusText(v) })
	walkFillInt(OIDIfOperStatus, func(u *olt.UplinkPort, v int64) { u.OperStatus = ifStatusText(v) })
	walkFillInt(OIDIfHighSpeed, func(u *olt.UplinkPort, v int64) { u.SpeedMbps = int(v) })
	walkFillInt(OIDIfHCInOctets, func(u *olt.UplinkPort, v int64) {
		if v >= 0 {
			u.InOctets = uint64(v)
		}
	})
	walkFillInt(OIDIfHCOutOctets, func(u *olt.UplinkPort, v int64) {
		if v >= 0 {
			u.OutOctets = uint64(v)
		}
	})

	out := make([]olt.UplinkPort, 0, len(indices))
	for _, idx := range indices {
		out = append(out, *uplinkMap[idx])
	}
	return out, nil
}

func (a *ZteC320Adapter) walkCardsEntityMIB(ctx context.Context, w snmpWalker, temps map[int]int) ([]olt.OLTCard, error) {
	classes, err := w.Walk(ctx, OIDEntPhysicalClass)
	if err != nil {
		return nil, err
	}
	descrs, _ := w.Walk(ctx, OIDEntPhysicalDescr)
	descrByIdx := make(map[int]string, len(descrs))
	for _, p := range descrs {
		if idx, ok := lastOIDInt(p.OID); ok {
			descrByIdx[idx] = pduString(p)
		}
	}
	var out []olt.OLTCard
	slot := 0
	for _, p := range classes {
		cls, ok := pduInt64(p)
		if !ok || cls != 3 { // 3 = module
			continue
		}
		idx, _ := lastOIDInt(p.OID)
		descr := descrByIdx[idx]
		if descr == "" {
			continue
		}
		slot++
		card := olt.OLTCard{
			Rack:        1,
			Shelf:       1,
			Slot:        slot,
			CfgType:     descr,
			RealType:    descr,
			Status:      "INSERVICE",
			Role:        inferCardRole(descr),
			TempCelsius: temps[slot],
		}
		out = append(out, card)
	}
	return out, nil
}

// ListPONONUsSNMP fetches all ONUs on a single GPON port via SNMP (V2.1.0 with V1.2.5 fallback).
func (a *ZteC320Adapter) ListPONONUsSNMP(ctx context.Context, slot, pon int) ([]olt.ONUStatus, error) {
	w := a.walker()
	if w == nil {
		return nil, fmt.Errorf("zte_c320: SNMP community not configured")
	}
	key := fmt.Sprintf("pon:%s:%d:%d", a.firmwareProfile, slot, pon)
	v, err := a.snmpSF.Do(key, func() (any, error) {
		if a.firmwareProfile == FirmwareProfileV125 {
			return a.listPONONUsV125(ctx, w, slot, pon)
		}
		return a.listPONONUsV21(ctx, w, slot, pon)
	})
	if err != nil {
		return nil, err
	}
	return v.([]olt.ONUStatus), nil
}

func (a *ZteC320Adapter) listPONONUsV21(ctx context.Context, w snmpWalker, slot, pon int) ([]olt.ONUStatus, error) {
	idSuffix, err := ONUIDSuffix(slot, pon)
	if err != nil {
		return nil, err
	}
	typeSuffix, err := ONUTypeSuffix(slot, pon)
	if err != nil {
		return nil, err
	}
	idSufStr := "." + strconv.FormatUint(uint64(idSuffix), 10)
	tpSufStr := "." + strconv.FormatUint(uint64(typeSuffix), 10)

	onus := make(map[int]*olt.ONUStatus)
	getOrCreate := func(id int) *olt.ONUStatus {
		o, ok := onus[id]
		if !ok {
			o = &olt.ONUStatus{
				ONUID:  fmt.Sprintf("1/%d/%d:%d", slot, pon, id),
				Status: "unknown",
			}
			onus[id] = o
		}
		return o
	}

	walkIDPrefix := func(prefix string, apply func(o *olt.ONUStatus, p snmpPDU)) error {
		pdus, err := w.Walk(ctx, prefix+idSufStr)
		if err != nil {
			return err
		}
		for _, p := range pdus {
			id, ok := lastOIDInt(p.OID)
			if !ok || id < 1 || id > MaxONUPerPON {
				continue
			}
			apply(getOrCreate(id), p)
		}
		return nil
	}

	// Required walk: Status determines which ONU indices are configured.
	if err := walkIDPrefix(OIDPrefixONUStatus, func(o *olt.ONUStatus, p snmpPDU) {
		if code, ok := pduInt64(p); ok {
			o.Status = DecodeStatusV21(int(code))
		}
	}); err != nil {
		return nil, err
	}

	_ = walkIDPrefix(OIDPrefixONUName, func(o *olt.ONUStatus, p snmpPDU) { o.Name = pduString(p) })
	_ = walkIDPrefix(OIDPrefixONUDesc, func(o *olt.ONUStatus, p snmpPDU) { o.Description = pduString(p) })
	_ = walkIDPrefix(OIDPrefixONUSN, func(o *olt.ONUStatus, p snmpPDU) { o.SerialNumber = pduSN(p) })
	_ = walkIDPrefix(OIDPrefixONULastOnline, func(o *olt.ONUStatus, p snmpPDU) { o.LastOnline = pduString(p) })
	_ = walkIDPrefix(OIDPrefixONULastOffline, func(o *olt.ONUStatus, p snmpPDU) { o.LastOffline = pduString(p) })
	_ = walkIDPrefix(OIDPrefixONUOfflineReason, func(o *olt.ONUStatus, p snmpPDU) {
		if code, ok := pduInt64(p); ok {
			o.OfflineReason = DecodeOfflineReason(int(code))
		}
	})
	_ = walkIDPrefix(OIDPrefixONUDistance, func(o *olt.ONUStatus, p snmpPDU) {
		if d, ok := pduInt64(p); ok && d >= 0 {
			o.DistanceM = int(d)
		}
	})
	_ = walkIDPrefix(OIDPrefixONURxPower, func(o *olt.ONUStatus, p snmpPDU) {
		if raw, ok := pduInt64(p); ok {
			if rx, valid := ConvertRxPowerV21(int(raw)); valid {
				o.RxPower = rx
			}
		}
	})

	// Type-space walks (BaseOID2). TxPower & IPAddress end in .{onuID}.1
	if pdus, err := w.Walk(ctx, OIDPrefixONUType+tpSufStr); err == nil {
		for _, p := range pdus {
			if id, ok := lastOIDInt(p.OID); ok && id >= 1 && id <= MaxONUPerPON {
				if o, exists := onus[id]; exists {
					o.ONUType = pduString(p)
				}
			}
		}
	}
	if pdus, err := w.Walk(ctx, OIDPrefixONUTxPower+tpSufStr); err == nil {
		for _, p := range pdus {
			if id, ok := nthFromEndOIDInt(p.OID, 2); ok && id >= 1 && id <= MaxONUPerPON {
				if o, exists := onus[id]; exists {
					if raw, ok := pduInt64(p); ok {
						if tx, valid := ConvertTxPowerV21(int(raw)); valid {
							o.TxPower = tx
						}
					}
				}
			}
		}
	}
	if pdus, err := w.Walk(ctx, OIDPrefixONUIPAddr+tpSufStr); err == nil {
		for _, p := range pdus {
			if id, ok := nthFromEndOIDInt(p.OID, 2); ok && id >= 1 && id <= MaxONUPerPON {
				if o, exists := onus[id]; exists {
					o.IPAddress = pduIPAddress(p)
				}
			}
		}
	}

	return sortONUMap(onus), nil
}

func (a *ZteC320Adapter) listPONONUsV125(ctx context.Context, w snmpWalker, slot, pon int) ([]olt.ONUStatus, error) {
	typeSuffix, err := ONUTypeSuffix(slot, pon)
	if err != nil {
		return nil, err
	}
	tpSufStr := "." + strconv.FormatUint(uint64(typeSuffix), 10)
	pdus, err := w.Walk(ctx, OIDPrefixV125ONUName+tpSufStr)
	if err != nil {
		return nil, err
	}
	onus := make(map[int]*olt.ONUStatus)
	for _, p := range pdus {
		id, ok := lastOIDInt(p.OID)
		if !ok || id < 1 || id > MaxONUPerPON {
			continue
		}
		onus[id] = &olt.ONUStatus{
			ONUID:  fmt.Sprintf("1/%d/%d:%d", slot, pon, id),
			Name:   pduString(p),
			Status: "unknown",
		}
	}
	if rxPdus, err := w.Walk(ctx, OIDPrefixV125ONURxPower+tpSufStr); err == nil {
		for _, p := range rxPdus {
			if id, ok := nthFromEndOIDInt(p.OID, 2); ok && id >= 1 && id <= MaxONUPerPON {
				if o, exists := onus[id]; exists {
					if raw, ok := pduInt64(p); ok {
						if rx, valid := ConvertRxPowerV21(int(raw)); valid {
							o.RxPower = rx
							o.Status = "online"
						}
					}
				}
			}
		}
	}
	return sortONUMap(onus), nil
}

// FindEmptyONUIDs returns unused ONU indices (1..128) on the requested PON port.
// Uses SNMP when configured; otherwise falls back to CLI `show gpon onu state gpon-olt_1/<slot>/<pon>`.
func (a *ZteC320Adapter) FindEmptyONUIDs(ctx context.Context, slot, pon int) ([]int, error) {
	if _, err := ONUIDSuffix(slot, pon); err != nil {
		return nil, err
	}
	used := make(map[int]bool)
	if w := a.walker(); w != nil {
		onus, err := a.ListPONONUsSNMP(ctx, slot, pon)
		if err != nil {
			return nil, err
		}
		for _, o := range onus {
			if _, idx, err := splitONUID(o.ONUID); err == nil {
				if n, nerr := strconv.Atoi(idx); nerr == nil {
					used[n] = true
				}
			}
		}
	} else {
		cmd := fmt.Sprintf("show gpon onu state gpon-olt_1/%d/%d", slot, pon)
		outputs, err := a.execReadOnly(ctx, []string{cmd})
		if err != nil {
			return nil, err
		}
		for _, o := range ParseONUStateOutput(outputs[cmd]) {
			if _, idx, err := splitONUID(o.ONUID); err == nil {
				if n, nerr := strconv.Atoi(idx); nerr == nil {
					used[n] = true
				}
			}
		}
	}
	empty := make([]int, 0, MaxONUPerPON)
	for i := 1; i <= MaxONUPerPON; i++ {
		if !used[i] {
			empty = append(empty, i)
		}
	}
	return empty, nil
}

func sortONUMap(m map[int]*olt.ONUStatus) []olt.ONUStatus {
	ids := make([]int, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := make([]olt.ONUStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, *m[id])
	}
	return out
}

func lastOIDInt(oid string) (int, bool) {
	return nthFromEndOIDInt(oid, 1)
}

func nthFromEndOIDInt(oid string, n int) (int, bool) {
	parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
	if len(parts) < n || n < 1 {
		return 0, false
	}
	v, err := strconv.Atoi(parts[len(parts)-n])
	if err != nil {
		return 0, false
	}
	return v, true
}

func pduString(p snmpPDU) string {
	switch v := p.Value.(type) {
	case []byte:
		return strings.TrimSpace(strings.TrimRight(string(v), "\x00"))
	case string:
		return strings.TrimSpace(v)
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func pduSN(p snmpPDU) string {
	switch v := p.Value.(type) {
	case []byte:
		return DecodeSNBytes(v)
	case string:
		return DecodeSNBytes([]byte(v))
	default:
		return ""
	}
}

func pduIPAddress(p snmpPDU) string {
	switch v := p.Value.(type) {
	case string:
		return strings.TrimSpace(v)
	case []byte:
		if len(v) == 4 {
			return net.IP(v).String()
		}
		return strings.TrimSpace(string(v))
	default:
		return ""
	}
}

func pduInt64(p snmpPDU) (int64, bool) {
	switch v := p.Value.(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		if v > (1<<63 - 1) {
			return 0, false
		}
		return int64(v), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func ifStatusText(v int64) string {
	switch v {
	case 1:
		return "up"
	case 2:
		return "down"
	case 3:
		return "testing"
	default:
		return "unknown"
	}
}
