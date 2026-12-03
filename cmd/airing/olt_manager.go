package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt/zte"
)

const oltCacheTTL = 60 * time.Second

// ConfiguredOLT describes a managed OLT loaded from AIRING_OLTS_JSON.
type ConfiguredOLT struct {
	Key             string `json:"key"`
	Name            string `json:"name"`
	Vendor          string `json:"vendor"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	TimeoutSec      int    `json:"timeout_sec"`
	SNMPCommunity   string `json:"snmp_community,omitempty"`
	SNMPPort        int    `json:"snmp_port,omitempty"`
	FirmwareProfile string `json:"firmware_profile,omitempty"`
}

type cachedSummary struct {
	data      *olt.OLTSummary
	expiresAt time.Time
}

type cachedONUs struct {
	data      []olt.ONUStatus
	expiresAt time.Time
}

type cachedCardsUplinks struct {
	cards     []olt.OLTCard
	uplinks   []olt.UplinkPort
	expiresAt time.Time
}

type cachedProfiles struct {
	data      *olt.OLTProfiles
	expiresAt time.Time
}

type cachedMgmtScan struct {
	data      *olt.MgmtIPScanResult
	expiresAt time.Time
}

// OLTManager caches read-only telemetry and dispatches policy-gated OLT commands.
type OLTManager struct {
	mu                      sync.RWMutex
	writeEnabled            bool
	destructiveWriteEnabled bool
	units                   map[string]ConfiguredOLT
	order                   []string
	adapters                map[string]olt.BaseOLTAdapter
	sumCache                map[string]cachedSummary
	onuCache                map[string]cachedONUs
	cardsCache              map[string]cachedCardsUplinks
	profilesCache           map[string]cachedProfiles
	mgmtScanCache           map[string]cachedMgmtScan
}

// NewOLTManager parses AIRING_OLTS_JSON in strict read-only mode; empty string yields an empty manager.
func NewOLTManager(rawJSON string) (*OLTManager, error) {
	return NewOLTManagerWithOptions(rawJSON, false, false)
}

// NewOLTManagerWithOptions parses AIRING_OLTS_JSON with explicit Phase 2B write policy flags.
func NewOLTManagerWithOptions(rawJSON string, writeEnabled, destructiveWriteEnabled bool) (*OLTManager, error) {
	mgr := &OLTManager{
		writeEnabled:            writeEnabled,
		destructiveWriteEnabled: destructiveWriteEnabled,
		units:                   make(map[string]ConfiguredOLT),
		adapters:                make(map[string]olt.BaseOLTAdapter),
		sumCache:                make(map[string]cachedSummary),
		onuCache:                make(map[string]cachedONUs),
		cardsCache:              make(map[string]cachedCardsUplinks),
		profilesCache:           make(map[string]cachedProfiles),
		mgmtScanCache:           make(map[string]cachedMgmtScan),
	}
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return mgr, nil
	}

	var list []ConfiguredOLT
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return nil, fmt.Errorf("parse AIRING_OLTS_JSON: %w", err)
	}
	for _, cfg := range list {
		key := strings.TrimSpace(cfg.Key)
		if key == "" {
			continue
		}
		cfg.Key = key
		if cfg.Name == "" {
			cfg.Name = key
		}
		if cfg.Vendor == "" {
			cfg.Vendor = "zte_c320"
		}
		if cfg.Port <= 0 {
			cfg.Port = 23
		}
		if cfg.TimeoutSec <= 0 {
			cfg.TimeoutSec = 15
		}
		adapter, err := buildAdapterForConfig(cfg, writeEnabled, destructiveWriteEnabled)
		if err != nil {
			return nil, fmt.Errorf("olt %q: %w", key, err)
		}
		mgr.units[key] = cfg
		mgr.order = append(mgr.order, key)
		mgr.adapters[key] = adapter
	}
	return mgr, nil
}

func buildAdapterForConfig(cfg ConfiguredOLT, writeEnabled, destructiveWriteEnabled bool) (olt.BaseOLTAdapter, error) {
	switch cfg.Vendor {
	case "zte_c320":
		return zte.New(zte.Config{
			Host:                    cfg.Host,
			Port:                    cfg.Port,
			Username:                cfg.Username,
			Password:                cfg.Password,
			Timeout:                 time.Duration(cfg.TimeoutSec) * time.Second,
			SNMPCommunity:           cfg.SNMPCommunity,
			SNMPPort:                cfg.SNMPPort,
			FirmwareProfile:         cfg.FirmwareProfile,
			WriteEnabled:            writeEnabled,
			DestructiveWriteEnabled: destructiveWriteEnabled,
		}), nil
	default:
		return olt.New(cfg.Vendor)
	}
}

// HostMap returns host IP -> olt_key mappings for SNMP trap correlation.
func (m *OLTManager) HostMap() map[string]string {
	out := make(map[string]string)
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, k := range m.order {
		u := m.units[k]
		if h := strings.TrimSpace(u.Host); h != "" {
			out[h] = u.Key
		}
	}
	return out
}

func (m *OLTManager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.order)
}

func (m *OLTManager) ListSummaries() []oltSummary {
	out := make([]oltSummary, 0)
	if m != nil {
		m.mu.RLock()
		for _, k := range m.order {
			u := m.units[k]
			out = append(out, oltSummary{
				Key:        u.Key,
				Name:       u.Name,
				Vendor:     u.Vendor,
				Connected:  true,
				Configured: true,
				ReadOnly:   !m.writeEnabled,
			})
		}
		m.mu.RUnlock()
	}
	keys := olt.Keys()
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, oltSummary{Key: k, Vendor: k, Connected: false, Configured: false, ReadOnly: true})
	}
	return out
}

func (m *OLTManager) Capabilities(key string) (map[string]any, int, error) {
	cfg, _, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	acsURL := strings.TrimSpace(os.Getenv("OLT_ACS_URL"))
	acsUser := strings.TrimSpace(os.Getenv("OLT_ACS_USER"))
	acsPass := strings.TrimSpace(os.Getenv("OLT_ACS_PASS"))
	acsConfigured := acsURL != "" && acsUser != "" && acsPass != ""
	return map[string]any{
		"olt_key":                   key,
		"vendor":                    cfg.Vendor,
		"write_enabled":             m.writeEnabled,
		"destructive_write_enabled": m.destructiveWriteEnabled,
		"acs_default_configured":    acsConfigured,
		"acs_default_url":           acsURL,
		"acs_default_user":          acsUser,
		"actions": []string{
			"authorize_bridge",
			"authorize_pppoe",
			"authorize_trunk",
			"replace_sn",
			"update_service",
			"update_mgmt_ip",
			"port_state",
			"onu_admin",
			"reboot",
			"save_flash",
			"unprovision",
			"factory_reset",
		},
	}, http.StatusOK, nil
}

func (m *OLTManager) getAdapter(key string) (ConfiguredOLT, olt.BaseOLTAdapter, bool) {
	if m == nil {
		return ConfiguredOLT{}, nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg, ok1 := m.units[key]
	ad, ok2 := m.adapters[key]
	return cfg, ad, ok1 && ok2
}

func (m *OLTManager) Summary(ctx context.Context, key string, forceRefresh bool) (*olt.OLTSummary, int, error) {
	cfg, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	if !forceRefresh {
		m.mu.RLock()
		c, hit := m.sumCache[key]
		m.mu.RUnlock()
		if hit && time.Now().Before(c.expiresAt) && c.data != nil {
			return c.data, http.StatusOK, nil
		}
	}

	sp, ok := ad.(olt.SummaryProvider)
	var sum *olt.OLTSummary
	var err error
	if ok {
		sum, err = sp.GetSummary(ctx)
	} else {
		onus, lerr := ad.ListONUs(ctx)
		err = lerr
		if err == nil {
			sum = &olt.OLTSummary{
				Vendor:    cfg.Vendor,
				TotalONUs: len(onus),
				ReadOnly:  true,
				PolledAt:  time.Now().UTC().Format(time.RFC3339),
			}
		}
	}
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	sum.Key = cfg.Key
	if cfg.Name != "" {
		sum.Name = cfg.Name
	}
	sum.ReadOnly = true

	m.mu.Lock()
	m.sumCache[key] = cachedSummary{data: sum, expiresAt: time.Now().Add(oltCacheTTL)}
	m.mu.Unlock()
	return sum, http.StatusOK, nil
}

func (m *OLTManager) ListONUs(ctx context.Context, key, statusFilter string, forceRefresh bool) ([]olt.ONUStatus, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	var onus []olt.ONUStatus
	var fromCache bool
	if !forceRefresh {
		m.mu.RLock()
		c, hit := m.onuCache[key]
		m.mu.RUnlock()
		if hit && time.Now().Before(c.expiresAt) {
			onus = c.data
			fromCache = true
		}
	}
	if !fromCache {
		var err error
		onus, err = ad.ListONUs(ctx)
		if err != nil {
			return nil, http.StatusBadGateway, err
		}
		m.mu.Lock()
		m.onuCache[key] = cachedONUs{data: onus, expiresAt: time.Now().Add(oltCacheTTL)}
		m.mu.Unlock()
	}

	f := strings.ToLower(strings.TrimSpace(statusFilter))
	if f == "" || f == "all" {
		return onus, http.StatusOK, nil
	}
	filtered := make([]olt.ONUStatus, 0, len(onus))
	for _, o := range onus {
		if f == "problem" {
			if o.Status != "online" {
				filtered = append(filtered, o)
			}
		} else if strings.EqualFold(o.Status, f) {
			filtered = append(filtered, o)
		}
	}
	return filtered, http.StatusOK, nil
}

func (m *OLTManager) GetONU(ctx context.Context, key, onuID string) (*olt.ONUStatus, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	st, err := ad.GetONU(ctx, onuID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return st, http.StatusOK, nil
}

// ListUnconfiguredONUs queries unconfigured/unauthorized ONUs live (uncached) from the target OLT.
func (m *OLTManager) ListUnconfiguredONUs(ctx context.Context, key string) ([]olt.UnconfiguredONU, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	up, ok := ad.(olt.UnconfiguredProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support unconfigured ONU discovery", key)
	}
	list, err := up.ListUnconfiguredONUs(ctx)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return list, http.StatusOK, nil
}

// GetONUMAC queries the read-only MAC table for a single ONU (uncached, live).
func (m *OLTManager) GetONUMAC(ctx context.Context, key, onuID string) (*olt.ONUMACReport, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	mp, ok := ad.(olt.MACProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support MAC inspection", key)
	}
	rep, err := mp.GetONUMAC(ctx, onuID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return rep, http.StatusOK, nil
}

// GetONUDetail mengambil snapshot lengkap satu ONU (state, detail-info, MAC, rx power)
// secara live dan read-only (uncached).
func (m *OLTManager) GetONUDetail(ctx context.Context, key, onuID string) (*olt.ONUDetail, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	dp, ok := ad.(olt.ONUDetailProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support ONU detail snapshot", key)
	}
	det, err := dp.GetONUDetail(ctx, onuID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if det != nil {
		det.ReadOnly = true
	}
	return det, http.StatusOK, nil
}

// GetConfigSnapshot mengambil potret read-only running-config OLT secara live.
func (m *OLTManager) GetConfigSnapshot(ctx context.Context, key string) (*olt.ConfigSnapshot, int, error) {
	cfg, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	sp, ok := ad.(olt.ConfigSnapshotProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support config snapshot", key)
	}
	snap, err := sp.GetConfigSnapshot(ctx)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if snap != nil {
		snap.Key = cfg.Key
		snap.ReadOnly = true
	}
	return snap, http.StatusOK, nil
}

func (m *OLTManager) RebootONU(ctx context.Context, key, onuID string) (int, error) {
	if _, ad, ok := m.getAdapter(key); ok {
		if err := ad.RebootONU(ctx, onuID); err != nil {
			return http.StatusBadGateway, err
		}
		return http.StatusOK, nil
	}
	ad, err := olt.New(key)
	if err != nil {
		return http.StatusNotFound, err
	}
	if err := ad.RebootONU(ctx, onuID); err != nil {
		return http.StatusBadGateway, err
	}
	return http.StatusOK, nil
}

func (m *OLTManager) getCardsAndUplinks(ctx context.Context, key string, forceRefresh bool) ([]olt.OLTCard, []olt.UplinkPort, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	if !forceRefresh {
		m.mu.RLock()
		c, hit := m.cardsCache[key]
		m.mu.RUnlock()
		if hit && time.Now().Before(c.expiresAt) {
			return c.cards, c.uplinks, http.StatusOK, nil
		}
	}
	sp, ok := ad.(olt.SNMPTelemetryProvider)
	if !ok {
		return nil, nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support card/uplink telemetry", key)
	}
	cards, uplinks, err := sp.GetCardsAndUplinks(ctx)
	if err != nil {
		return nil, nil, http.StatusBadGateway, err
	}
	m.mu.Lock()
	if m.cardsCache == nil {
		m.cardsCache = make(map[string]cachedCardsUplinks)
	}
	m.cardsCache[key] = cachedCardsUplinks{cards: cards, uplinks: uplinks, expiresAt: time.Now().Add(oltCacheTTL)}
	m.mu.Unlock()
	return cards, uplinks, http.StatusOK, nil
}

func (m *OLTManager) GetCards(ctx context.Context, key string, forceRefresh bool) ([]olt.OLTCard, int, error) {
	cards, _, status, err := m.getCardsAndUplinks(ctx, key, forceRefresh)
	return cards, status, err
}

func (m *OLTManager) GetUplinks(ctx context.Context, key string, forceRefresh bool) ([]olt.UplinkPort, int, error) {
	_, uplinks, status, err := m.getCardsAndUplinks(ctx, key, forceRefresh)
	return uplinks, status, err
}

func (m *OLTManager) GetProfiles(ctx context.Context, key string, forceRefresh bool) (*olt.OLTProfiles, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	if !forceRefresh {
		m.mu.RLock()
		c, hit := m.profilesCache[key]
		m.mu.RUnlock()
		if hit && time.Now().Before(c.expiresAt) && c.data != nil {
			return c.data, http.StatusOK, nil
		}
	}
	pp, ok := ad.(olt.ProfileDiscoveryProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support profile discovery", key)
	}
	profs, err := pp.ListProfiles(ctx)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	m.mu.Lock()
	if m.profilesCache == nil {
		m.profilesCache = make(map[string]cachedProfiles)
	}
	m.profilesCache[key] = cachedProfiles{data: profs, expiresAt: time.Now().Add(oltCacheTTL)}
	m.mu.Unlock()
	return profs, http.StatusOK, nil
}

func (m *OLTManager) ListPONONUs(ctx context.Context, key string, slot, pon int) ([]olt.ONUStatus, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	sp, ok := ad.(olt.SNMPTelemetryProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support per-PON SNMP polling", key)
	}
	onus, err := sp.ListPONONUsSNMP(ctx, slot, pon)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return onus, http.StatusOK, nil
}

func (m *OLTManager) FindEmptyONUIDs(ctx context.Context, key string, slot, pon int) ([]int, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	sp, ok := ad.(olt.SNMPTelemetryProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support empty ONU ID discovery", key)
	}
	ids, err := sp.FindEmptyONUIDs(ctx, slot, pon)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return ids, http.StatusOK, nil
}

func (m *OLTManager) GetRemoteONU(ctx context.Context, key, onuID string) (*olt.RemoteONUInfo, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	rp, ok := ad.(olt.RemoteONUDiagProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support remote-onu diagnostics", key)
	}
	info, err := rp.GetRemoteONUInfo(ctx, onuID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	return info, http.StatusOK, nil
}

func (m *OLTManager) getMgmtScanCached(ctx context.Context, key string, forceRefresh bool) (ConfiguredOLT, *olt.MgmtIPScanResult, int, error) {
	cfg, ad, ok := m.getAdapter(key)
	if !ok {
		return ConfiguredOLT{}, nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	if !forceRefresh {
		m.mu.RLock()
		c, hit := m.mgmtScanCache[key]
		m.mu.RUnlock()
		if hit && time.Now().Before(c.expiresAt) && c.data != nil {
			return cfg, c.data, http.StatusOK, nil
		}
	}
	mp, ok := ad.(olt.MgmtIPInventoryProvider)
	if !ok {
		return ConfiguredOLT{}, nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support management IP inventory scanning", key)
	}
	scan, err := mp.ScanMgmtIPs(ctx)
	if err != nil {
		return ConfiguredOLT{}, nil, http.StatusBadGateway, err
	}
	if scan != nil {
		scan.Key = cfg.Key
		scan.ReadOnly = true
		m.mu.Lock()
		if m.mgmtScanCache == nil {
			m.mgmtScanCache = make(map[string]cachedMgmtScan)
		}
		m.mgmtScanCache[key] = cachedMgmtScan{data: scan, expiresAt: time.Now().Add(oltCacheTTL)}
		m.mu.Unlock()
	}
	return cfg, scan, http.StatusOK, nil
}

// ScanVLANsAndMgmt returns cached or freshly scanned VLANs, uplink tag states, ONU counts, and per-ONU Mgmt status.
func (m *OLTManager) ScanVLANsAndMgmt(ctx context.Context, key string, forceRefresh bool) (*olt.MgmtIPScanResult, int, error) {
	cfg, scan, status, err := m.getMgmtScanCached(ctx, key, forceRefresh)
	if err != nil {
		return nil, status, err
	}
	if scan == nil {
		scan = &olt.MgmtIPScanResult{Key: cfg.Key, ReadOnly: true}
	}
	return scan, http.StatusOK, nil
}

// SuggestMgmtIPs scans full running-config (cached 60s unless forceRefresh) and suggests free management IPs.
func (m *OLTManager) SuggestMgmtIPs(ctx context.Context, key, cidr, gateway, startIP, endIP string, forceRefresh bool) (*olt.MgmtIPSuggestion, int, error) {
	cfg, scan, status, err := m.getMgmtScanCached(ctx, key, forceRefresh)
	if err != nil {
		return nil, status, err
	}
	sug, err := zte.SuggestFreeMgmtIPs(scan, cidr, gateway, startIP, endIP, 64)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	sug.Key = cfg.Key
	sug.ReadOnly = true
	return sug, http.StatusOK, nil
}

func (m *OLTManager) PreviewProvision(ctx context.Context, key string, req olt.ProvisionRequest) (*olt.ProvisionPreview, int, error) {
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	pp, ok := ad.(olt.ProvisionPreviewProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support provision preview", key)
	}
	prev, err := pp.PreviewProvision(ctx, req)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	return prev, http.StatusOK, nil
}

// ApplyProvision executes a gated Phase 2B write after checking write policy,
// confirm_token binding, and pre-write backup.
func (m *OLTManager) ApplyProvision(ctx context.Context, key string, req olt.ProvisionRequest, confirmToken string) (*olt.ProvisionResult, int, error) {
	if m == nil || !m.writeEnabled {
		return nil, http.StatusForbidden, zte.ErrReadOnlyMode
	}
	_, ad, ok := m.getAdapter(key)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("olt %q not configured", key)
	}
	pp, ok := ad.(olt.ProvisioningProvider)
	if !ok {
		return nil, http.StatusNotImplemented, fmt.Errorf("olt %q does not support gated provisioning writes", key)
	}
	res, err := pp.ApplyProvision(ctx, req, confirmToken)
	if err != nil {
		switch {
		case errors.Is(err, zte.ErrReadOnlyMode), errors.Is(err, zte.ErrDestructiveWriteDisabled):
			return res, http.StatusForbidden, err
		case errors.Is(err, zte.ErrInvalidConfirmToken):
			return res, http.StatusBadRequest, err
		case errors.Is(err, zte.ErrPreWriteBackupFailed):
			return res, http.StatusBadGateway, err
		case strings.Contains(err.Error(), "invalid ") || strings.Contains(err.Error(), "unsupported ") || strings.Contains(err.Error(), "confirm_sn"):
			return res, http.StatusBadRequest, err
		default:
			return res, http.StatusBadGateway, err
		}
	}
	m.mu.Lock()
	delete(m.sumCache, key)
	delete(m.onuCache, key)
	delete(m.mgmtScanCache, key)
	m.mu.Unlock()
	return res, http.StatusOK, nil
}
