package olt

import "context"

// ONUStatus represents the operational state of an ONU/ONT device.
type ONUStatus struct {
	ONUID        string  `json:"onu_id"`
	SerialNumber string  `json:"serial_number"`
	Status       string  `json:"status"` // "online" | "offline" | "unknown"
	RxPower      float64 `json:"rx_power_dbm"`
	TxPower      float64 `json:"tx_power_dbm"`
}

// OLTDevice describes a managed OLT unit.
type OLTDevice struct {
	ID     string `json:"id"`
	Vendor string `json:"vendor"`
	Model  string `json:"model"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
}

// OLTSummary holds read-only health & ONU aggregate telemetry for one OLT.
type OLTSummary struct {
	Key            string `json:"key"`
	Name           string `json:"name"`
	Vendor         string `json:"vendor"`
	Model          string `json:"model,omitempty"`
	Firmware       string `json:"firmware,omitempty"`
	SystemName     string `json:"system_name,omitempty"`
	Location       string `json:"location,omitempty"`
	Uptime         string `json:"uptime,omitempty"`
	CardsTotal     int    `json:"cards_total"`
	CardsInService int    `json:"cards_in_service"`
	TotalONUs      int    `json:"total_onus"`
	OnlineONUs     int    `json:"online_onus"`
	OfflineONUs    int    `json:"offline_onus"`
	LosONUs        int    `json:"los_onus"`
	DyingGaspONUs  int    `json:"dying_gasp_onus"`
	ReadOnly       bool   `json:"read_only"`
	PolledAt       string `json:"polled_at"`
}

// SummaryProvider is optionally implemented by adapters supporting read-only summary polling.
type SummaryProvider interface {
	GetSummary(ctx context.Context) (*OLTSummary, error)
}

// UnconfiguredONU represents an unauthorized/unconfigured ONU discovered on an OLT PON port.
type UnconfiguredONU struct {
	OLTPort  string `json:"olt_port"`
	ONUIndex string `json:"onu_index"`
	SN       string `json:"sn"`
	SNHex    string `json:"sn_hex,omitempty"`
	ONUType  string `json:"onu_type,omitempty"`
	State    string `json:"state,omitempty"`
}

// UnconfiguredProvider is optionally implemented by adapters supporting unconfigured ONU discovery.
type UnconfiguredProvider interface {
	ListUnconfiguredONUs(ctx context.Context) ([]UnconfiguredONU, error)
}

// MACEntry adalah satu entri MAC pada tabel MAC sebuah ONU.
type MACEntry struct {
	Address string `json:"address"`
	VLAN    string `json:"vlan"`
	Type    string `json:"type"`
	Port    string `json:"port"`
	VC      string `json:"vc,omitempty"`
}

// ONUMACReport adalah hasil inspeksi read-only tabel MAC satu ONU.
type ONUMACReport struct {
	ONUID string     `json:"onu_id"`
	Count int        `json:"mac_count"`
	MACs  []MACEntry `json:"macs"`
	Phase string     `json:"phase,omitempty"`
}

// MACProvider is optionally implemented by adapters supporting per-ONU MAC table inspection.
type MACProvider interface {
	GetONUMAC(ctx context.Context, onuID string) (*ONUMACReport, error)
}

// ONUDetail adalah snapshot lengkap satu ONU (read-only).
//
// Diisi dari beberapa perintah "show ..." read-only pada satu sesi telnet:
// state, detail-info, tabel MAC, dan optical Rx power.
type ONUDetail struct {
	ONUID       string     `json:"onu_id"`
	PhaseState  string     `json:"phase_state,omitempty"`
	SN          string     `json:"sn,omitempty"`
	ONUType     string     `json:"onu_type,omitempty"`
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	RxPower     float64    `json:"rx_power_dbm,omitempty"`
	DistanceM   int        `json:"distance_m,omitempty"`
	OnlineFor   string     `json:"online_for,omitempty"`
	MACCount    int        `json:"mac_count"`
	MACs        []MACEntry `json:"macs"`
	RawState    string     `json:"raw_state,omitempty"`
	ReadOnly    bool       `json:"read_only"`
}

// ConfigSnapshot adalah potret read-only running-config OLT.
//
// Config dibatasi maximum 200000 byte; bila terpotong, Truncated = true.
type ConfigSnapshot struct {
	Key       string `json:"key"`
	Config    string `json:"config"`
	Truncated bool   `json:"truncated"`
	ReadOnly  bool   `json:"read_only"`
}

// ONUDetailProvider is optionally implemented by adapters supporting full per-ONU snapshots.
type ONUDetailProvider interface {
	GetONUDetail(ctx context.Context, onuID string) (*ONUDetail, error)
}

// ConfigSnapshotProvider is optionally implemented by adapters supporting read-only config snapshots.
type ConfigSnapshotProvider interface {
	GetConfigSnapshot(ctx context.Context) (*ConfigSnapshot, error)
}

// BaseOLTAdapter is the contract every vendor adapter must satisfy.
type BaseOLTAdapter interface {
	VendorKey() string
	Connect(ctx context.Context) error
	Disconnect(ctx context.Context) error
	ListONUs(ctx context.Context) ([]ONUStatus, error)
	GetONU(ctx context.Context, onuID string) (*ONUStatus, error)
	RebootONU(ctx context.Context, onuID string) error
}
