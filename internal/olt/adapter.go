package olt

import "context"

// ONUStatus represents the operational state of an ONU/ONT device.
type ONUStatus struct {
	ONUID         string  `json:"onu_id"`
	SerialNumber  string  `json:"serial_number"`
	Status        string  `json:"status"` // "online" | "offline" | "los" | "dying_gasp" | "unknown"
	RxPower       float64 `json:"rx_power_dbm"`
	TxPower       float64 `json:"tx_power_dbm"`
	Name          string  `json:"name,omitempty"`
	Description   string  `json:"description,omitempty"`
	ONUType       string  `json:"onu_type,omitempty"`
	DistanceM     int     `json:"distance_m,omitempty"`
	LastOnline    string  `json:"last_online,omitempty"`
	LastOffline   string  `json:"last_offline,omitempty"`
	OfflineReason string  `json:"offline_reason,omitempty"`
	IPAddress     string  `json:"ip_address,omitempty"`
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

// OLTCard describes a physical chassis slot/card detected via ENTITY-MIB or CLI `show card`.
type OLTCard struct {
	Rack        int    `json:"rack"`
	Shelf       int    `json:"shelf"`
	Slot        int    `json:"slot"`
	CfgType     string `json:"cfg_type"`
	RealType    string `json:"real_type,omitempty"`
	Ports       int    `json:"ports"`
	SoftVer     string `json:"soft_ver,omitempty"`
	Status      string `json:"status"`
	Role        string `json:"role,omitempty"` // gpon | control | uplink
	TempCelsius int    `json:"temp_celsius,omitempty"`
}

// UplinkPort describes an uplink interface (e.g. gei_1/4/x or xgei_1/4/x) from IF-MIB.
type UplinkPort struct {
	IfIndex     int    `json:"if_index"`
	Name        string `json:"name"`
	AdminStatus string `json:"admin_status"`
	OperStatus  string `json:"oper_status"`
	SpeedMbps   int    `json:"speed_mbps"`
	InOctets    uint64 `json:"in_octets,omitempty"`
	OutOctets   uint64 `json:"out_octets,omitempty"`
}

// OLTProfiles holds configured GPON profiles discovered read-only from an OLT.
type OLTProfiles struct {
	Tconts     []string `json:"tconts"`
	Traffics   []string `json:"traffics"`
	VLANs      []string `json:"vlans"`
	ONUTypes   []string `json:"onu_types"`
	IPProfiles []string `json:"ip_profiles,omitempty"`
}

// DiscoveredIPProfile holds a global `onu profile ip` parsed from OLT config.
type DiscoveredIPProfile struct {
	Name       string `json:"name"`
	Gateway    string `json:"gateway,omitempty"`
	PrimaryDNS string `json:"primary_dns,omitempty"`
	SecondDNS  string `json:"second_dns,omitempty"`
}

// DiscoveredVLANProfile holds a global `onu profile vlan` parsed from OLT config.
type DiscoveredVLANProfile struct {
	Name  string `json:"name"`
	CVLAN int    `json:"cvlan,omitempty"`
}

// UsedMgmtIP records a management IP already assigned on an ONU.
type UsedMgmtIP struct {
	IP    string `json:"ip"`
	ONUID string `json:"onu_id"`
	Mode  string `json:"mode"` // service_based | flow_based
	VLAN  int    `json:"vlan,omitempty"`
}

// DiscoveredVLAN records a VLAN observed in OLT config, its uplink tag state, and ONU count.
type DiscoveredVLAN struct {
	VLANID       int      `json:"vlan_id"`
	Name         string   `json:"name,omitempty"`
	UplinkTagged bool     `json:"uplink_tagged"`
	UplinkPorts  []string `json:"uplink_ports,omitempty"`
	ONUCount     int      `json:"onu_count"`
}

// ONUMgmtStatus summarizes existing OOB management and TR-069 settings parsed for an ONU.
type ONUMgmtStatus struct {
	ONUID           string `json:"onu_id"`
	Enabled         bool   `json:"enabled"`
	Mode            string `json:"mode,omitempty"`              // service_based | flow_based
	IPMode          string `json:"ip_mode,omitempty"`           // static | dhcp | inactive
	ServicePortOnly bool   `json:"service_port_only,omitempty"` // true when gemport 2/flow 2 exists without wan-ip/ip-host
	VLAN            int    `json:"vlan,omitempty"`
	IP              string `json:"ip,omitempty"`
	Mask            string `json:"mask,omitempty"`
	Gateway         string `json:"gateway,omitempty"`
	IPProfile       string `json:"ip_profile,omitempty"`
	VLANProfile     string `json:"vlan_profile,omitempty"`
	RemoteAccess    bool   `json:"remote_access,omitempty"`
	TR069Enabled    bool   `json:"tr069_enabled,omitempty"`
	TR069VLAN       int    `json:"tr069_vlan,omitempty"`
	TR069URL        string `json:"tr069_url,omitempty"`
}

// MgmtIPScanResult holds full untruncated management IP, VLAN, and ONU mgmt inventory from an OLT.
type MgmtIPScanResult struct {
	Key          string                   `json:"key"`
	UsedIPs      []UsedMgmtIP             `json:"used_ips"`
	IPProfiles   []DiscoveredIPProfile    `json:"ip_profiles"`
	VLANProfiles []DiscoveredVLANProfile  `json:"vlan_profiles"`
	VLANs        []DiscoveredVLAN         `json:"vlans,omitempty"`
	ONUMgmt      map[string]ONUMgmtStatus `json:"onu_mgmt,omitempty"`
	ScannedBytes int                      `json:"scanned_bytes"`
	ReadOnly     bool                     `json:"read_only"`
}

// MgmtIPSuggestion holds free IP auto-suggestion results within a target subnet.
type MgmtIPSuggestion struct {
	Key          string                  `json:"key"`
	CIDR         string                  `json:"cidr,omitempty"`
	Gateway      string                  `json:"gateway,omitempty"`
	Mask         string                  `json:"mask,omitempty"`
	StartIP      string                  `json:"start_ip,omitempty"`
	EndIP        string                  `json:"end_ip,omitempty"`
	TotalUsable  int                     `json:"total_usable"`
	UsedCount    int                     `json:"used_count"`
	FreeCount    int                     `json:"free_count"`
	SuggestedIP  string                  `json:"suggested_ip,omitempty"`
	FreeIPs      []string                `json:"free_ips"`
	UsedIPs      []UsedMgmtIP            `json:"used_ips"`
	IPProfiles   []DiscoveredIPProfile   `json:"ip_profiles"`
	VLANProfiles []DiscoveredVLANProfile `json:"vlan_profiles"`
	ReadOnly     bool                    `json:"read_only"`
}

// RemoteONUInfo holds OMCI remote diagnostics from `show gpon remote-onu ...`.
type RemoteONUInfo struct {
	ONUID       string `json:"onu_id"`
	Model       string `json:"model,omitempty"`
	HardwareVer string `json:"hardware_ver,omitempty"`
	SoftwareVer string `json:"software_ver,omitempty"`
	WANIP       string `json:"wan_ip,omitempty"`
	WANGateway  string `json:"wan_gateway,omitempty"`
	WANMAC      string `json:"wan_mac,omitempty"`
	EthPortsRaw string `json:"eth_ports_raw,omitempty"`
	WifiRaw     string `json:"wifi_raw,omitempty"`
}

// ProvisionRequest carries validated inputs for dry-run CLI rendering (and gated Phase 2B).
type ProvisionRequest struct {
	Action      string `json:"action"` // authorize_bridge | authorize_pppoe | authorize_trunk | replace_sn | update_service | update_mgmt_ip | port_state | onu_admin | reboot | save_flash | unprovision | factory_reset
	ONUID       string `json:"onu_id"`
	SN          string `json:"sn,omitempty"`
	ConfirmSN   string `json:"confirm_sn,omitempty"`
	ONUType     string `json:"onu_type,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	VLAN        int    `json:"vlan,omitempty"`
	VLAN2       int    `json:"vlan_2,omitempty"`
	VLANList    string `json:"vlan_list,omitempty"`
	UpProfile   string `json:"up_profile,omitempty"`
	DownProfile string `json:"down_profile,omitempty"`
	EthPort     int    `json:"eth_port,omitempty"`
	EthPorts    string `json:"eth_ports,omitempty"`   // CSV ports 1..8 e.g. "1" or "1,2,3,4"
	PortTarget  string `json:"port_target,omitempty"` // "" (legacy) | eth | veip | both
	PortMode    string `json:"port_mode,omitempty"`   // "" (legacy) | tag | trunk | hybrid | transparent
	PortState   string `json:"port_state,omitempty"`  // lock | unlock
	AdminState  string `json:"admin_state,omitempty"` // enable | disable
	PPPoEUser   string `json:"pppoe_user,omitempty"`
	PPPoEPass   string `json:"pppoe_pass,omitempty"`
	VLANProfile string `json:"vlan_profile,omitempty"`
	ACSEnable        bool   `json:"acs_enable,omitempty"`
	TR069VLAN        int    `json:"tr069_vlan,omitempty"`
	TR069Pri         *int   `json:"tr069_pri,omitempty"`
	UseDefaultACS    bool   `json:"use_default_acs,omitempty"`
	ACSURL           string `json:"acs_url,omitempty"`
	ACSUser          string `json:"acs_user,omitempty"`
	ACSPass          string `json:"acs_pass,omitempty"`
	ONTBrand         string `json:"ont_brand,omitempty"` // zte | huawei | fiberhome
	MgmtEnable       bool   `json:"mgmt_enable,omitempty"`
	MgmtMode         string `json:"mgmt_mode,omitempty"`         // service_based | flow_based
	MgmtIPMode       string `json:"mgmt_ip_mode,omitempty"`      // static | dhcp
	MgmtVLAN         int    `json:"mgmt_vlan,omitempty"`         // 1..4094 (dynamic, not hardcoded)
	MgmtUpProfile    string `json:"mgmt_up_profile,omitempty"`   // TCONT 2 profile
	MgmtDownProfile  string `json:"mgmt_down_profile,omitempty"` // GEM 2 traffic-limit downstream profile
	MgmtIP           string `json:"mgmt_ip,omitempty"`
	MgmtMask         string `json:"mgmt_mask,omitempty"`
	MgmtGateway      string `json:"mgmt_gateway,omitempty"`
	MgmtDNS1         string `json:"mgmt_dns1,omitempty"`
	MgmtDNS2         string `json:"mgmt_dns2,omitempty"`
	MgmtIPProfile    string `json:"mgmt_ip_profile,omitempty"`
	MgmtVLANProfile     string `json:"mgmt_vlan_profile,omitempty"`
	MgmtPri             *int   `json:"mgmt_pri,omitempty"`
	MgmtRemoteAccess    *bool  `json:"mgmt_remote_access,omitempty"`
	MgmtServicePortOnly bool   `json:"mgmt_service_port_only,omitempty"`
	MgmtReplaceExisting bool   `json:"mgmt_replace_existing,omitempty"`
	ClearACS            bool   `json:"clear_acs,omitempty"`
	SaveFlash           bool   `json:"save_flash,omitempty"`
}

// ProvisionPreview represents a read-only CLI command dry-run without touching the OLT.
type ProvisionPreview struct {
	PreviewID    string   `json:"preview_id"`
	ConfirmToken string   `json:"confirm_token"`
	Commands     []string `json:"commands"`
	ExpiresAt    string   `json:"expires_at"`
}

// ProvisionResult represents the outcome of a gated write execution on an OLT.
type ProvisionResult struct {
	OK           bool   `json:"ok"`
	Action       string `json:"action"`
	ONUID        string `json:"onu_id"`
	BackupConfig string `json:"backup_config,omitempty"`
	Output       string `json:"output"`
	SavedFlash   bool   `json:"saved_flash"`
}

// TrapEvent represents a normalized SNMPv2c trap from an OLT (offline/online ONU alert).
type TrapEvent struct {
	OLTKey        string `json:"olt_key,omitempty"`
	SourceIP      string `json:"source_ip,omitempty"`
	ONUID         string `json:"onu_id,omitempty"`
	ONUType       string `json:"onu_type,omitempty"`
	Name          string `json:"name,omitempty"`
	Description   string `json:"description,omitempty"`
	SN            string `json:"sn,omitempty"`
	EventType     string `json:"event_type"` // "onu_offline" | "onu_online" | "unknown"
	Status        string `json:"status,omitempty"`
	OfflineReason string `json:"offline_reason,omitempty"`
	TrapOID       string `json:"trap_oid"`
	RawJSON       string `json:"raw_json,omitempty"`
	ReceivedAt    string `json:"received_at"`
}

// SNMPTelemetryProvider is optionally implemented by adapters supporting fast SNMP polling.
type SNMPTelemetryProvider interface {
	GetCardsAndUplinks(ctx context.Context) ([]OLTCard, []UplinkPort, error)
	ListPONONUsSNMP(ctx context.Context, slot, pon int) ([]ONUStatus, error)
	FindEmptyONUIDs(ctx context.Context, slot, pon int) ([]int, error)
}

// ProfileDiscoveryProvider is optionally implemented by adapters supporting read-only GPON profile listing.
type ProfileDiscoveryProvider interface {
	ListProfiles(ctx context.Context) (*OLTProfiles, error)
}

// MgmtIPInventoryProvider scans full running-config read-only for used management IPs and IP/VLAN profiles.
type MgmtIPInventoryProvider interface {
	ScanMgmtIPs(ctx context.Context) (*MgmtIPScanResult, error)
}

// RemoteONUDiagProvider is optionally implemented by adapters supporting `show gpon remote-onu ...`.
type RemoteONUDiagProvider interface {
	GetRemoteONUInfo(ctx context.Context, onuID string) (*RemoteONUInfo, error)
}

// ProvisionPreviewProvider generates read-only dry-run CLI previews without modifying OLT state.
type ProvisionPreviewProvider interface {
	PreviewProvision(ctx context.Context, req ProvisionRequest) (*ProvisionPreview, error)
}

// ProvisioningProvider executes gated provisioning writes after confirm_token validation and pre-backup.
type ProvisioningProvider interface {
	ProvisionPreviewProvider
	ApplyProvision(ctx context.Context, req ProvisionRequest, confirmToken string) (*ProvisionResult, error)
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
