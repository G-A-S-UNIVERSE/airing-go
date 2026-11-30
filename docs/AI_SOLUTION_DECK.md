# AI Solution Architecture — Agentic ISP & FTTH Operations (`airing-go` + Qwen / Model Studio)

> **Organization:** PT Ring Media Nusantara ([ring.net.id](https://ring.net.id)) · **Open-Source Suite:** [G-A-S-UNIVERSE](https://github.com/G-A-S-UNIVERSE) · **AI Portfolio:** [gatrapurna.ai.id](https://gatrapurna.ai.id)

---

## 1. Executive Summary

Regional Internet Service Providers (ISPs) and FTTH operators face high operational friction from fragmented network telemetry: fiber attenuation drops across PON ports, BGP/uplink saturation alerts, and repetitive L1 customer outage tickets.

**airing-go** solves the deterministic telemetry and safety boundary problem in pure Go (zero external runtime dependencies), while **Alibaba Cloud Model Studio (Qwen)** provides the reasoning layer that turns raw multi-source alerts into actionable root-cause triage and field engineering workflows.

---

## 2. Problem & Solution Architecture

### Operational Bottleneck
1. **Alert Storms Without Context:** When an upstream fiber cut or OLT PON port fails, monitoring systems generate hundreds of correlated alarms without distinguishing single-subscriber drop cables from distribution-level outages.
2. **Unsafe Direct LLM-to-CLI Execution:** Connecting an AI agent directly to router/OLT management shells creates severe outage and credential-exposure risks.

### Guarded Agentic Architecture (`airing-go` + Model Studio)

`airing-go` acts as a **read-only, HMAC-authenticated telemetry and execution sandbox** between live ISP infrastructure and Alibaba Cloud Model Studio (`qwen-plus` / `qwen-max`):

```mermaid
flowchart LR
    ZBX["Zabbix Alerts<br/>(HMAC-SHA256)"] --> BUS["airing-go EventBus"]
    LNMS["LibreNMS Inventory"] --> ENR["Parallel Enricher"]
    AKV["Akvorado Flows"] --> ENR
    OLT["ZTE C320 OLT<br/>(Read-Only CLI + 60s Cache)"] --> ENR
    BUS --> ENR
    ENR --> RULES["Deterministic RuleEngine<br/>OLT_DOWN · HIGH_BW · RESOLVED"]
    RULES --> AI["pkg/aitriage<br/>Alibaba Cloud Model Studio<br/>(Qwen-Plus / Qwen-Max)"]
    AI -->|Fail-Open Enriched Event| OUT["NOC Webhook / Ticketing<br/>& Field Dispatch"]
```

### Design Principles
- **Deterministic First, AI Second:** Signal normalization, HMAC webhook verification, and read-only OLT parsing (`internal/olt/zte`) execute deterministically in Go before any prompt is constructed.
- **Zero Credential Leakage:** Prompts contain only sanitized event metadata (`pkg/aitriage`). Router/OLT credentials and bearer tokens never enter model context or error logs.
- **Fail-Open Reliability:** If the LLM endpoint experiences latency or rate limits, `aitriage.Notifier` still dispatches the original telemetry alert to downstream NOC webhooks without dropping critical alarms.

---

## 3. Why Alibaba Cloud Model Studio (`Qwen`)

| Workload Layer | Target Qwen Model | Role in Production Pipeline |
|---|---|---|
| **Real-Time Alert Triage** | `qwen-plus` | Sub-second/low-latency classification (`pkg/aitriage`) turning correlated Zabbix + Akvorado + OLT signals into concise `hypothesis` + `recommended_action` JSON. |
| **Deep Multi-Source RCA & Runbooks** | `qwen-max` | Long-context reasoning over multi-hour optical power degradation logs, topology dependencies, and field SOP generation. |
| **Adapter & Automation Engineering** | `qwen-coder` | Assisted generation and verification of vendor-neutral OLT parsers and observability rule templates. |

**Existing Infrastructure Synergy:** PT Ring Media Nusantara already operates a direct physical fiber interconnection with Alibaba Cloud (`AS24429`) at APJII-DC Cyber Building 1F (Jakarta), enabling low-latency regional integration with Singapore / Jakarta deployments.

---

## 4. Implementation Status vs. Scaling Roadmap

| Component | Current Status | Verification |
|---|---|---|
| Event Spine, Enricher & RuleEngine (`Zabbix`, `LibreNMS`, `Akvorado`) | **Implemented (Open Source)** | Offline `go test -race` + `httptest` suite |
| Read-Only OLT Adapter (`zte_c320`, 60s TTL cache) | **Implemented (Open Source)** | Mock Telnet & golden fixture parser tests |
| Model Studio Compatible AI Triage (`pkg/aitriage`) | **Implemented (Open Source)** | `pkg/aitriage/triage_test.go` (JSON triage, sanitization, fail-open, secret safety) |
| Multi-OLT Fleet Scaling (Huawei / C-Data) & Optical Degradation Forecasting | **AI Catalyst Scaling Target** | Target workload: ~150M–500M tokens/month across NOC triage, field assistant, & B2B/SME automation |

---

## 5. Quick Verification (Model Studio Integration)

Enable AI incident triage on top of `airing-go` using standard environment variables:

```bash
export AIRING_AI_BASE_URL="https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
export AIRING_AI_MODEL="qwen-plus"
export AIRING_AI_API_KEY="your-model-studio-api-key"
go run ./cmd/airing
```

Run all offline verification checks (including `pkg/aitriage` tests):

```bash
go vet ./...
go test ./... -race -count=1
```
