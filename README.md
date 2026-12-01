# airing-go

> Vendor-neutral FTTH ISP automation platform — Go-native, standard library only, zero external runtime dependencies.

[![CI](https://github.com/G-A-S-UNIVERSE/airing-go/actions/workflows/ci.yml/badge.svg)](https://github.com/G-A-S-UNIVERSE/airing-go/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.23%2B-blue.svg)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/G-A-S-UNIVERSE/airing-go?include_prereleases)](https://github.com/G-A-S-UNIVERSE/airing-go/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**airing-go** unifies the four operational layers of an FTTH/ISP NOC into a single static binary:

| Layer | Integration | Role |
|---|---|---|
| Event spine | **Zabbix** | HMAC-SHA256 webhook ingress, active triggers, problem acknowledgment |
| Enrichment | **LibreNMS** | Device inventory, hardware/OS context, port status |
| Traffic intel | **Akvorado** | Flow query & bandwidth saturation context (`POST /api/v0/console/graph/line`) |
| Execution | **OLT adapters** | Vendor-neutral OLT fleet telemetry (`zte_c320` read-only CLI, `generic_cli` stub) |
| AI triage *(optional)* | **Model Studio / Qwen (`pkg/aitriage`)** | Fail-open OpenAI-compatible incident root-cause & action enrichment (`qwen-plus` / `qwen-max`) |

Outbound events flow through `pkg/notify.Notifier` (including `pkg/aitriage.Notifier` when `AIRING_AI_API_KEY` is configured and `pkg/notify.WebhookNotifier` via `AIRING_NOTIFY_WEBHOOK_URL`) without hardcoding any external chatbox or CRM dependency.

> **AI Architecture & Solution Overview:** See [docs/AI_SOLUTION_DECK.md](docs/AI_SOLUTION_DECK.md) for how PT Ring Media Nusantara ([ring.net.id](https://ring.net.id)) pairs `airing-go` with **Alibaba Cloud Model Studio (Qwen)** for guarded FTTH/ISP operations.

---

## Architecture

```mermaid
flowchart LR
    ZBX["Zabbix Webhook<br/>POST /webhooks/zabbix<br/>(HMAC-SHA256)"] --> BUS["EventBus<br/>(bounded chan)"]
    BUS --> ENR["Parallel Enricher (5s)<br/>LibreNMS + Akvorado"]
    ENR --> RULES["RuleEngine<br/>OLT_DOWN · HIGH_BW · RESOLVED"]
    RULES --> OLT["OLTManager (60s TTL cache)<br/>ZTE C320 Read-Only CLI"]
    RULES --> AI["pkg/aitriage (optional)<br/>Qwen / Model Studio"]
    AI --> NOTIFY["notify.Multi<br/>slog + WebhookNotifier"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [api/openapi.yaml](api/openapi.yaml) for detailed contracts.

---

## HTTP API Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | None | Liveness probe + app version JSON |
| `POST` | `/webhooks/zabbix` | `X-Zabbix-Signature: sha256=...` | Signed Zabbix alert ingress into `EventBus` |
| `GET` | `/olts` | `Authorization: Bearer` | List configured OLT fleet and registered adapters |
| `GET` | `/olts/{key}/summary` | `Authorization: Bearer` | Cached read-only OLT chassis/ONU summary (`?refresh=1` bypasses TTL) |
| `GET` | `/olts/{key}/onus` | `Authorization: Bearer` | Cached ONU list (`?status=` filter, `?refresh=1`) |
| `GET` | `/olts/{key}/onu?onu_id=X/Y/Z:N` | `Authorization: Bearer` | Single ONU status & Rx power lookup (canonical query-param route) |
| `GET` | `/olts/{key}/onus/{onuID}` | `Authorization: Bearer` | Legacy single ONU lookup (requires `%2F`-encoded `onuID`) |
| `GET` | `/olts/{key}/onus/mac?onu_id=X/Y/Z:N` | `Authorization: Bearer` | Read-only per-ONU MAC table & phase state |
| `GET` | `/olts/{key}/onu-detail?onu_id=X/Y/Z:N` | `Authorization: Bearer` | Full read-only ONU snapshot (state, detail-info, MAC, per-ONU Rx power) |
| `GET` | `/olts/{key}/unconfigured` | `Authorization: Bearer` | Read-only unconfigured/unauthorized ONU discovery |
| `GET` | `/olts/{key}/config-snapshot` | `Authorization: Bearer` | Read-only OLT running-config snapshot (truncated at 200 KB) |
| `POST` | `/olts/{key}/reboot/{onuID}` | `Authorization: Bearer` | Dispatches adapter reboot action when supported |

---

## Quick Start (60 Seconds)

### Local Go binary

```bash
git clone https://github.com/G-A-S-UNIVERSE/airing-go.git
cd airing-go
cp .env.example .env
# Edit .env and set ZABBIX_WEBHOOK_SECRET and AIRING_API_TOKEN
go run ./cmd/airing
```

Verify liveness and OLT registry:

```bash
curl -sf http://127.0.0.1:8090/health
curl -sf -H "Authorization: Bearer $AIRING_API_TOKEN" http://127.0.0.1:8090/olts
```

### Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
curl -sf http://127.0.0.1:8090/health
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for systemd deployment and signed webhook smoke tests.

---

## Environment Variables

| Variable | Default / Required | Purpose |
|---|---|---|
| `AIRING_LISTEN_ADDR` | `:8090` | HTTP server bind address |
| `AIRING_LOG_LEVEL` | `info` | JSON log level (`debug`, `info`, `warn`, `error`) |
| `ZABBIX_WEBHOOK_SECRET` | Required for webhook | HMAC-SHA256 secret verifying `X-Zabbix-Signature` |
| `AIRING_API_TOKEN` | Required for API | Bearer token protecting `/olts*` endpoints |
| `LIBRENMS_URL`, `LIBRENMS_API_TOKEN` | Optional | LibreNMS REST URL & `X-Auth-Token` for device enrichment |
| `AKVORADO_URL` | Optional | Akvorado base URL for flow queries |
| `ZABBIX_URL`, `ZABBIX_TOKEN` | Optional | Zabbix JSON-RPC client settings |
| `AIRING_NOTIFY_WEBHOOK_URL` | Optional | Outbound JSON webhook target (`pkg/notify.WebhookNotifier`) |
| `AIRING_NOTIFY_WEBHOOK_TOKEN` | Optional | Bearer token sent on outbound webhook POSTs |
| `AIRING_AI_BASE_URL` | Optional (`https://dashscope-intl.aliyuncs.com/compatible-mode/v1`) | OpenAI-compatible base URL for `pkg/aitriage` |
| `AIRING_AI_MODEL` | Optional (`qwen-plus`) | LLM model ID for warning/critical NOC event triage |
| `AIRING_AI_API_KEY` | Optional | Enables `pkg/aitriage.Notifier` when set (empty = disabled) |
| `AIRING_OLTS_JSON` | Optional | JSON array of read-only managed OLT instances |

---

## Testing & Quality Checks

All tests run offline with zero external services using `httptest` and mock Telnet servers:

```bash
gofmt -l .
go vet ./...
go test ./... -v -race -count=1
```

CI automatically enforces `gofmt`, `go build`, `go vet`, `go test -race`, `golangci-lint` (`.golangci.yml`), `govulncheck`, and Docker build.

---

## Related Projects (FTTH Open-Source Suite)

| Repository | Description |
|---|---|
| **[G-A-S-UNIVERSE/airing](https://github.com/G-A-S-UNIVERSE/airing)** | Python FastAPI reference OLT management API (`v0.1.0`) |
| **[G-A-S-UNIVERSE/fiberdoctor](https://github.com/G-A-S-UNIVERSE/fiberdoctor)** | Zero-dependency Go FTTH OLT diagnostics CLI & parsers |
| **[G-A-S-UNIVERSE/fiber-route-kml](https://github.com/G-A-S-UNIVERSE/fiber-route-kml)** | Python FTTx optical route KML/KMZ & 1310/1550 nm link budget tool |

---

## Contributing & Security

- Contributions: open an issue or PR (see [CONTRIBUTING.md](CONTRIBUTING.md) if adding adapters or endpoints).
- Security vulnerabilities: see [SECURITY.md](SECURITY.md).

## License

MIT © G-A-S-UNIVERSE contributors
