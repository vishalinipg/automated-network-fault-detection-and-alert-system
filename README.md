# Automated Network Fault Detection and Alert System

> Rule-based Cisco IOS fault analysis, alerting dashboard, and remediation command generator built for a Cisco Packet Tracer enterprise network topology.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white" alt="HTML5" />
  <img src="https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white" alt="CSS3" />
  <img src="https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="JavaScript" />
  <img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/Cisco_Packet_Tracer-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white" alt="Cisco Packet Tracer" />
  <img src="https://img.shields.io/badge/Syslog-4B5563?style=for-the-badge&logo=logstash&logoColor=white" alt="Syslog" />
</p>

---

## Overview

**Automated Network Fault Detection and Alert System** is a zero-dependency Python web application paired with a verified 18-device **Cisco Packet Tracer** topology (`packet_tracer/enterprise_network.pkt`).

It parses Cisco IOS diagnostic output (`show running-config`, `show ip interface brief`, `show vlan brief`, `show ip ospf neighbor`, `ping`, and Syslog messages), compares snapshots against 8 healthy baseline `.cfg` files, flags rule-matched faults with **open-incident deduplication**, highlights impacted nodes on an interactive SVG topology, and produces **Cisco IOS remediation recommendations** for operator review and execution.

---

## Key Features

- **Zero external runtime dependencies** — uses Python's standard library only (no `pip install`).
- **Four explicit input modes** — CLI paste/upload, UDP Syslog listener (`:5140`), built-in scenario simulator, and test Syslog sender.
- **Interactive SVG Topology** — 4 zones (*Internet/ISP*, *Data Center*, *HQ*, *Branch*), device role icons, pulsing fault rings, and bounded zoom (`+` / `−` / `Reset` / `Ctrl + Scroll`).
- **Open-Incident Deduplication** — prevents duplicate active alerts when the same `(rule_id, device, evidence)` is re-scanned.
- **Remediation & Verification Recommendations** — generates suggested Cisco IOS fix commands with one-click **Copy CLI** and router/switch-safe verification commands.
- **SQLite Persistence** — automatically initializes `data/faults.db` to track open/resolved incidents, Syslog events, and scan history.

---

## Screenshots

| Cisco Packet Tracer Topology | Fault Highlighted (`70%`, `1` Open) |
|---|---|
| ![Packet Tracer Topology](docs/screenshots/00_packet_tracer_topology.png) | ![Topology Alert](docs/screenshots/01_topology_alert.png) |

| Fault Scenarios (14 Fixtures) | Config Analyzer (`70%`, Deduplicated) |
|---|---|
| ![Fault Scenarios](docs/screenshots/02_fault_scenarios.png) | ![Config Analyzer](docs/screenshots/03_config_analyzer.png) |

| Open Incident & Remediation CLI | Syslog & Subnet Plan |
|---|---|
| ![Incidents and Fixes](docs/screenshots/04_incidents_and_fixes.png) | ![Syslog and Subnets](docs/screenshots/05_syslog_and_subnets.png) |

| Recovered Topology (`100%`) | Resolved Incidents History |
|---|---|
| ![Topology Resolved](docs/screenshots/06_topology_resolved.png) | ![Incidents Resolved](docs/screenshots/07_incidents_resolved.png) |

---

## Architecture

```mermaid
flowchart LR
    PT["Cisco Packet Tracer\n(enterprise_network.pkt)"] -->|"POST /api/analyze\n(CLI Paste / Upload)"| API["HTTP Server & REST API\n(app.py :8000)"]
    SIM["Scenario Simulator\n(POST /api/scenarios/inject)"] --> API
    PT -.->|"UDP :5140"| UDP["UDP Syslog Listener\n(socketserver)"]
    API --> PARSE["Cisco IOS Parsers\n(detector/parsers.py)"]
    UDP --> PARSE
    PARSE --> RULES["Rule Evaluator\n(detector/rules.py)"]
    BASE["Baseline Configs\n(packet_tracer/configs/*.cfg)"] --> RULES
    RULES --> REC["Remediation\nRecommendations"]
    RULES --> DB[("SQLite\n(data/faults.db)")]
    UDP --> DB
    DB --> UI["Tabbed Web Dashboard\n(static/ SVG Topology & Alerts)"]
    API <--> UI
```

---

## Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| Backend & API | **Python 3.11+** *(standard library only)* | HTTP server (`http.server`), REST API, UDP Syslog listener (`socketserver`), fault engine |
| Database | **SQLite** *(stdlib `sqlite3`)* | Incident tracking, open-alert deduplication, Syslog log, scan history |
| Frontend | **HTML5, CSS3, JavaScript** | Tabbed dashboard, zoomable SVG topology, filters, copyable CLI blocks |
| Network Topology | **Cisco Packet Tracer** | 18-device network (`2911` + `HWIC-2T`, `2960-24TT`, `Server-PT`, `PC-PT`) |
| Telemetry | **Syslog (UDP)** | Optional UDP receiver on port `5140` + CLI paste/upload workflow |
| Testing | **unittest** *(stdlib)* | Parser, baseline, scenario, Syslog, and deduplication tests |

---

## Integration Boundaries

Because Cisco Packet Tracer runs inside a closed desktop simulator, this project documents each integration mode explicitly:

| Mode | How It Works | Automatic? |
|---|---|---|
| **CLI Analyzer** | User copies/uploads `show running-config`, `show ip interface brief`, `show ip ospf neighbor`, `ping`, or Syslog text into the dashboard. | No (user-triggered) |
| **UDP Syslog Listener** | Listens on `udp://0.0.0.0:5140` for Cisco `%FACILITY-SEV-MNEMONIC: message` lines (with optional `<PRI>`, sequence number, or timestamp prefix). | Yes (event-driven when sender is reachable) |
| **Scenario Simulator** | Injects predefined Cisco IOS fixtures (`detector/scenarios.py`) through the exact same parser + rule pipeline for repeatable testing. | No (user-triggered) |
| **Topology Dashboard** | Maps open SQLite incidents to configured topology nodes/links and updates the Health Score. | Yes (UI reflects stored state) |

---

## Supported Fault Detection Rules

| Rule ID | Category | Evidence Required |
|---|---|---|
| `INTF-ADMIN-DOWN` | Physical / Link | `shutdown` in config or `administratively down` in `show ip interface brief` (ignores unused default `Vlan1`) |
| `INTF-LINK-DOWN` | Physical / Link | `down/down` or `up/down` status/protocol in `show ip interface brief` |
| `VLAN-DRIFT-MISMATCH` | Switching / VLAN | `switchport access vlan` differs from baseline `.cfg` |
| `TRUNK-VLAN-MISSING` | Switching / Trunk | Baseline trunk allowed VLANs missing from current config |
| `ACL-BLOCK-PAYROLL` | Security / ACL | Extended ACL deny rule blocking `10.10.10.0/24` → `10.10.50.10` |
| `ACL-POLICY-MISSING` | Security / ACL | Baseline `ISOLATE_*` ACL absent from current config |
| `ACL-DENY-ALL` | Security / ACL | `deny ip any any` with no `permit` entries |
| `OSPF-NEIGHBOR-DEGRADED` | Routing / OSPF | `show ip ospf neighbor` state not `FULL` / `2WAY` |
| `OSPF-NETWORK-MISSING` | Routing / OSPF | Baseline OSPF `network` statement absent |
| `WAN-ENCAP-MISMATCH` | WAN / PPP-HDLC | `encapsulation ppp/hdlc` differs from baseline `.cfg` |
| `ROUTE-MISSING` / `NAT-MISSING` | Routing / NAT | Baseline static/default route or `ip nat inside source` removed |
| `DHCP-EXHAUSTED` / `DNS-MISSING-IN-DHCP` | Services | Exhaustion text/Syslog or missing `dns-server` in DHCP pool |
| `SEC-PORT-VIOLATION` / `SEC-TELNET-ENABLED` | Security | Port-security Syslog violation or `transport input telnet` on VTY |
| `REACHABILITY-PING-FAIL` / `PACKET-LOSS` | Reachability | ICMP `Success rate is <100 percent` in `ping` output |
| `SYSLOG-*` | Monitoring | `%LINK-3-UPDOWN`, `%OSPF-5-ADJCHG`, `%SEC-6-IPACCESSLOGP` events |

> **Note:** Detection results are based strictly on supplied Cisco IOS command outputs, baseline `.cfg` files, and received Syslog messages. Findings indicate **observed conditions and suspected misconfigurations** — validate before applying remediation commands.

### Health Score Calculation

Calculated in `detector/engine.py` from **all currently open incidents** (floored at `0`):

```text
Health Score = max(0, 100 − Σ severity_penalty)
```

- **Penalties per open incident:** `critical: -30`, `high: -20`, `medium: -10`, `low: -5`
- Open-incident deduplication prevents identical `(rule_id, device, evidence)` faults from penalizing the score twice.
- Resolving an incident automatically recalculates and raises the score.

---

## Built-in Incident Scenarios (14 Fixtures)

Each scenario in `detector/scenarios.py` passes realistic Cisco IOS text fixtures through the live parser and rule engine (not hardcoded alert stubs):

| # | Scenario | Target Device | Primary Rule Triggered |
|---|---|---|---|
| 1 | Finance cannot reach Payroll Server | `HQ-R1` | `ACL-BLOCK-PAYROLL` |
| 2 | Finance port assigned to wrong VLAN | `HQ-SW1` | `VLAN-DRIFT-MISMATCH` |
| 3 | HQ-to-Data Center link down | `HQ-DC-R2` | `INTF-ADMIN-DOWN` |
| 4 | Student isolation policy broken | `HQ-R1` | `ACL-POLICY-MISSING` |
| 5 | Branch campus lost OSPF connectivity | `HQ-R1` | `OSPF-NEIGHBOR-DEGRADED` |
| 6 | Serial WAN PPP vs HDLC mismatch | `Branch-R4` | `WAN-ENCAP-MISMATCH` |
| 7 | DHCP pool exhausted on Finance | `HQ-R1` | `DHCP-EXHAUSTED` |
| 8 | DNS server missing from DHCP pool | `HQ-R1` | `DNS-MISSING-IN-DHCP` |
| 9 | Corporate Internet default route deleted | `HQ-Edge-R3` | `ROUTE-MISSING` |
| 10 | NAT/PAT overload rule removed | `HQ-Edge-R3` | `NAT-MISSING` |
| 11 | Unauthorized MAC / Port Security violation | `HQ-SW1` | `SEC-PORT-VIOLATION` |
| 12 | Unencrypted Telnet enabled on ISP-Router | `ISP-Router` | `SEC-TELNET-ENABLED` |
| 13 | Guest Wi-Fi isolation ACL removed | `HQ-R1` | `ACL-POLICY-MISSING` |
| 14 | Total Data Center router failure | `HQ-DC-R2` | `INTF-ADMIN-DOWN` |

---

## Quick Start

### Prerequisites
- **Python 3.11+** *(tested on Python 3.11.0)*
- *(Optional)* **Cisco Packet Tracer** to open `packet_tracer/enterprise_network.pkt` (the dashboard also works standalone using built-in scenarios and pasted CLI output)

```powershell
# 1. Clone the repository
git clone https://github.com/vishalinipg/automated-network-fault-detection-and-alert-system.git
cd automated-network-fault-detection-and-alert-system

# 2. Start the dashboard and UDP Syslog listener
python app.py

# 3. Open in your browser
# http://127.0.0.1:8000
```

On first run, `app.py` automatically creates `data/faults.db` and loads all 8 baseline configs from `packet_tracer/configs/`.

### Optional CLI Flags

```powershell
python app.py --host 127.0.0.1 --port 8000 --syslog-port 5140
python app.py --no-syslog
```

### Demo Workflow

1. Open `http://127.0.0.1:8000` (starts at **`100%`** Health Score, **`0`** open incidents).
2. In **Fault Scenarios**, filter by **Critical** and inject **Incident #6** *(or paste faulty `show running-config` output from Packet Tracer into **Config Analyzer**)*.
3. Check **Topology** (`Branch-R4` turns red, **`70%`** Health Score) and **Incidents & Fixes** (review the suggested `encapsulation ppp` remediation CLI).
4. Re-analyze the same output to verify **deduplication** keeps it at **`1` open incident (`70%`)**.
5. Fix the device in Packet Tracer, re-import fresh diagnostic output into **Config Analyzer** to confirm the original fault condition is no longer detected, verify connectivity (`ping` / `show` commands), and then click **Mark Resolved** / **Resolve All Open**.

---

## Testing

Run the automated test suite:

```powershell
python -m unittest discover -s tests -v
```

| Test | What It Validates |
|---|---|
| `test_parse_vlan_list` | Cisco VLAN range expansion (`10,20,30-32,99`) |
| `test_parse_syslog_line` | `%FACILITY-SEV-MNEMONIC` extraction |
| `test_parse_combined_output` | Mixed running-config + `ping` parsing |
| `test_healthy_baselines_produce_zero_faults` | All 8 `.cfg` baselines yield `0` faults and `100%` score |
| `test_all_builtin_scenarios_detected` | All 14 fixtures trigger their expected rule IDs |
| `test_syslog_ingest_and_resolve` | Syslog ingestion, incident creation, and resolution |
| `test_duplicate_open_incidents_are_deduplicated` | Re-analyzing identical open faults creates only `1` row |

---

## Current Limitations

- Packet Tracer `.pkt` devices are analyzed via **exported/pasted CLI output**, not unrestricted direct device polling.
- Generated remediation commands are **recommendations** — the app does not push commands automatically to Packet Tracer devices, and operators should review commands before execution.
- Clicking **Resolve** closes the incident in SQLite; actual network recovery must still be verified inside Packet Tracer (`ping`, `show ip ospf neighbor`, `show interfaces`).
- Fault detection is deterministic and limited to the implemented rules and provided evidence; it does not infer unstated root causes.

---

## Project Structure

```text
automated-network-fault-detection-and-alert-system/
├── app.py                              # HTTP server, REST API, UDP Syslog listener
├── detector/
│   ├── parsers.py                      # Cisco IOS config, show-command, ping & Syslog parsers
│   ├── rules.py                        # Fault detection & baseline drift rules
│   ├── engine.py                       # Analysis pipeline & health scoring
│   ├── topology.py                     # 17-node SVG model (IoT-CCTV & IoT-Sensor grouped in VLAN 40 node) & subnet table
│   ├── scenarios.py                    # 14 built-in fault fixtures
│   └── database.py                     # SQLite persistence & deduplication
├── packet_tracer/
│   ├── enterprise_network.pkt          # Verified 18-device Packet Tracer topology
│   ├── README.md                       # Build, cabling & addressing guide
│   └── configs/                        # 8 baseline Cisco IOS configs
├── docs/
│   ├── 01_enterprise_design_document.md
│   ├── 02_ip_allocation_sheet.csv
│   ├── 03_incident_report_HQ-DC-R2.md
│   ├── 04_ai_evaluation_report.md
│   ├── 05_incident_cards.md
│   └── screenshots/                    # Single-window captures (00_–07_)
├── static/
│   ├── index.html                      # Tabbed dashboard markup
│   ├── styles.css                      # Light Mode stylesheet
│   └── app.js                          # SVG topology, zoom controls & API client
└── tests/
    └── test_detector.py                # 7 automated unit tests
```

---

## Contributing

Contributions, bug reports, and additional detection rules are welcome. Fork the repository, create a feature branch, run `python -m unittest discover -s tests -v`, and open a pull request.

---

## License

Licensed under the **MIT License** — see the `LICENSE` file in the [GitHub repository](https://github.com/vishalinipg/automated-network-fault-detection-and-alert-system).
