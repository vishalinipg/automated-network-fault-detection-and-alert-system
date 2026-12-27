# Enterprise Design Document — Automated Network Fault Detection and Alert System

## 1. Requirements Overview
- **Capacity:** 300 employees across multiple floors, plus dedicated segments for Servers, Wi-Fi (Faculty, Student, Guest), Printers, CCTV, Smart Parking, Attendance, and Sensors.
- **Sites:** Headquarters (HQ), Data Center Zone, Branch Campus, and ISP / External Internet link.
- **Security Policy:** Finance (`VLAN 10`) is strictly isolated from Students (`VLAN 30`). Guest Wi-Fi (`VLAN 60`) is isolated from all internal RFC1918 networks. Telnet is disabled; SSH v2 and Port Security are enforced.
- **Resilience & Observability:** Centralized Syslog, NTP, SNMP read-only monitoring, and automated Python fault detection with remediation CLI generation.

## 2. Physical & Logical Topology

```mermaid
flowchart TB
    INET["Internet-Web-Srv (8.8.8.8)"] --- ISP["ISP-Router (2911)"]
    ISP ---|"Gi0/0 - Gi0/0 (203.0.113.0/30, NAT/PAT)"| EDGE["HQ-Edge-R3 (2911)"]
    EDGE ---|"Gi0/1 - Gi0/2 (10.10.0.4/30, OSPF)"| HQR["HQ-R1 (2911 + HWIC-2T)"]
    HQR ---|"Gi0/1 - Gi0/1 (10.10.0.0/30, OSPF)"| DC["HQ-DC-R2 (2911)"]
    HQR ---|"Se0/0/0 - Se0/0/0 (10.20.0.0/30, PPP+CHAP+OSPF)"| BR["Branch-R4 (2911 + HWIC-2T)"]

    DC ---|"Gi0/0 - Gi0/1 (VLAN 50)"| DCSW["DC-SW1 (2960-24TT)"]
    DCSW --- PAY["Payroll-Srv (10.10.50.10)"]
    DCSW --- SRV["Services-Srv (10.10.50.20)"]

    HQR ---|"Gi0/0 - Gi0/1 (802.1Q Trunk)"| HQSW["HQ-SW1 (2960-24TT)"]
    HQSW --- FIN["Finance-PC (VLAN 10)"]
    HQSW --- FAC["Faculty-WiFi-PC (VLAN 20)"]
    HQSW --- STU["Student-WiFi-PC (VLAN 30)"]
    HQSW --- IOT["IoT-CCTV-PC / IoT-Sensor-PC (VLAN 40)"]
    HQSW --- GST["Guest-WiFi-PC (VLAN 60)"]

    BR ---|"Gi0/0 - Gi0/1"| BRSW["Branch-SW1 (2960-24TT)"]
    BRSW --- BRPC["Branch-PC (192.168.100.10)"]
```

## 3. Equipment Inventory (Standard Hardware Only)

| Role | Quantity | Model | Module / Notes |
|---|---|---|---|
| Routers | 5 | Cisco `2911` | `HWIC-2T` added to `HQ-R1` and `Branch-R4` |
| Switches | 3 | Cisco `2960-24TT` | `HQ-SW1`, `DC-SW1`, `Branch-SW1` |
| Servers | 3 | `Server-PT` | `Payroll-Srv`, `Services-Srv`, `Internet-Web-Srv` |
| Endpoints | 7 | `PC-PT` | Finance, Faculty Wi-Fi, Student Wi-Fi, Guest Wi-Fi, IoT-CCTV, IoT-Sensor, Branch PC |

## 4. Cable Selection

| Connection Type | Cable Selected | Reason |
|---|---|---|
| PC / Server ↔ Switch | Copper Straight-Through | Unlike devices (DTE ↔ DCE) |
| Switch ↔ Router | Copper Straight-Through | Unlike devices |
| Router ↔ Router (Ethernet) | Copper Cross-Over | Like devices |
| Router ↔ Router (WAN Serial) | Serial DCE / DTE | Clock rate `64000` set on `HQ-R1` (DCE) |

## 5. Rack Layout (Conceptual 42U)
- **U40–U42:** Patch Panels (Cat6 RJ-45 terminations for all floors)
- **U36–U38:** `ISP-Router`, `HQ-Edge-R3`
- **U32–U34:** `HQ-R1` (Core Router-on-a-Stick), `HQ-DC-R2` (Data Center Router)
- **U28–U30:** `HQ-SW1`, `DC-SW1`
- **U20–U24:** `Payroll-Srv`, `Services-Srv` (DHCP/DNS/NTP/Email/Web/Syslog)
- **U10–U12:** UPS & Power Distribution Unit (PDU)

## 6. Wireless & IoT Logical Segmentation
Using dedicated VLANs keeps the hardware strictly standardized (`2911`, `2960-24TT`, `PC-PT`, `Server-PT`):
- **Faculty Wi-Fi (`VLAN 20`, SSID concept `Enterprise-Faculty`, WPA2-PSK)** — full internal & Internet access.
- **Student Wi-Fi (`VLAN 30`, SSID concept `Enterprise-Student`, WPA2-PSK)** — ACL blocks direct access to Finance (`VLAN 10`).
- **Guest Wi-Fi (`VLAN 60`, SSID concept `Enterprise-Guest`, WPA2-PSK)** — ACL blocks all internal RFC1918 networks; Internet only.
- **IoT / Smart Campus (`VLAN 40`)** — Smart Parking, CCTV, Attendance, and Environmental Sensors logically isolated from user subnets.
