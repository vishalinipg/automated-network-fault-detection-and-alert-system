# Cisco Packet Tracer Build Guide — Automated Network Fault Detection and Alert System

Target file: `packet_tracer/enterprise_network.pkt`.
Uses **ONLY** `2911` routers (+ `HWIC-2T`), `2960-24TT` switches, `PC-PT`, and `Server-PT`.

---

## 1. Devices to Place (18 Total)

| Name | Model | Extra Module |
|---|---|---|
| `HQ-R1` | Routers → **`2911`** | **`HWIC-2T`** (slot `0/0`) |
| `HQ-DC-R2` | Routers → **`2911`** | None |
| `HQ-Edge-R3` | Routers → **`2911`** | None |
| `Branch-R4` | Routers → **`2911`** | **`HWIC-2T`** (slot `0/0`) |
| `ISP-Router` | Routers → **`2911`** | None |
| `HQ-SW1` | Switches → **`2960-24TT`** | None |
| `DC-SW1` | Switches → **`2960-24TT`** | None |
| `Branch-SW1` | Switches → **`2960-24TT`** | None |
| `Payroll-Srv` | End Devices → **`Server-PT`** | None |
| `Services-Srv` | End Devices → **`Server-PT`** | None |
| `Internet-Web-Srv` | End Devices → **`Server-PT`** | None |
| `Finance-PC` | End Devices → **`PC-PT`** | None (VLAN 10) |
| `Faculty-WiFi-PC` | End Devices → **`PC-PT`** | None (VLAN 20) |
| `Student-WiFi-PC` | End Devices → **`PC-PT`** | None (VLAN 30) |
| `IoT-CCTV-PC` | End Devices → **`PC-PT`** | None (VLAN 40) |
| `IoT-Sensor-PC` | End Devices → **`PC-PT`** | None (VLAN 40) |
| `Guest-WiFi-PC` | End Devices → **`PC-PT`** | None (VLAN 60) |
| `Branch-PC` | End Devices → **`PC-PT`** | None (Branch LAN) |

---

## 2. Port-to-Port Cabling Table

| # | Device 1 → Port | Cable | Device 2 → Port |
|---|---|---|---|
| 1 | `ISP-Router` → `Gi0/1` | Cross-Over | `Internet-Web-Srv` → `Fa0` |
| 2 | `ISP-Router` → `Gi0/0` | Cross-Over | `HQ-Edge-R3` → `Gi0/0` |
| 3 | `HQ-Edge-R3` → `Gi0/1` | Cross-Over | `HQ-R1` → `Gi0/2` |
| 4 | `HQ-R1` → `Gi0/1` | Cross-Over | `HQ-DC-R2` → `Gi0/1` |
| 5 | `HQ-R1` → `Se0/0/0` | **Serial DCE** (click `HQ-R1` first) | `Branch-R4` → `Se0/0/0` |
| 6 | `HQ-DC-R2` → `Gi0/0` | Straight-Through | `DC-SW1` → `Gi0/1` |
| 7 | `DC-SW1` → `Fa0/1` | Straight-Through | `Payroll-Srv` → `Fa0` |
| 8 | `DC-SW1` → `Fa0/2` | Straight-Through | `Services-Srv` → `Fa0` |
| 9 | `HQ-R1` → `Gi0/0` | Straight-Through | `HQ-SW1` → `Gi0/1` (802.1Q Trunk) |
| 10 | `HQ-SW1` → `Fa0/1` | Straight-Through | `Finance-PC` → `Fa0` |
| 11 | `HQ-SW1` → `Fa0/2` | Straight-Through | `Faculty-WiFi-PC` → `Fa0` |
| 12 | `HQ-SW1` → `Fa0/3` | Straight-Through | `Student-WiFi-PC` → `Fa0` |
| 13 | `HQ-SW1` → `Fa0/4` | Straight-Through | `IoT-CCTV-PC` → `Fa0` |
| 14 | `HQ-SW1` → `Fa0/5` | Straight-Through | `IoT-Sensor-PC` → `Fa0` |
| 15 | `HQ-SW1` → `Fa0/6` | Straight-Through | `Guest-WiFi-PC` → `Fa0` |
| 16 | `Branch-R4` → `Gi0/0` | Straight-Through | `Branch-SW1` → `Gi0/1` |
| 17 | `Branch-SW1` → `Fa0/1` | Straight-Through | `Branch-PC` → `Fa0` |

---

## 3. Paste Configurations

Paste each file from `packet_tracer/configs/` into the matching device CLI (`HQ-R1.cfg`, `HQ-DC-R2.cfg`, `HQ-Edge-R3.cfg`, `Branch-R4.cfg`, `ISP-Router.cfg`, `HQ-SW1.cfg`, `DC-SW1.cfg`, `Branch-SW1.cfg`).
Run `crypto key generate rsa` (modulus `1024`) once per device to activate SSH v2.

---

## 4. End-Device Addressing & Server Services

| Device | IPv4 Address | Subnet Mask | Default Gateway | DNS |
|---|---|---|---|---|
| `Internet-Web-Srv` | `8.8.8.8` | `255.255.255.0` | `8.8.8.1` | `8.8.8.8` |
| `Payroll-Srv` | `10.10.50.10` | `255.255.255.0` | `10.10.50.1` | `10.10.50.20` |
| `Services-Srv` | `10.10.50.20` | `255.255.255.0` | `10.10.50.1` | `10.10.50.20` |
| `Finance-PC` | `10.10.10.10` (or **DHCP**) | `255.255.255.0` | `10.10.10.1` | `10.10.50.20` |
| `Faculty-WiFi-PC` | `10.10.20.10` (or **DHCP**) | `255.255.255.0` | `10.10.20.1` | `10.10.50.20` |
| `Student-WiFi-PC` | `10.10.30.10` (or **DHCP**) | `255.255.255.0` | `10.10.30.1` | `10.10.50.20` |
| `IoT-CCTV-PC` | `10.10.40.10` (or **DHCP**) | `255.255.255.0` | `10.10.40.1` | `10.10.50.20` |
| `IoT-Sensor-PC` | `10.10.40.11` (or **DHCP**) | `255.255.255.0` | `10.10.40.1` | `10.10.50.20` |
| `Guest-WiFi-PC` | `10.10.60.10` (or **DHCP**) | `255.255.255.0` | `10.10.60.1` | `10.10.50.20` |
| `Branch-PC` | `192.168.100.10` | `255.255.255.0` | `192.168.100.1` | `10.10.50.20` |

**`Services-Srv` GUI (Services tab):** turn **ON** `HTTP`, `DNS` (`payroll.enterprise.local` → `10.10.50.10`), `NTP`, `EMAIL` (domain `enterprise.local`), and `SYSLOG`.
**`Payroll-Srv` & `Internet-Web-Srv`:** turn **ON** `HTTP`.

---

## 5. Verification Checklist
- `Finance-PC` → `ping 10.10.50.10` (**OK** — Payroll)
- `Finance-PC` → `ping 8.8.8.8` (**OK** — Internet NAT/PAT)
- `Student-WiFi-PC` → `ping 10.10.10.10` (**BLOCKED** — `ISOLATE_STUDENTS` ACL)
- `Guest-WiFi-PC` → `ping 10.10.50.10` (**BLOCKED** — `ISOLATE_GUEST` ACL)
- `Guest-WiFi-PC` → `ping 8.8.8.8` (**OK** — Internet only)
- `Branch-PC` → `ping 10.10.50.20` (**OK** — PPP + OSPF Area 0)
- Save as `packet_tracer/enterprise_network.pkt`.
