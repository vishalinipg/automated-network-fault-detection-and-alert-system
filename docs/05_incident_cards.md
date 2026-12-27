# Incident Cards (#1 – #14) — Automated Network Fault Detection and Alert System

Every card maps directly to `packet_tracer/enterprise_network.pkt` and can be verified in the live dashboard (`http://127.0.0.1:8000`).

---

### Incident #1 — Finance Cannot Reach Payroll Server
- **Report:** At 9:30 AM, Finance users (`Finance-PC`, `10.10.10.10`) reported they cannot access the Payroll Server (`10.10.50.10`), while Faculty and Students report normal connectivity.
- **Possible Causes:** Wrong VLAN, incorrect ACL, routing issue, DNS failure, switch port shutdown, DHCP exhaustion.
- **Investigation Commands:** `show access-lists`, `show running-config`, `ping 10.10.50.10`, `traceroute 10.10.50.10`
- **Fault Detector Rule:** `ACL-BLOCK-PAYROLL`

---

### Incident #2 — Finance Port Assigned to Wrong VLAN
- **Report:** At 10:15 AM, `Finance-PC` on `HQ-SW1 FastEthernet0/1` stopped receiving replies from its default gateway (`10.10.10.1`).
- **Possible Causes:** Port moved to `VLAN 30`, VLAN 10 pruned from trunk `Gi0/1`, access port shutdown.
- **Investigation Commands:** `show vlan brief`, `show interfaces trunk`, `show running-config`
- **Fault Detector Rule:** `VLAN-DRIFT-MISMATCH` / `TRUNK-VLAN-MISSING`

---

### Incident #3 — HQ-to-Data Center Link Down
- **Report:** At 11:00 AM, users across all departments lost access to both `Payroll-Srv` (`10.10.50.10`) and `Services-Srv` (`10.10.50.20`).
- **Possible Causes:** `HQ-DC-R2 Gi0/0` administratively shut down, loose cable to `DC-SW1`, IP address mismatch.
- **Investigation Commands:** `show ip interface brief`, `show ip route`, `ping 10.10.50.1`
- **Fault Detector Rule:** `INTF-ADMIN-DOWN` / `INTF-LINK-DOWN`

---

### Incident #4 — Student Isolation Policy Broken
- **Report:** During a security check, `Student-WiFi-PC` (`10.10.30.10`) was able to ping `Finance-PC` (`10.10.10.10`).
- **Possible Causes:** `ISOLATE_STUDENTS` ACL removed from `HQ-R1 Gi0/0.30`, permit statement placed above deny, wrong interface direction (`out` instead of `in`).
- **Investigation Commands:** `show access-lists`, `show ip interface GigabitEthernet0/0.30`
- **Fault Detector Rule:** `ACL-DENY-ALL` / baseline drift review

---

### Incident #5 — Branch Campus Lost Connectivity to HQ
- **Report:** At 1:45 PM, `Branch-PC` (`192.168.100.10`) can ping its gateway (`192.168.100.1`) but cannot reach any HQ subnet or Data Center server.
- **Possible Causes:** Missing OSPF `network` statement on `HQ-R1` or `Branch-R4`, wrong Area ID, serial interface down.
- **Investigation Commands:** `show ip ospf neighbor`, `show ip route ospf`, `show ip interface brief`
- **Fault Detector Rule:** `OSPF-NEIGHBOR-DEGRADED` / `OSPF-NETWORK-MISSING`

---

### Incident #6 — Serial WAN Link Up/Down (PPP vs HDLC)
- **Report:** At 2:20 PM, `Branch-R4 Serial0/0/0` shows line status **`up`** and protocol **`down`**, and OSPF dropped to `DOWN`.
- **Possible Causes:** Encapsulation mismatch (`hdlc` vs `ppp`), missing CHAP username/password, missing DCE clock rate on `HQ-R1`.
- **Investigation Commands:** `show interfaces Serial0/0/0`, `show running-config`, `show ip ospf neighbor`
- **Fault Detector Rule:** `WAN-ENCAP-MISMATCH`

---

### Incident #7 — DHCP Pool Exhausted on Finance Segment
- **Report:** At 9:10 AM, newly connected Finance computers receive `169.254.x.x` APIPA addresses and cannot reach any internal resource.
- **Possible Causes:** `FINANCE_POOL` exhausted, `excluded-address` range too large, DHCP service stopped.
- **Investigation Commands:** `show ip dhcp pool`, `show ip dhcp binding`, Syslog check
- **Fault Detector Rule:** `DHCP-EXHAUSTED`

---

### Incident #8 — Domain Resolution Failure (DNS Down)
- **Report:** Users can open `http://10.10.50.10`, but opening `http://payroll.enterprise.local` fails with *Host Name Unresolved*.
- **Possible Causes:** `dns-server` removed from DHCP pool, DNS service turned off on `Services-Srv`, wrong A record.
- **Investigation Commands:** `show running-config`, `nslookup payroll.enterprise.local`, check `Services-Srv` DNS tab
- **Fault Detector Rule:** `DNS-MISSING-IN-DHCP`

---

### Incident #9 — Corporate Internet Down (Default Route Deleted)
- **Report:** Internal HQ and Branch pings work normally, but no user can reach `Internet-Web-Srv` (`8.8.8.8`).
- **Possible Causes:** Default route (`0.0.0.0/0 203.0.113.1`) removed on `HQ-Edge-R3`, `default-information originate` missing from OSPF.
- **Investigation Commands:** `show ip route`, `traceroute 8.8.8.8`, `show ip ospf database`
- **Fault Detector Rule:** `ROUTE-MISSING`

---

### Incident #10 — NAT/PAT Translation Failure
- **Report:** `HQ-Edge-R3` can ping `8.8.8.8`, but internal PCs (`Finance-PC`, `Guest-WiFi-PC`) cannot reach `8.8.8.8`.
- **Possible Causes:** `ip nat inside source` overload rule deleted, `ip nat inside` / `outside` swapped on `Gi0/0` and `Gi0/1`, ACL `1` missing subnet.
- **Investigation Commands:** `show ip nat translations`, `show ip nat statistics`, `show access-lists 1`
- **Fault Detector Rule:** `NAT-MISSING`

---

### Incident #11 — Unauthorized Device Connected to Switch Port
- **Report:** At 3:05 PM, an alert reported an unknown MAC address plugged into `HQ-SW1 FastEthernet0/3` (`Student-WiFi-PC` port).
- **Possible Causes:** Unapproved laptop/switch connected, port-security maximum exceeded (`restrict` / `shutdown`), sticky MAC conflict.
- **Investigation Commands:** `show port-security interface FastEthernet0/3`, `show port-security address`
- **Fault Detector Rule:** `SEC-PORT-VIOLATION`

---

### Incident #12 — Unencrypted Telnet Exposed on Edge/ISP Router
- **Report:** During a routine security audit, an administrator logged into `ISP-Router` over plaintext **Telnet (TCP 23)**.
- **Possible Causes:** `transport input telnet ssh` or `transport input all` configured on `line vty 0 4`, missing RSA key or `ip ssh version 2`.
- **Investigation Commands:** `show ip ssh`, `show running-config` (`line vty` section)
- **Fault Detector Rule:** `SEC-TELNET-ENABLED`

---

### Incident #13 — Guest Wi-Fi Able to Reach Internal Servers
- **Report:** A visitor on `Guest-WiFi-PC` (`10.10.60.10`) successfully accessed `http://10.10.50.10` (`Payroll-Srv`).
- **Possible Causes:** `ISOLATE_GUEST` ACL deleted or detached from `HQ-R1 Gi0/0.60`, wrong wildcard mask in deny rule.
- **Investigation Commands:** `show access-lists ISOLATE_GUEST`, `show ip interface GigabitEthernet0/0.60`
- **Fault Detector Rule:** Baseline ACL drift review + `SYSLOG-ACL-DENY` monitoring

---

### Incident #14 — Total Data Center Router Failure (Disaster Recovery)
- **Report:** **CRITICAL:** `HQ-DC-R2` experienced a major outage (`Gi0/0` administratively down, `Gi0/1` down). All Data Center services (`Payroll-Srv`, `Services-Srv`) are offline.
- **Possible Causes:** Interface shutdown, uplink failure to `HQ-R1`, OSPF route withdrawal causing fallback to ISP (`203.0.113.1`).
- **Investigation Commands:** `show ip interface brief`, `show ip ospf neighbor`, `ping 10.10.50.10`
- **Fault Detector Rule:** `INTF-ADMIN-DOWN` + `INTF-LINK-DOWN` + `REACHABILITY-PING-FAIL`
- **Recovery Record:** Document downtime, root cause, and verification evidence in [03_incident_report_HQ-DC-R2.md](file:///d:/github-repos/automated-network-fault-detection/docs/03_incident_report_HQ-DC-R2.md).
