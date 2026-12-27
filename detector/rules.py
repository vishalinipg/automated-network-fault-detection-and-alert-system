"""Rule-based Automated Network Fault Detection and Alert System rules for Cisco Packet Tracer."""

from __future__ import annotations

from typing import Any


def _finding(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    device: str,
    description: str,
    evidence: str,
    remediation_cli: list[str],
    verify_cli: list[str],
    impacted_nodes: list[str] | None = None,
    week_ref: str = "",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,  # critical | high | medium | low
        "category": category,
        "device": device,
        "description": description,
        "evidence": evidence,
        "remediation_cli": remediation_cli,
        "verify_cli": verify_cli,
        "impacted_nodes": impacted_nodes or [device],
        "week_ref": week_ref,
    }


def evaluate_device_faults(
    parsed: dict[str, Any],
    baseline: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run all automated fault-detection rules against a parsed Cisco device snapshot."""
    findings: list[dict[str, Any]] = []
    hostname = parsed.get("hostname", "Unknown-Device")
    interfaces = parsed.get("interfaces", {})
    acls = parsed.get("acls", {})
    services = parsed.get("services", {})
    vty = parsed.get("vty_transports", [])
    syslog_events = parsed.get("syslog_events", [])
    ospf_neighbors = parsed.get("ospf_neighbors", [])
    ping_results = parsed.get("ping_results", [])

    # 1. Interface administratively down / link down
    for name, iface in interfaces.items():
        # Skip default unused Vlan1 SVI with no IP assigned (present on stock 2911/2960 configs)
        if name.lower() == "vlan1" and not iface.get("ip_address"):
            continue
        status = (iface.get("line_status") or "").lower()
        proto = (iface.get("line_protocol") or "").lower()
        if iface.get("shutdown") or status == "administratively down":
            findings.append(_finding(
                rule_id="INTF-ADMIN-DOWN",
                title=f"Interface {name} is administratively shut down",
                severity="critical" if ("Vlan" in name or iface.get("ip_address") or iface.get("switchport_mode") == "trunk") else "high",
                category="Physical / Link Layer",
                device=hostname,
                description=f"Interface {name} ({iface.get('description') or 'no description'}) is shut down, preventing traffic forwarding.",
                evidence=f"interface {name} -> shutdown / status={status or 'administratively down'}",
                remediation_cli=[
                    "configure terminal",
                    f"interface {name}",
                    "no shutdown",
                    "end",
                    "write memory",
                ],
                verify_cli=[
                    f"show ip interface brief | include {name}",
                    f"show interfaces {name}",
                ],
                impacted_nodes=[hostname],
                week_ref="Physical / Link",
            ))
        elif status == "down" or (status == "up" and proto == "down"):
            findings.append(_finding(
                rule_id="INTF-LINK-DOWN",
                title=f"Interface {name} link/protocol is down ({status}/{proto})",
                severity="critical",
                category="Physical / Link Layer",
                device=hostname,
                description=f"Interface {name} is not administratively disabled, but line status is '{status}' and protocol is '{proto}'. Check cabling, peer shutdown, or encapsulation mismatch.",
                evidence=f"{name}: status={status}, protocol={proto}",
                remediation_cli=[
                    "configure terminal",
                    f"interface {name}",
                    "no shutdown",
                    "end",
                ],
                verify_cli=[
                    f"show interfaces {name}",
                    "show cdp neighbors",
                ],
                impacted_nodes=[hostname],
                week_ref="Physical / Link",
            ))

    # 2. ACL blocking Finance -> Payroll / Server or overly broad deny
    for acl_name, entries in acls.items():
        for entry in entries:
            low = entry.lower()
            if "deny" in low and ("10.10.10." in low or "10.10.50." in low) and "10.10.50.10" in low:
                findings.append(_finding(
                    rule_id="ACL-BLOCK-PAYROLL",
                    title=f"ACL '{acl_name}' blocks Finance access to Payroll Server (10.10.50.10)",
                    severity="high",
                    category="Security / ACL",
                    device=hostname,
                    description=f"Extended ACL '{acl_name}' contains an explicit deny rule affecting Payroll Server traffic (Incident #1 pattern).",
                    evidence=f"ip access-list {acl_name}: {entry}",
                    remediation_cli=[
                        "configure terminal",
                        f"ip access-list extended {acl_name}",
                        f"no {entry}",
                        "10 permit ip 10.10.10.0 0.0.0.255 host 10.10.50.10",
                        "end",
                        "write memory",
                    ],
                    verify_cli=[
                        f"show access-lists {acl_name}",
                        "ping 10.10.50.10",
                    ],
                    impacted_nodes=[hostname, "Finance-PC", "Payroll-Srv"],
                    week_ref="Security / ACL",
                ))
            elif low.strip() == "deny ip any any" and not any("permit" in e.lower() for e in entries):
                findings.append(_finding(
                    rule_id="ACL-DENY-ALL",
                    title=f"ACL '{acl_name}' denies all IP traffic with no permit statements",
                    severity="critical",
                    category="Security / ACL",
                    device=hostname,
                    description=f"ACL '{acl_name}' drops every packet matched against it.",
                    evidence=f"ip access-list {acl_name}: {entry}",
                    remediation_cli=[
                        "configure terminal",
                        f"ip access-list extended {acl_name}",
                        "no deny ip any any",
                        "permit ip any any",
                        "end",
                    ],
                    verify_cli=[f"show access-lists {acl_name}"],
                    impacted_nodes=[hostname],
                    week_ref="Security / Hardening",
                ))

    # 3. OSPF neighbor down / stuck
    for nbr in ospf_neighbors:
        state = nbr["state"].upper()
        if "FULL" not in state and "2WAY" not in state:
            findings.append(_finding(
                rule_id="OSPF-NEIGHBOR-DEGRADED",
                title=f"OSPF neighbor {nbr['router_id']} stuck in {nbr['state']} state",
                severity="critical",
                category="Routing / OSPF",
                device=hostname,
                description=f"OSPF adjacency with {nbr['router_id']} on {nbr['interface']} is not FULL. Check area ID, hello/dead timers, subnet mask, or MTU mismatch.",
                evidence=f"Neighbor {nbr['router_id']} state={nbr['state']} on {nbr['interface']}",
                remediation_cli=[
                    "configure terminal",
                    f"interface {nbr['interface']}",
                    "no shutdown",
                    "ip ospf hello-interval 10",
                    "ip ospf dead-interval 40",
                    "end",
                ],
                verify_cli=[
                    "show ip ospf neighbor",
                    "show ip route ospf",
                ],
                impacted_nodes=[hostname, "Branch-R4"],
                week_ref="Routing / OSPF",
            ))

    # 4. DHCP exhaustion
    if parsed.get("dhcp_exhausted"):
        findings.append(_finding(
            rule_id="DHCP-EXHAUSTED",
            title="DHCP address pool exhausted",
            severity="high",
            category="Enterprise Services / DHCP",
            device=hostname,
            description="No free IPv4 addresses remain in the DHCP pool; new clients will receive APIPA (169.254.x.x) addresses.",
            evidence="DHCP exhaustion indicator detected in logs/output",
            remediation_cli=[
                "clear ip dhcp binding *",
                "configure terminal",
                "ip dhcp pool FINANCE_POOL",
                "lease 0 8 0",
                "end",
            ],
            verify_cli=[
                "show ip dhcp pool",
                "show ip dhcp binding",
            ],
            impacted_nodes=[hostname],
            week_ref="Services / DHCP-DNS",
        ))

    # 5. Insecure VTY (Telnet enabled)
    if "telnet" in vty:
        findings.append(_finding(
            rule_id="SEC-TELNET-ENABLED",
            title="Insecure Telnet access enabled on VTY lines",
            severity="medium",
            category="Security / Hardening",
            device=hostname,
            description="Telnet transmits credentials in plaintext. Security / Hardening policy requires disabling Telnet and enforcing SSH only.",
            evidence=f"line vty -> transport input {' '.join(vty)}",
            remediation_cli=[
                "configure terminal",
                "ip domain-name enterprise.local",
                "crypto key generate rsa general-keys modulus 2048",
                "ip ssh version 2",
                "line vty 0 15",
                "transport input ssh",
                "login local",
                "end",
                "write memory",
            ],
            verify_cli=[
                "show ip ssh",
                "show run | section line vty",
            ],
            impacted_nodes=[hostname],
            week_ref="Security / Hardening",
        ))

    # 6. Missing IP routing on L3 core switch / router
    if services.get("ip_routing") is False:
        findings.append(_finding(
            rule_id="L3-ROUTING-DISABLED",
            title="IP routing is disabled globally",
            severity="critical",
            category="Routing / Inter-VLAN",
            device=hostname,
            description="Global 'no ip routing' prevents inter-VLAN routing and packet forwarding between subnets.",
            evidence="no ip routing",
            remediation_cli=[
                "configure terminal",
                "ip routing",
                "end",
                "write memory",
            ],
            verify_cli=[
                "show ip route",
            ],
            impacted_nodes=[hostname],
            week_ref="Routing / Inter-VLAN",
        ))

    # 7. Syslog-driven fault detection
    for ev in syslog_events:
        fac = ev["facility"]
        mnem = ev["mnemonic"]
        msg = ev["message"]
        if mnem == "PSECURE_VIOLATION":
            findings.append(_finding(
                rule_id="SEC-PORT-VIOLATION",
                title="Port security violation detected",
                severity="high",
                category="Security / Layer 2",
                device=hostname,
                description="An unauthorized MAC address attempted to connect to a secured switch port.",
                evidence=ev["raw"],
                remediation_cli=[
                    "show port-security address",
                    "configure terminal",
                    "interface <violating-port>",
                    "shutdown",
                    "no shutdown",
                    "end",
                ],
                verify_cli=[
                    "show port-security interface <violating-port>",
                ],
                impacted_nodes=[hostname],
                week_ref="Security / Hardening",
            ))
        elif mnem == "UPDOWN" and ("down" in msg.lower() or "administratively down" in msg.lower()):
            findings.append(_finding(
                rule_id="SYSLOG-LINK-DOWN",
                title=f"Syslog link down alert ({fac}-{mnem})",
                severity="critical",
                category="Physical / Link Layer",
                device=hostname,
                description=msg,
                evidence=ev["raw"],
                remediation_cli=[
                    "configure terminal",
                    "interface <affected-interface>",
                    "no shutdown",
                    "end",
                ],
                verify_cli=["show ip interface brief"],
                impacted_nodes=[hostname],
                week_ref="Monitoring / Link",
            ))
        elif fac == "OSPF" and mnem == "ADJCHG" and "DOWN" in msg.upper():
            findings.append(_finding(
                rule_id="SYSLOG-OSPF-DOWN",
                title="OSPF adjacency lost (Syslog)",
                severity="critical",
                category="Routing / OSPF",
                device=hostname,
                description=msg,
                evidence=ev["raw"],
                remediation_cli=[
                    "show ip ospf neighbor",
                    "show ip route ospf",
                    "configure terminal",
                    "router ospf 1",
                    "end",
                ],
                verify_cli=["show ip ospf neighbor"],
                impacted_nodes=[hostname, "Branch-R4"],
                week_ref="Routing / OSPF",
            ))
        elif mnem == "IPACCESSLOGP" and "denied" in msg.lower():
            findings.append(_finding(
                rule_id="SYSLOG-ACL-DENY",
                title="ACL dropped packet event (Syslog)",
                severity="medium",
                category="Security / ACL",
                device=hostname,
                description=msg,
                evidence=ev["raw"],
                remediation_cli=[
                    "show access-lists",
                ],
                verify_cli=["show access-lists"],
                impacted_nodes=[hostname],
                week_ref="Security / ACL",
            ))

    # 8. Failed ping results
    for ping in ping_results:
        if ping["success_rate"] == 0:
            findings.append(_finding(
                rule_id="REACHABILITY-PING-FAIL",
                title=f"Complete packet loss to {ping['target']} (0% success)",
                severity="high",
                category="Reachability / ICMP",
                device=hostname,
                description=f"ICMP reachability test to {ping['target']} failed completely ({ping['received']}/{ping['sent']} replies).",
                evidence=f"Ping to {ping['target']}: {ping['success_rate']}% ({ping['received']}/{ping['sent']})",
                remediation_cli=[
                    f"traceroute {ping['target']}",
                    f"show ip route {ping['target']}",
                    "show access-lists",
                ],
                verify_cli=[f"ping {ping['target']}"],
                impacted_nodes=[hostname],
                week_ref="Physical / Link",
            ))
        elif ping["success_rate"] < 100:
            findings.append(_finding(
                rule_id="REACHABILITY-PACKET-LOSS",
                title=f"Intermittent packet loss to {ping['target']} ({ping['success_rate']}% success)",
                severity="medium",
                category="Reachability / ICMP",
                device=hostname,
                description=f"Partial packet loss detected to {ping['target']} ({ping['received']}/{ping['sent']} replies).",
                evidence=f"Ping to {ping['target']}: {ping['success_rate']}% ({ping['received']}/{ping['sent']})",
                remediation_cli=[
                    "show interfaces counters errors",
                    f"traceroute {ping['target']}",
                ],
                verify_cli=[f"ping {ping['target']} repeat 20"],
                impacted_nodes=[hostname],
                week_ref="Monitoring / ICMP",
            ))

    # 9. Baseline drift comparison (if a healthy baseline config is provided)
    if baseline:
        b_ifaces = baseline.get("interfaces", {})
        for if_name, b_if in b_ifaces.items():
            cur_if = interfaces.get(if_name)
            if not cur_if:
                continue
            # Wrong VLAN drift
            if b_if.get("access_vlan") and cur_if.get("access_vlan") and b_if["access_vlan"] != cur_if["access_vlan"]:
                findings.append(_finding(
                    rule_id="VLAN-DRIFT-MISMATCH",
                    title=f"Wrong VLAN on {if_name} (VLAN {cur_if['access_vlan']} instead of VLAN {b_if['access_vlan']})",
                    severity="high",
                    category="Switching / VLAN",
                    device=hostname,
                    description=f"Port {if_name} ({b_if.get('description') or ''}) drifted from baseline VLAN {b_if['access_vlan']} to VLAN {cur_if['access_vlan']}. Hosts on this port cannot reach expected resources.",
                    evidence=f"Baseline: switchport access vlan {b_if['access_vlan']} | Current: switchport access vlan {cur_if['access_vlan']}",
                    remediation_cli=[
                        "configure terminal",
                        f"interface {if_name}",
                        f"switchport access vlan {b_if['access_vlan']}",
                        "end",
                        "write memory",
                    ],
                    verify_cli=[
                        f"show vlan brief",
                        f"show interfaces {if_name} switchport",
                    ],
                    impacted_nodes=[hostname, "Finance-PC"],
                    week_ref="Switching / VLAN",
                ))
            # Missing trunk allowed VLAN
            b_trunk = set(b_if.get("trunk_allowed_vlans") or [])
            c_trunk = set(cur_if.get("trunk_allowed_vlans") or [])
            if b_trunk and c_trunk and not b_trunk.issubset(c_trunk):
                missing = sorted(b_trunk - c_trunk)
                findings.append(_finding(
                    rule_id="TRUNK-VLAN-MISSING",
                    title=f"Trunk {if_name} missing allowed VLAN(s): {', '.join(map(str, missing))}",
                    severity="high",
                    category="Switching / Trunking",
                    device=hostname,
                    description=f"Required VLANs {missing} are pruned from trunk {if_name}, isolating those subnets across the switch fabric.",
                    evidence=f"Baseline trunk VLANs: {sorted(b_trunk)} | Current: {sorted(c_trunk)}",
                    remediation_cli=[
                        "configure terminal",
                        f"interface {if_name}",
                        f"switchport trunk allowed vlan add {','.join(map(str, missing))}",
                        "end",
                        "write memory",
                    ],
                    verify_cli=[f"show interfaces trunk"],
                    impacted_nodes=[hostname],
                    week_ref="Switching / VLAN",
                ))
            # Baseline IP address mismatch
            if b_if.get("ip_address") and cur_if.get("ip_address") and b_if["ip_address"] != cur_if["ip_address"]:
                findings.append(_finding(
                    rule_id="IP-DRIFT-MISMATCH",
                    title=f"IP address changed on {if_name} ({cur_if['ip_address']} vs {b_if['ip_address']})",
                    severity="high",
                    category="IP Addressing",
                    device=hostname,
                    description=f"Interface {if_name} IP drifted from the IP Addressing IP Allocation Sheet baseline.",
                    evidence=f"Baseline: {b_if['ip_address']} | Current: {cur_if['ip_address']}",
                    remediation_cli=[
                        "configure terminal",
                        f"interface {if_name}",
                        f"ip address {b_if['ip_address']} {b_if.get('subnet_mask') or '255.255.255.0'}",
                        "end",
                        "write memory",
                    ],
                    verify_cli=[f"show ip interface brief"],
                    impacted_nodes=[hostname],
                    week_ref="IP Addressing",
                ))
            # WAN encapsulation mismatch (PPP vs HDLC)
            b_enc = b_if.get("encapsulation")
            c_enc = cur_if.get("encapsulation")
            if b_enc and c_enc and b_enc != c_enc:
                findings.append(_finding(
                    rule_id="WAN-ENCAP-MISMATCH",
                    title=f"WAN encapsulation mismatch on {if_name} ({c_enc.upper()} instead of {b_enc.upper()})",
                    severity="critical",
                    category="WAN / Data Link",
                    device=hostname,
                    description=f"Serial interface {if_name} changed from {b_enc.upper()} to {c_enc.upper()}, causing the WAN line protocol to drop.",
                    evidence=f"Baseline: encapsulation {b_enc} | Current: encapsulation {c_enc}",
                    remediation_cli=[
                        "configure terminal",
                        f"interface {if_name}",
                        f"encapsulation {b_enc}",
                        "end",
                        "write memory",
                    ],
                    verify_cli=[f"show interfaces {if_name}", "show ip ospf neighbor"],
                    impacted_nodes=[hostname],
                    week_ref="WAN / PPP-HDLC",
                ))

        # Missing OSPF network statement
        b_ospf = set(baseline.get("ospf_networks") or [])
        c_ospf = set(parsed.get("ospf_networks") or [])
        if b_ospf and c_ospf and not b_ospf.issubset(c_ospf):
            missing_nets = sorted(b_ospf - c_ospf)
            findings.append(_finding(
                rule_id="OSPF-NETWORK-MISSING",
                title="OSPF network statement missing compared to baseline",
                severity="critical",
                category="Routing / OSPF",
                device=hostname,
                description=f"OSPF process is no longer advertising {len(missing_nets)} baseline network(s).",
                evidence=f"Missing: {'; '.join(missing_nets)}",
                remediation_cli=[
                    "configure terminal",
                    "router ospf 1",
                    *[f"network {n}" for n in missing_nets],
                    "end",
                    "write memory",
                ],
                verify_cli=["show ip ospf neighbor", "show ip route ospf"],
                impacted_nodes=[hostname, "Branch-R4"],
                week_ref="Routing / OSPF",
            ))

        # Missing static/default route
        b_routes = set(baseline.get("static_routes") or [])
        c_routes = set(parsed.get("static_routes") or [])
        if b_routes and not b_routes.issubset(c_routes):
            missing_rt = sorted(b_routes - c_routes)
            findings.append(_finding(
                rule_id="ROUTE-MISSING",
                title="Baseline static/default route missing",
                severity="high",
                category="Routing / Static",
                device=hostname,
                description="One or more required static or default routes from the baseline are absent.",
                evidence=f"Missing: {'; '.join(missing_rt)}",
                remediation_cli=[
                    "configure terminal",
                    *[f"ip route {r}" for r in missing_rt],
                    "end",
                    "write memory",
                ],
                verify_cli=["show ip route"],
                impacted_nodes=[hostname],
                week_ref="Routing / Default",
            ))

        # Missing NAT rules
        if baseline.get("nat_rules") and not parsed.get("nat_rules"):
            findings.append(_finding(
                rule_id="NAT-MISSING",
                title="NAT/PAT translation rule removed",
                severity="high",
                category="Internet / NAT",
                device=hostname,
                description="Edge router has lost its NAT overload (PAT) configuration, cutting off internal Internet access.",
                evidence="Baseline contains 'ip nat inside source' but current config has none",
                remediation_cli=[
                    "configure terminal",
                    *[f"ip nat inside source {r}" for r in baseline["nat_rules"]],
                    "end",
                    "write memory",
                ],
                verify_cli=["show ip nat translations", "show ip nat statistics"],
                impacted_nodes=[hostname, "ISP-Router"],
                week_ref="NAT / Internet",
            ))

        # Missing baseline security ACL (e.g. ISOLATE_STUDENTS, ISOLATE_GUEST)
        b_acls = baseline.get("acls") or {}
        c_acls = parsed.get("acls") or {}
        for acl_name, entries in b_acls.items():
            if acl_name.startswith("ISOLATE_") and acl_name not in c_acls and entries:
                findings.append(_finding(
                    rule_id="ACL-POLICY-MISSING",
                    title=f"Isolation ACL '{acl_name}' missing from {hostname}",
                    severity="high",
                    category="Security / ACL",
                    device=hostname,
                    description=f"Required segmentation ACL '{acl_name}' was removed, allowing unauthorized cross-VLAN access.",
                    evidence=f"Baseline contains 'ip access-list extended {acl_name}', current config does not",
                    remediation_cli=[
                        "configure terminal",
                        f"ip access-list extended {acl_name}",
                        *[f" {e}" for e in entries],
                        "end",
                        "write memory",
                    ],
                    verify_cli=[f"show access-lists {acl_name}"],
                    impacted_nodes=[hostname],
                    week_ref="Security / ACL",
                ))

        # Missing DNS configuration in DHCP pool
        for pool_name, b_pool in (baseline.get("dhcp_pools") or {}).items():
            c_pool = (parsed.get("dhcp_pools") or {}).get(pool_name)
            if c_pool and b_pool.get("dns_server") and not c_pool.get("dns_server"):
                findings.append(_finding(
                    rule_id="DNS-MISSING-IN-DHCP",
                    title=f"DNS server missing from DHCP pool '{pool_name}'",
                    severity="medium",
                    category="Enterprise Services / DNS",
                    device=hostname,
                    description=f"DHCP pool '{pool_name}' is not handing out DNS server {b_pool['dns_server']}, breaking hostname resolution.",
                    evidence=f"Baseline dns-server {b_pool['dns_server']} | Current: unset",
                    remediation_cli=[
                        "configure terminal",
                        f"ip dhcp pool {pool_name}",
                        f"dns-server {b_pool['dns_server']}",
                        "end",
                    ],
                    verify_cli=[f"show run | section ip dhcp pool {pool_name}"],
                    impacted_nodes=[hostname, "DNS-Web-Srv"],
                    week_ref="Services / DHCP-DNS",
                ))

    # Deduplicate by (rule_id, device, evidence)
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for f in findings:
        key = (f["rule_id"], f["device"], f["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
