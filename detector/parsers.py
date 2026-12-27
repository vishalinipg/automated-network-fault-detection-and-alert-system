"""Cisco IOS / Packet Tracer output parsers (running-config, show commands, syslog, ping)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


SYSLOG_RE = re.compile(
    r"(?:<\d+>)?(?:\d+:\s*)?"
    r"(?:\*?[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?:\s*)?"
    r"%(?P<facility>[A-Z0-9_]+)-(?P<severity>\d)-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<message>.+)"
)

IF_BRIEF_RE = re.compile(
    r"^(?P<name>(?:GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan)\S+)\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|unassigned)\s+"
    r"\S+\s+\S+\s+"
    r"(?P<status>administratively down|up|down)\s+"
    r"(?P<protocol>up|down)",
    re.IGNORECASE,
)

OSPF_NEIGHBOR_RE = re.compile(
    r"^(?P<router_id>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<pri>\d+)\s+"
    r"(?P<state>\S+(?:/\s*\S+)?)\s+(?P<dead>\S+)\s+"
    r"(?P<address>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<interface>\S+)"
)

VLAN_BRIEF_RE = re.compile(
    r"^(?P<vlan_id>\d+)\s+(?P<name>\S+)\s+(?P<status>active|suspended|act/unsup)\s*(?P<ports>.*)$",
    re.IGNORECASE,
)

PING_RATE_RE = re.compile(
    r"Success rate is (?P<rate>\d+)\s*percent\s*\((?P<rx>\d+)/(?P<tx>\d+)\)",
    re.IGNORECASE,
)

PING_TARGET_RE = re.compile(
    r"Sending \d+, \d+-byte ICMP Echos to (?P<target>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


@dataclass
class ParsedInterface:
    name: str
    description: str = ""
    ip_address: str | None = None
    subnet_mask: str | None = None
    shutdown: bool = False
    switchport_mode: str | None = None
    access_vlan: int | None = None
    trunk_allowed_vlans: list[int] = field(default_factory=list)
    access_group_in: str | None = None
    access_group_out: str | None = None
    nat_role: str | None = None
    encapsulation: str | None = None
    port_security: bool = False
    line_status: str | None = None
    line_protocol: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "ip_address": self.ip_address,
            "subnet_mask": self.subnet_mask,
            "shutdown": self.shutdown,
            "switchport_mode": self.switchport_mode,
            "access_vlan": self.access_vlan,
            "trunk_allowed_vlans": self.trunk_allowed_vlans,
            "access_group_in": self.access_group_in,
            "access_group_out": self.access_group_out,
            "nat_role": self.nat_role,
            "encapsulation": self.encapsulation,
            "port_security": self.port_security,
            "line_status": self.line_status,
            "line_protocol": self.line_protocol,
        }


def parse_vlan_list(spec: str) -> list[int]:
    """Expand Cisco VLAN list like '10,20,30-32' into sorted ints."""
    result: set[int] = set()
    for part in spec.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                for vid in range(int(start), int(end) + 1):
                    result.add(vid)
            except ValueError:
                continue
        else:
            try:
                result.add(int(part))
            except ValueError:
                continue
    return sorted(result)


def normalize_if_name(name: str) -> str:
    """Normalize common Cisco interface abbreviations for matching."""
    n = name.strip()
    replacements = [
        (r"^Gi(\d)", r"GigabitEthernet\1"),
        (r"^Fa(\d)", r"FastEthernet\1"),
        (r"^Se(\d)", r"Serial\1"),
        (r"^Lo(\d)", r"Loopback\1"),
        (r"^Eth(\d)", r"Ethernet\1"),
        (r"^Vl(\d)", r"Vlan\1"),
    ]
    for pattern, repl in replacements:
        n = re.sub(pattern, repl, n)
    return n


def parse_syslog_line(line: str) -> dict[str, Any] | None:
    """Parse a single Cisco IOS syslog message."""
    m = SYSLOG_RE.search(line.strip())
    if not m:
        return None
    severity = int(m.group("severity"))
    return {
        "raw": line.strip(),
        "facility": m.group("facility"),
        "severity": severity,
        "mnemonic": m.group("mnemonic"),
        "message": m.group("message").strip(),
    }


def parse_cisco_output(text: str) -> dict[str, Any]:
    """Parse combined or single Cisco IOS outputs from Packet Tracer.

    Accepts running-config, show ip interface brief, show vlan brief,
    show ip ospf neighbor, ping/traceroute outputs, and syslog lines
    all in one text block (or individually).
    """
    hostname = "Unknown-Device"
    interfaces: dict[str, ParsedInterface] = {}
    vlans: dict[int, dict[str, Any]] = {}
    acls: dict[str, list[str]] = {}
    ospf_networks: list[str] = []
    static_routes: list[str] = []
    dhcp_pools: dict[str, dict[str, Any]] = {}
    ospf_neighbors: list[dict[str, Any]] = []
    nat_rules: list[str] = []
    vty_transports: list[str] = []
    syslog_events: list[dict[str, Any]] = []
    ping_results: list[dict[str, Any]] = []
    services: dict[str, Any] = {
        "ssh_enabled": False,
        "domain_name": None,
        "name_servers": [],
        "ntp_servers": [],
        "logging_hosts": [],
        "ip_routing": True,
    }

    current_if: ParsedInterface | None = None
    current_acl: str | None = None
    current_pool: str | None = None
    in_vty = False
    in_ospf = False
    pending_ping_target: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue

        # Syslog check (can appear anywhere)
        sl = parse_syslog_line(stripped)
        if sl:
            syslog_events.append(sl)
            continue

        # Hostname
        m_host = re.match(r"^hostname\s+(\S+)", stripped, re.IGNORECASE)
        if m_host:
            hostname = m_host.group(1)
            continue

        # Prompt-based hostname hint (e.g. "HQ-R1#show ...")
        m_prompt = re.match(r"^([A-Za-z0-9_-]+)[#>]\s*show\b", stripped)
        if m_prompt and hostname == "Unknown-Device":
            hostname = m_prompt.group(1)
            continue

        # Ping parsing
        m_pt = PING_TARGET_RE.search(stripped)
        if m_pt:
            pending_ping_target = m_pt.group("target")
            continue
        m_pr = PING_RATE_RE.search(stripped)
        if m_pr:
            ping_results.append({
                "target": pending_ping_target or "unknown",
                "success_rate": int(m_pr.group("rate")),
                "received": int(m_pr.group("rx")),
                "sent": int(m_pr.group("tx")),
            })
            pending_ping_target = None
            continue

        # show ip interface brief line
        m_ifb = IF_BRIEF_RE.match(stripped)
        if m_ifb:
            name = normalize_if_name(m_ifb.group("name"))
            iface = interfaces.setdefault(name, ParsedInterface(name=name))
            ip_val = m_ifb.group("ip")
            if ip_val.lower() != "unassigned":
                iface.ip_address = ip_val
            iface.line_status = m_ifb.group("status").lower()
            iface.line_protocol = m_ifb.group("protocol").lower()
            if iface.line_status == "administratively down":
                iface.shutdown = True
            continue

        # show ip ospf neighbor line
        m_on = OSPF_NEIGHBOR_RE.match(stripped)
        if m_on:
            ospf_neighbors.append({
                "router_id": m_on.group("router_id"),
                "priority": int(m_on.group("pri")),
                "state": m_on.group("state"),
                "dead_time": m_on.group("dead"),
                "address": m_on.group("address"),
                "interface": normalize_if_name(m_on.group("interface")),
            })
            continue

        # show vlan brief line
        m_vb = VLAN_BRIEF_RE.match(stripped)
        if m_vb:
            vid = int(m_vb.group("vlan_id"))
            if vid not in (1002, 1003, 1004, 1005):
                ports = [p.strip() for p in m_vb.group("ports").split(",") if p.strip()]
                vlans[vid] = {
                    "id": vid,
                    "name": m_vb.group("name"),
                    "status": m_vb.group("status").lower(),
                    "ports": [normalize_if_name(p) for p in ports],
                }
            continue

        # Section exit
        if stripped == "!":
            current_if = None
            current_acl = None
            current_pool = None
            in_vty = False
            in_ospf = False
            continue

        # Global config lines
        if not line.startswith(" ") and not line.startswith("\t"):
            current_if = None
            current_acl = None
            current_pool = None
            in_vty = False
            in_ospf = False

            m_if = re.match(r"^interface\s+(\S+)", stripped, re.IGNORECASE)
            if m_if:
                name = normalize_if_name(m_if.group(1))
                current_if = interfaces.setdefault(name, ParsedInterface(name=name))
                continue

            m_vl = re.match(r"^vlan\s+(\d+)$", stripped, re.IGNORECASE)
            if m_vl:
                vid = int(m_vl.group(1))
                vlans.setdefault(vid, {"id": vid, "name": f"VLAN{vid}", "status": "active", "ports": []})
                continue

            m_acl = re.match(r"^ip access-list\s+(?:extended|standard)\s+(\S+)", stripped, re.IGNORECASE)
            if m_acl:
                current_acl = m_acl.group(1)
                acls.setdefault(current_acl, [])
                continue

            m_nacl = re.match(r"^access-list\s+(\S+)\s+(.+)$", stripped, re.IGNORECASE)
            if m_nacl:
                acls.setdefault(m_nacl.group(1), []).append(m_nacl.group(2).strip())
                continue

            m_pool = re.match(r"^ip dhcp pool\s+(.+)$", stripped, re.IGNORECASE)
            if m_pool:
                current_pool = m_pool.group(1).strip()
                dhcp_pools.setdefault(current_pool, {"name": current_pool, "network": None, "default_router": None, "dns_server": None})
                continue

            if re.match(r"^router ospf\s+\d+", stripped, re.IGNORECASE):
                in_ospf = True
                continue

            if re.match(r"^line vty\b", stripped, re.IGNORECASE):
                in_vty = True
                continue

            m_rt = re.match(r"^ip route\s+(.+)$", stripped, re.IGNORECASE)
            if m_rt:
                static_routes.append(m_rt.group(1).strip())
                continue

            m_nat = re.match(r"^ip nat inside source\s+(.+)$", stripped, re.IGNORECASE)
            if m_nat:
                nat_rules.append(m_nat.group(1).strip())
                continue

            if re.match(r"^no ip routing\b", stripped, re.IGNORECASE):
                services["ip_routing"] = False
                continue

            if re.match(r"^ip ssh version\b", stripped, re.IGNORECASE):
                services["ssh_enabled"] = True
                continue

            m_dom = re.match(r"^ip domain[- ]name\s+(\S+)", stripped, re.IGNORECASE)
            if m_dom:
                services["domain_name"] = m_dom.group(1)
                continue

            m_ns = re.match(r"^ip name-server\s+(.+)$", stripped, re.IGNORECASE)
            if m_ns:
                services["name_servers"].extend(m_ns.group(1).split())
                continue

            m_ntp = re.match(r"^ntp server\s+(\S+)", stripped, re.IGNORECASE)
            if m_ntp:
                services["ntp_servers"].append(m_ntp.group(1))
                continue

            m_log = re.match(r"^logging\s+(?:host\s+)?(\d{1,3}(?:\.\d{1,3}){3})", stripped, re.IGNORECASE)
            if m_log:
                services["logging_hosts"].append(m_log.group(1))
                continue

            continue

        # Indented sub-commands
        if current_if is not None:
            m_desc = re.match(r"^description\s+(.+)$", stripped, re.IGNORECASE)
            if m_desc:
                current_if.description = m_desc.group(1).strip()
            elif re.match(r"^shutdown$", stripped, re.IGNORECASE):
                current_if.shutdown = True
            elif re.match(r"^no shutdown$", stripped, re.IGNORECASE):
                current_if.shutdown = False
            elif (m_ip := re.match(r"^ip address\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})", stripped, re.IGNORECASE)):
                current_if.ip_address = m_ip.group(1)
                current_if.subnet_mask = m_ip.group(2)
            elif (m_swm := re.match(r"^switchport mode\s+(\S+)", stripped, re.IGNORECASE)):
                current_if.switchport_mode = m_swm.group(1).lower()
            elif (m_av := re.match(r"^switchport access vlan\s+(\d+)", stripped, re.IGNORECASE)):
                current_if.access_vlan = int(m_av.group(1))
            elif (m_tv := re.match(r"^switchport trunk allowed vlan\s+(?:add\s+)?(\S+)", stripped, re.IGNORECASE)):
                vl_list = parse_vlan_list(m_tv.group(1))
                current_if.trunk_allowed_vlans = sorted(set(current_if.trunk_allowed_vlans) | set(vl_list))
            elif (m_ag := re.match(r"^ip access-group\s+(\S+)\s+(in|out)", stripped, re.IGNORECASE)):
                if m_ag.group(2).lower() == "in":
                    current_if.access_group_in = m_ag.group(1)
                else:
                    current_if.access_group_out = m_ag.group(1)
            elif (m_natr := re.match(r"^ip nat\s+(inside|outside)", stripped, re.IGNORECASE)):
                current_if.nat_role = m_natr.group(1).lower()
            elif (m_enc := re.match(r"^encapsulation\s+(ppp|hdlc)", stripped, re.IGNORECASE)):
                current_if.encapsulation = m_enc.group(1).lower()
            elif re.match(r"^switchport port-security\b", stripped, re.IGNORECASE):
                current_if.port_security = True
            continue

        if current_acl is not None:
            acls[current_acl].append(stripped)
            continue

        if current_pool is not None:
            pool = dhcp_pools[current_pool]
            if (m_net := re.match(r"^network\s+(\d{1,3}(?:\.\d{1,3}){3}\s+\d{1,3}(?:\.\d{1,3}){3})", stripped, re.IGNORECASE)):
                pool["network"] = m_net.group(1)
            elif (m_dr := re.match(r"^default-router\s+(\S+)", stripped, re.IGNORECASE)):
                pool["default_router"] = m_dr.group(1)
            elif (m_ds := re.match(r"^dns-server\s+(.+)$", stripped, re.IGNORECASE)):
                pool["dns_server"] = m_ds.group(1).strip()
            continue

        if in_ospf:
            m_onet = re.match(r"^network\s+(.+)$", stripped, re.IGNORECASE)
            if m_onet:
                ospf_networks.append(m_onet.group(1).strip())
            continue

        if in_vty:
            m_tr = re.match(r"^transport input\s+(.+)$", stripped, re.IGNORECASE)
            if m_tr:
                vty_transports.extend(m_tr.group(1).lower().split())
            continue

    # Detect DHCP exhaustion keywords in raw text
    dhcp_exhausted = bool(re.search(r"(?:exhausted|no free addresses|0\s+available|ADDRESS_EXHAUSTION)", text, re.IGNORECASE))

    return {
        "hostname": hostname,
        "interfaces": {k: v.to_dict() for k, v in interfaces.items()},
        "vlans": vlans,
        "acls": acls,
        "ospf_networks": ospf_networks,
        "ospf_neighbors": ospf_neighbors,
        "static_routes": static_routes,
        "dhcp_pools": dhcp_pools,
        "dhcp_exhausted": dhcp_exhausted,
        "nat_rules": nat_rules,
        "vty_transports": sorted(set(vty_transports)),
        "services": services,
        "syslog_events": syslog_events,
        "ping_results": ping_results,
    }
