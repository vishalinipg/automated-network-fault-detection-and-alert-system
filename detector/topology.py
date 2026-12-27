"""Cisco Packet Tracer topology model for the Automated Network Fault Detection and Alert System."""

from __future__ import annotations

from typing import Any


TOPOLOGY_NODES: list[dict[str, Any]] = [
    # External / ISP (ISP-Router centered on spine x=616)
    {"id": "ISP-Router", "label": "ISP-Router", "role": "cloud", "ip": "203.0.113.1", "x": 616, "y": 78},
    {"id": "Internet-Web-Srv", "label": "Internet-Web", "role": "server", "ip": "8.8.8.8/24", "x": 836, "y": 78},
    # Core / Edge spine (all aligned at x=616)
    {"id": "HQ-Edge-R3", "label": "HQ-Edge-R3", "role": "router", "ip": "203.0.113.2", "x": 616, "y": 198},
    {"id": "HQ-R1", "label": "HQ-R1", "role": "router", "ip": "10.10.0.1", "x": 616, "y": 298},
    # Data Center (centered at x=151)
    {"id": "HQ-DC-R2", "label": "HQ-DC-R2", "role": "router", "ip": "10.10.50.1", "x": 151, "y": 298},
    {"id": "DC-SW1", "label": "DC-SW1", "role": "l3switch", "ip": "2960-24TT", "x": 151, "y": 404},
    {"id": "Payroll-Srv", "label": "Payroll-Srv", "role": "server", "ip": "10.10.50.10", "x": 86, "y": 510},
    {"id": "Services-Srv", "label": "Services-Srv", "role": "server", "ip": "10.10.50.20", "x": 216, "y": 510},
    # HQ Campus Access (symmetrical around x=616)
    {"id": "HQ-SW1", "label": "HQ-SW1", "role": "l3switch", "ip": "2960-24TT", "x": 616, "y": 404},
    {"id": "Finance-PC", "label": "Finance (V10)", "role": "endpoint", "ip": "10.10.10.10", "x": 368, "y": 510},
    {"id": "Faculty-WiFi-PC", "label": "Faculty (V20)", "role": "wireless", "ip": "10.10.20.10", "x": 492, "y": 510},
    {"id": "Student-WiFi-PC", "label": "Student (V30)", "role": "wireless", "ip": "10.10.30.10", "x": 616, "y": 510},
    {"id": "IoT-CCTV-PC", "label": "IoT/CCTV (V40)", "role": "iot", "ip": "10.10.40.10", "x": 740, "y": 510},
    {"id": "Guest-WiFi-PC", "label": "Guest (V60)", "role": "wireless", "ip": "10.10.60.10", "x": 864, "y": 510},
    # Branch Campus (centered at x=1036)
    {"id": "Branch-R4", "label": "Branch-R4", "role": "router", "ip": "10.20.0.2", "x": 1036, "y": 298},
    {"id": "Branch-SW1", "label": "Branch-SW1", "role": "l3switch", "ip": "2960-24TT", "x": 1036, "y": 404},
    {"id": "Branch-PC", "label": "Branch-PC", "role": "endpoint", "ip": "192.168.100.10", "x": 1036, "y": 510},
]

TOPOLOGY_LINKS: list[dict[str, str]] = [
    {"from": "Internet-Web-Srv", "to": "ISP-Router", "label": "8.8.8.0/24"},
    {"from": "ISP-Router", "to": "HQ-Edge-R3", "label": "NAT / PAT"},
    {"from": "HQ-Edge-R3", "to": "HQ-R1", "label": "OSPF"},
    {"from": "HQ-R1", "to": "HQ-DC-R2", "label": "OSPF"},
    {"from": "HQ-R1", "to": "Branch-R4", "label": "PPP + OSPF"},
    {"from": "HQ-DC-R2", "to": "DC-SW1", "label": "V50"},
    {"from": "DC-SW1", "to": "Payroll-Srv", "label": "Fa0/1"},
    {"from": "DC-SW1", "to": "Services-Srv", "label": "Fa0/2"},
    {"from": "HQ-R1", "to": "HQ-SW1", "label": "Trunk"},
    {"from": "HQ-SW1", "to": "Finance-PC", "label": "V10"},
    {"from": "HQ-SW1", "to": "Faculty-WiFi-PC", "label": "V20"},
    {"from": "HQ-SW1", "to": "Student-WiFi-PC", "label": "V30"},
    {"from": "HQ-SW1", "to": "IoT-CCTV-PC", "label": "V40"},
    {"from": "HQ-SW1", "to": "Guest-WiFi-PC", "label": "V60"},
    {"from": "Branch-R4", "to": "Branch-SW1", "label": "Gi0/0"},
    {"from": "Branch-SW1", "to": "Branch-PC", "label": "Fa0/1"},
]

SUBNET_TABLE: list[dict[str, str]] = [
    {"segment": "Finance (VLAN 10)", "subnet": "10.10.10.0/24", "gateway": "10.10.10.1", "protocol": "DHCP + PortSec + ACL", "layer": "Access"},
    {"segment": "Faculty Wi-Fi (VLAN 20)", "subnet": "10.10.20.0/24", "gateway": "10.10.20.1", "protocol": "DHCP + OSPF", "layer": "Wireless Seg"},
    {"segment": "Student Wi-Fi (VLAN 30)", "subnet": "10.10.30.0/24", "gateway": "10.10.30.1", "protocol": "DHCP + ISOLATE_STUDENTS", "layer": "Wireless Seg"},
    {"segment": "IoT / CCTV (VLAN 40)", "subnet": "10.10.40.0/24", "gateway": "10.10.40.1", "protocol": "DHCP + OSPF", "layer": "Smart Campus"},
    {"segment": "Servers (VLAN 50)", "subnet": "10.10.50.0/24", "gateway": "10.10.50.1", "protocol": "Payroll, DNS, NTP, Syslog", "layer": "Data Center"},
    {"segment": "Guest Wi-Fi (VLAN 60)", "subnet": "10.10.60.0/24", "gateway": "10.10.60.1", "protocol": "DHCP + ISOLATE_GUEST", "layer": "Guest Seg"},
    {"segment": "Branch LAN", "subnet": "192.168.100.0/24", "gateway": "192.168.100.1", "protocol": "PPP + CHAP + OSPF", "layer": "Branch Site"},
    {"segment": "ISP / NAT Edge", "subnet": "203.0.113.0/30", "gateway": "203.0.113.1", "protocol": "Default Route + NAT/PAT", "layer": "Internet Edge"},
]


def get_topology(open_incidents: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return topology enriched with live node/link health derived from open incidents."""
    severity_rank = {"ok": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    node_status: dict[str, str] = {n["id"]: "ok" for n in TOPOLOGY_NODES}
    node_faults: dict[str, int] = {n["id"]: 0 for n in TOPOLOGY_NODES}

    for inc in open_incidents or []:
        sev = inc.get("severity", "medium")
        for node_id in inc.get("impacted_nodes", []):
            if node_id in node_status:
                node_faults[node_id] += 1
                if severity_rank.get(sev, 2) > severity_rank.get(node_status[node_id], 0):
                    node_status[node_id] = sev

    nodes = []
    for n in TOPOLOGY_NODES:
        enriched = dict(n)
        enriched["status"] = node_status[n["id"]]
        enriched["fault_count"] = node_faults[n["id"]]
        nodes.append(enriched)

    links = []
    for link in TOPOLOGY_LINKS:
        s1 = node_status.get(link["from"], "ok")
        s2 = node_status.get(link["to"], "ok")
        worst = s1 if severity_rank.get(s1, 0) >= severity_rank.get(s2, 0) else s2
        enriched_link = dict(link)
        enriched_link["status"] = worst if worst in ("critical", "high") else "ok"
        links.append(enriched_link)

    return {"nodes": nodes, "links": links, "subnets": SUBNET_TABLE}
