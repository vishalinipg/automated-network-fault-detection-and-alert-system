"""All 14 built-in Incident Card scenarios for the Automated Network Fault Detection and Alert System."""

from __future__ import annotations

from typing import Any


SCENARIOS: dict[str, dict[str, Any]] = {
    "incident_01_acl_payroll": {
        "id": "incident_01_acl_payroll",
        "title": "Incident #1 — Finance Cannot Reach Payroll Server",
        "week": "Security / ACL",
        "severity": "high",
        "baseline_device": "HQ-R1",
        "ticket": "Finance users (Finance-PC, 10.10.10.10) reported they cannot access the Payroll Server (10.10.50.10), while Faculty and Students report normal connectivity.",
        "payload": """hostname HQ-R1
!
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 10.10.10.1 255.255.255.0
 ip access-group FINANCE_IN in
 no shutdown
!
ip access-list extended FINANCE_IN
 deny ip 10.10.10.0 0.0.0.255 host 10.10.50.10
 permit ip 10.10.10.0 0.0.0.255 any
!
Sending 5, 100-byte ICMP Echos to 10.10.50.10, timeout is 2 seconds:
Success rate is 0 percent (0/5)
%SEC-6-IPACCESSLOGP: list FINANCE_IN denied tcp 10.10.10.10(51234) -> 10.10.50.10(443), 5 packets
""",
    },
    "incident_02_wrong_vlan": {
        "id": "incident_02_wrong_vlan",
        "title": "Incident #2 — Finance Port Assigned to Wrong VLAN",
        "week": "Switching / VLAN",
        "severity": "high",
        "baseline_device": "HQ-SW1",
        "ticket": "Finance-PC on HQ-SW1 FastEthernet0/1 stopped receiving replies from its default gateway (10.10.10.1).",
        "payload": """hostname HQ-SW1
!
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 20,30,40,60,99
 no shutdown
!
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 30
 no shutdown
""",
    },
    "incident_03_dc_link_down": {
        "id": "incident_03_dc_link_down",
        "title": "Incident #3 — HQ-to-Data Center Link Down",
        "week": "Physical / Link",
        "severity": "critical",
        "baseline_device": "HQ-DC-R2",
        "ticket": "Users across all departments lost access to both Payroll-Srv (10.10.50.10) and Services-Srv (10.10.50.20).",
        "payload": """hostname HQ-DC-R2
!
interface GigabitEthernet0/0
 description Data Center Server Farm Switch DC-SW1 (VLAN 50)
 ip address 10.10.50.1 255.255.255.0
 shutdown
!
%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to administratively down
""",
    },
    "incident_04_student_acl_removed": {
        "id": "incident_04_student_acl_removed",
        "title": "Incident #4 — Student Isolation Policy Broken",
        "week": "Security / ACL",
        "severity": "high",
        "baseline_device": "HQ-R1",
        "ticket": "During a security check, Student-WiFi-PC (10.10.30.10) was able to ping Finance-PC (10.10.10.10).",
        "payload": """hostname HQ-R1
!
ip access-list extended ISOLATE_GUEST
 deny ip 10.10.60.0 0.0.0.255 10.10.0.0 0.0.255.255
 permit ip any any
!
interface GigabitEthernet0/0.30
 encapsulation dot1Q 30
 ip address 10.10.30.1 255.255.255.0
 no shutdown
""",
    },
    "incident_05_ospf_branch": {
        "id": "incident_05_ospf_branch",
        "title": "Incident #5 — Branch Campus Lost Connectivity to HQ",
        "week": "Routing / OSPF",
        "severity": "critical",
        "baseline_device": "HQ-R1",
        "ticket": "Branch-PC (192.168.100.10) can ping its gateway (192.168.100.1) but cannot reach any HQ subnet or Data Center server.",
        "payload": """hostname HQ-R1
!
router ospf 1
 router-id 1.1.1.1
 network 10.10.0.0 0.0.0.3 area 0
 network 10.10.10.0 0.0.0.255 area 0
!
Neighbor ID     Pri   State           Dead Time   Address         Interface
4.4.4.4           0   EXSTART/ -      00:00:32    10.20.0.2       Serial0/0/0
%OSPF-5-ADJCHG: Process 1, Nbr 4.4.4.4 on Serial0/0/0 from FULL to DOWN, Neighbor Down: Dead timer expired
""",
    },
    "incident_06_ppp_hdlc": {
        "id": "incident_06_ppp_hdlc",
        "title": "Incident #6 — Serial WAN Link Up/Down (PPP vs HDLC)",
        "week": "WAN / PPP-HDLC",
        "severity": "critical",
        "baseline_device": "Branch-R4",
        "ticket": "Branch-R4 Serial0/0/0 shows line status up and protocol down, and OSPF dropped to DOWN.",
        "payload": """hostname Branch-R4
!
interface Serial0/0/0
 ip address 10.20.0.2 255.255.255.252
 encapsulation hdlc
 no shutdown
""",
    },
    "incident_07_dhcp_exhausted": {
        "id": "incident_07_dhcp_exhausted",
        "title": "Incident #7 — DHCP Pool Exhausted on Finance Segment",
        "week": "Services / DHCP-DNS",
        "severity": "high",
        "baseline_device": "HQ-R1",
        "ticket": "Newly connected Finance computers receive 169.254.x.x APIPA addresses and cannot reach any internal resource.",
        "payload": """hostname HQ-R1
!
ip dhcp pool FINANCE_POOL
 network 10.10.10.0 255.255.255.0
 default-router 10.10.10.1
 dns-server 10.10.50.20
!
%DHCPD-4-ADDRESS_EXHAUSTION: Pool FINANCE_POOL exhausted, 0 available addresses remaining
""",
    },
    "incident_08_dns_failure": {
        "id": "incident_08_dns_failure",
        "title": "Incident #8 — Domain Resolution Failure (DNS Down)",
        "week": "Services / DHCP-DNS",
        "severity": "medium",
        "baseline_device": "HQ-R1",
        "ticket": "Users can open http://10.10.50.10, but opening http://payroll.enterprise.local fails with Host Name Unresolved.",
        "payload": """hostname HQ-R1
!
ip dhcp pool FINANCE_POOL
 network 10.10.10.0 255.255.255.0
 default-router 10.10.10.1
""",
    },
    "incident_09_default_route_missing": {
        "id": "incident_09_default_route_missing",
        "title": "Incident #9 — Corporate Internet Down (Default Route Deleted)",
        "week": "Routing / Default",
        "severity": "high",
        "baseline_device": "HQ-Edge-R3",
        "ticket": "Internal HQ and Branch pings work normally, but no user can reach Internet-Web-Srv (8.8.8.8).",
        "payload": """hostname HQ-Edge-R3
!
interface GigabitEthernet0/0
 ip address 203.0.113.2 255.255.255.252
 ip nat outside
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.10.0.6 255.255.255.252
 ip nat inside
 no shutdown
!
router ospf 1
 network 10.10.0.4 0.0.0.3 area 0
!
ip nat inside source list 1 interface GigabitEthernet0/0 overload
!
Sending 5, 100-byte ICMP Echos to 8.8.8.8, timeout is 2 seconds:
Success rate is 0 percent (0/5)
""",
    },
    "incident_10_nat_missing": {
        "id": "incident_10_nat_missing",
        "title": "Incident #10 — NAT/PAT Translation Failure",
        "week": "NAT / Internet",
        "severity": "high",
        "baseline_device": "HQ-Edge-R3",
        "ticket": "HQ-Edge-R3 can ping 8.8.8.8, but internal PCs (Finance-PC, Guest-WiFi-PC) cannot reach 8.8.8.8.",
        "payload": """hostname HQ-Edge-R3
!
interface GigabitEthernet0/0
 ip address 203.0.113.2 255.255.255.252
 ip nat outside
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.10.0.6 255.255.255.252
 ip nat inside
 no shutdown
!
router ospf 1
 network 10.10.0.4 0.0.0.3 area 0
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
""",
    },
    "incident_11_port_security": {
        "id": "incident_11_port_security",
        "title": "Incident #11 — Unauthorized Device Connected to Switch Port",
        "week": "Security / Layer 2",
        "severity": "high",
        "baseline_device": "HQ-SW1",
        "ticket": "An alert reported an unknown MAC address plugged into HQ-SW1 FastEthernet0/3 (Student-WiFi-PC port).",
        "payload": """hostname HQ-SW1
!
interface FastEthernet0/3
 switchport mode access
 switchport access vlan 30
 switchport port-security
 no shutdown
!
%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 000c.29ab.cd12 on port FastEthernet0/3.
""",
    },
    "incident_12_telnet_exposed": {
        "id": "incident_12_telnet_exposed",
        "title": "Incident #12 — Unencrypted Telnet Exposed on Edge/ISP Router",
        "week": "Security / SSH",
        "severity": "medium",
        "baseline_device": "ISP-Router",
        "ticket": "During a routine security audit, an administrator logged into ISP-Router over plaintext Telnet (TCP 23).",
        "payload": """hostname ISP-Router
!
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 ip address 8.8.8.1 255.255.255.0
 no shutdown
!
line vty 0 4
 transport input telnet ssh
 login local
""",
    },
    "incident_13_guest_acl_removed": {
        "id": "incident_13_guest_acl_removed",
        "title": "Incident #13 — Guest Wi-Fi Able to Reach Internal Servers",
        "week": "Security / ACL",
        "severity": "high",
        "baseline_device": "HQ-R1",
        "ticket": "A visitor on Guest-WiFi-PC (10.10.60.10) successfully accessed http://10.10.50.10 (Payroll-Srv).",
        "payload": """hostname HQ-R1
!
ip access-list extended ISOLATE_STUDENTS
 deny ip 10.10.30.0 0.0.0.255 10.10.10.0 0.0.0.255
 permit ip any any
!
interface GigabitEthernet0/0.60
 encapsulation dot1Q 60
 ip address 10.10.60.1 255.255.255.0
 no shutdown
""",
    },
    "incident_14_dc_router_failure": {
        "id": "incident_14_dc_router_failure",
        "title": "Incident #14 — Total Data Center Router Failure (Disaster Recovery)",
        "week": "Disaster Recovery",
        "severity": "critical",
        "baseline_device": "HQ-DC-R2",
        "ticket": "HQ-DC-R2 experienced a major outage (Gi0/0 administratively down, Gi0/1 down). All Data Center services (Payroll-Srv, Services-Srv) are offline.",
        "payload": """hostname HQ-DC-R2
!
Interface                  IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0         10.10.50.1      YES NVRAM  administratively down down
GigabitEthernet0/1         10.10.0.2       YES NVRAM  down                  down
!
%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to administratively down
Sending 5, 100-byte ICMP Echos to 10.10.50.10, timeout is 2 seconds:
Success rate is 0 percent (0/5)
""",
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "title": s["title"],
            "week": s["week"],
            "severity": s["severity"],
            "ticket": s["ticket"],
            "baseline_device": s["baseline_device"],
        }
        for s in SCENARIOS.values()
    ]
