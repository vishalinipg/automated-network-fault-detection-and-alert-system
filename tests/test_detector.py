"""Automated tests for the Automated Network Fault Detection and Alert System."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from detector.database import FaultDatabase
from detector.engine import FaultDetectionEngine
from detector.parsers import parse_cisco_output, parse_syslog_line, parse_vlan_list
from detector.scenarios import SCENARIOS


BASELINE_DIR = Path(__file__).resolve().parent.parent / "packet_tracer" / "configs"


class TestParsers(unittest.TestCase):
    def test_parse_vlan_list(self) -> None:
        self.assertEqual(parse_vlan_list("10,20,30-32,99"), [10, 20, 30, 31, 32, 99])

    def test_parse_syslog_line(self) -> None:
        line = "%OSPF-5-ADJCHG: Process 1, Nbr 1.1.1.1 on Serial0/0/0 from FULL to DOWN"
        ev = parse_syslog_line(line)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["facility"], "OSPF")
        self.assertEqual(ev["severity"], 5)
        self.assertEqual(ev["mnemonic"], "ADJCHG")

    def test_parse_combined_output(self) -> None:
        sample = """
hostname Branch-R4
interface Serial0/0/0
 encapsulation hdlc
 no shutdown
!
Sending 5, 100-byte ICMP Echos to 8.8.8.8, timeout is 2 seconds:
Success rate is 0 percent (0/5)
"""
        parsed = parse_cisco_output(sample)
        self.assertEqual(parsed["hostname"], "Branch-R4")
        self.assertEqual(parsed["interfaces"]["Serial0/0/0"]["encapsulation"], "hdlc")
        self.assertEqual(parsed["ping_results"][0]["success_rate"], 0)


class TestFaultDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = FaultDatabase(Path(self._tmp.name) / "test.db")
        self.engine = FaultDetectionEngine(BASELINE_DIR, self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_healthy_baselines_produce_zero_faults(self) -> None:
        self.assertEqual(len(self.engine.baselines), 8)
        for cfg in BASELINE_DIR.glob("*.cfg"):
            res = self.engine.analyze_text(cfg.read_text(encoding="utf-8"), persist=False)
            self.assertEqual(res["fault_count"], 0, f"Expected 0 faults for {cfg.name}, got {res['findings']}")
            self.assertEqual(res["health_score"], 100)

    def test_all_builtin_scenarios_detected(self) -> None:
        expected_rules = {
            "incident_01_acl_payroll": "ACL-BLOCK-PAYROLL",
            "incident_02_wrong_vlan": "VLAN-DRIFT-MISMATCH",
            "incident_03_dc_link_down": "INTF-ADMIN-DOWN",
            "incident_04_student_acl_removed": "ACL-POLICY-MISSING",
            "incident_05_ospf_branch": "OSPF-NEIGHBOR-DEGRADED",
            "incident_06_ppp_hdlc": "WAN-ENCAP-MISMATCH",
            "incident_07_dhcp_exhausted": "DHCP-EXHAUSTED",
            "incident_08_dns_failure": "DNS-MISSING-IN-DHCP",
            "incident_09_default_route_missing": "ROUTE-MISSING",
            "incident_10_nat_missing": "NAT-MISSING",
            "incident_11_port_security": "SEC-PORT-VIOLATION",
            "incident_12_telnet_exposed": "SEC-TELNET-ENABLED",
            "incident_13_guest_acl_removed": "ACL-POLICY-MISSING",
            "incident_14_dc_router_failure": "INTF-ADMIN-DOWN",
        }
        self.assertEqual(len(SCENARIOS), 14)
        for sid, expected_rule in expected_rules.items():
            sc = SCENARIOS[sid]
            res = self.engine.analyze_text(
                sc["payload"],
                source=f"test:{sid}",
                baseline_device=sc["baseline_device"],
                persist=True,
            )
            found_rules = {f["rule_id"] for f in res["findings"]}
            self.assertIn(expected_rule, found_rules, f"Scenario {sid} missing {expected_rule}, got {found_rules}")
            self.assertLess(res["health_score"], 100)

    def test_syslog_ingest_and_resolve(self) -> None:
        out = self.engine.ingest_syslog(
            "HQ-DC-R2",
            "%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to down",
        )
        assert out is not None
        self.assertEqual(len(out["findings"]), 1)
        open_inc = self.db.list_incidents(status="open")
        self.assertEqual(len(open_inc), 1)
        self.assertTrue(self.db.resolve_incident(open_inc[0]["id"]))
        self.assertEqual(len(self.db.list_incidents(status="open")), 0)

    def test_duplicate_open_incidents_are_deduplicated(self) -> None:
        snippet = "hostname Branch-R4\ninterface Serial0/0/0\n encapsulation hdlc\n no shutdown\n"
        self.engine.analyze_text(snippet, source="first", baseline_device="Branch-R4", persist=True)
        self.engine.analyze_text(snippet, source="second", baseline_device="Branch-R4", persist=True)
        open_inc = self.db.list_incidents(status="open")
        self.assertEqual(len(open_inc), 1)


if __name__ == "__main__":
    unittest.main()
