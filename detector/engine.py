"""High-level analysis pipeline connecting parsers, baselines, rules, and database."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .database import FaultDatabase
from .parsers import parse_cisco_output, parse_syslog_line
from .rules import evaluate_device_faults


SEVERITY_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


class FaultDetectionEngine:
    def __init__(self, baseline_dir: Path, db: FaultDatabase) -> None:
        self.baseline_dir = baseline_dir
        self.db = db
        self.baselines: dict[str, dict[str, Any]] = {}
        self.load_baselines()

    def load_baselines(self) -> None:
        self.baselines.clear()
        if not self.baseline_dir.exists():
            return
        for cfg in sorted(self.baseline_dir.glob("*.cfg")):
            parsed = parse_cisco_output(cfg.read_text(encoding="utf-8", errors="replace"))
            host = parsed.get("hostname") or cfg.stem
            self.baselines[host] = parsed

    def analyze_text(
        self,
        raw_text: str,
        source: str = "cli-upload",
        baseline_device: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        parsed = parse_cisco_output(raw_text)
        host = parsed.get("hostname", "Unknown-Device")
        b_key = baseline_device or host
        baseline = self.baselines.get(b_key)

        findings = evaluate_device_faults(parsed, baseline=baseline)
        score = self.compute_health_score(findings)

        if persist:
            if parsed.get("syslog_events"):
                for ev in parsed["syslog_events"]:
                    self.db.add_syslog(host, ev)
            if findings:
                self.db.add_incidents(findings, source=source)
            summary = f"{host}: {len(findings)} fault(s) detected" if findings else f"{host}: healthy (0 faults)"
            self.db.record_scan(source=source, health_score=score, fault_count=len(findings), summary=summary)

        return {
            "device": host,
            "baseline_matched": b_key if baseline else None,
            "health_score": score,
            "fault_count": len(findings),
            "findings": findings,
            "parsed_summary": {
                "interfaces": len(parsed.get("interfaces", {})),
                "vlans": len(parsed.get("vlans", {})),
                "acls": len(parsed.get("acls", {})),
                "ospf_networks": len(parsed.get("ospf_networks", [])),
                "ospf_neighbors": len(parsed.get("ospf_neighbors", [])),
                "syslog_events": len(parsed.get("syslog_events", [])),
                "ping_results": len(parsed.get("ping_results", [])),
            },
        }

    def ingest_syslog(self, source_ip: str, raw_line: str) -> dict[str, Any] | None:
        event = parse_syslog_line(raw_line)
        if not event:
            event = {
                "raw": raw_line.strip(),
                "facility": "SYSLOG",
                "severity": 5,
                "mnemonic": "INFO",
                "message": raw_line.strip(),
            }
        self.db.add_syslog(source_ip, event)
        # Also run rule detection on the incoming syslog line
        parsed = parse_cisco_output(f"hostname {source_ip}\n{raw_line}")
        findings = evaluate_device_faults(parsed)
        if findings:
            self.db.add_incidents(findings, source="live-syslog")
        return {"event": event, "findings": findings}

    @staticmethod
    def compute_health_score(incidents: list[dict[str, Any]]) -> int:
        penalty = sum(SEVERITY_PENALTY.get(i.get("severity", "medium"), 10) for i in incidents)
        return max(0, 100 - penalty)
