"""Shared data models for audit findings and network assessment."""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass
class Finding:
    """Structured security finding used across demos, reports, and scoring."""
    finding_id: str
    title: str
    severity: str
    description: str
    impact: str = ""
    remediation: List[str] = field(default_factory=list)
    evidence: str = ""
    effort: str = ""
    timeline: str = ""
    category: str = "wireless"
    target: str = ""
    cve: str = ""
    references: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore
        return cls(**{k: v for k, v in data.items() if k in known})


def make_finding(
    finding_id: str,
    title: str,
    severity: str,
    description: str,
    impact: str = "",
    remediation: Optional[List[str]] = None,
    evidence: str = "",
    effort: str = "30 min",
    timeline: str = "Short-term",
    category: str = "wireless",
    target: str = "",
    cve: str = "",
) -> Finding:
    sev = severity.upper() if severity else "INFO"
    if sev not in SEVERITIES:
        sev = "INFO"
    return Finding(
        finding_id=finding_id,
        title=title,
        severity=sev,
        description=description,
        impact=impact,
        remediation=remediation or [],
        evidence=evidence,
        effort=effort,
        timeline=timeline,
        category=category,
        target=target,
        cve=cve,
    )


@dataclass
class AuditContext:
    """Accumulated audit state for the current session/target."""
    selected_ssid: str = ""
    findings: List[Finding] = field(default_factory=list)
    attack_results: Dict[str, bool] = field(default_factory=dict)
    last_risk: Optional[Dict[str, Any]] = None
    authorized: bool = False
    client_notes: str = ""

    def add_finding(self, finding: Finding):
        # Replace existing finding with same id for same target
        self.findings = [
            f for f in self.findings
            if not (f.finding_id == finding.finding_id and f.target == finding.target)
        ]
        self.findings.append(finding)

    def findings_as_dicts(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.findings]

    def by_severity(self) -> Dict[str, List[Finding]]:
        out = {s: [] for s in SEVERITIES}
        for f in self.findings:
            out.setdefault(f.severity, []).append(f)
        return out

    def clear_for_target(self, ssid: str = ""):
        if ssid:
            self.findings = [f for f in self.findings if f.target != ssid]
            self.attack_results = {
                k: v for k, v in self.attack_results.items() if ssid not in k
            }
        else:
            self.findings = []
            self.attack_results = {}
        self.last_risk = None
