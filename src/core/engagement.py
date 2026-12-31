"""Local, operator-declared scope and evidence for non-disruptive Wi-Fi audits."""

import json
import os
import ipaddress
import re
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from core.network_utils import normalize_mac


CHECK_CATALOG = {
    "wireless.authentication": "Wi-Fi authentication (passive)",
    "wireless.tkip": "TKIP cipher (passive)",
    "wireless.cipher": "Missing Wi-Fi cipher details (passive)",
    "wireless.credential_pattern": "Owner-provided key: local weak-pattern check (opt-in)",
    "wireless.credential_breach": "Owner-provided key: public breach match (opt-in)",
    "wireless.offline_pmkid_match": "WPA2-Personal PMKID: bounded offline candidate check (opt-in)",
    "wireless.wps": "WPS configuration (requires validated integration)",
    "wireless.pmf": "Protected management frames (requires validated integration)",
    "router.configuration": "Router configuration (requires owned-device integration)",
    "external.exposure": "External exposure (requires domain/IP authorization)",
}
PASSIVE_CHECKS = ("wireless.authentication", "wireless.tkip", "wireless.cipher")
CREDENTIAL_CHECKS = ("wireless.credential_pattern", "wireless.credential_breach",
                     "wireless.offline_pmkid_match")
LOCAL_CHECKS = {
    "repository": ("source.credential_pattern", "source.unsafe_pattern", "source.dependencies"),
    "logs": ("log.auth_failures", "log.error_burst"),
}
DOMAIN_CHECKS = ("domain.dns", "domain.tls")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(value):
    """Accept exact public DNS names, never URLs, wildcards, IPs or local names."""
    try:
        domain = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, AttributeError):
        raise ValueError("Invalid domain") from None
    if (len(domain) > 253 or len(domain) < 4 or "." not in domain
            or domain.endswith((".local", ".internal", ".test", ".invalid", ".example", ".onion"))
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                       for part in domain.split("."))):
        raise ValueError("Only exact public DNS names are supported")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("IP addresses cannot be added as domain targets")


@dataclass
class Engagement:
    organization: str
    operator: str
    ssids: list[str]
    bssids: list[str]
    expires_at: str
    id: str = field(default_factory=lambda: uuid4().hex)
    created_at: str = field(default_factory=utc_now)
    targets: dict[str, list[str]] = field(default_factory=dict)
    excluded_bssids: list[str] = field(default_factory=list)
    folders: dict[str, list[str]] = field(default_factory=dict)
    domains: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.organization.strip() or not self.operator.strip():
            raise ValueError("Organization and authorized operator are required")
        if not self.ssids and not self.folders and not self.domains:
            raise ValueError("At least one wireless, folder or domain target is required")
        if bool(self.ssids) != bool(self.bssids):
            raise ValueError("Wireless SSID and BSSID must be specified together")
        if any(not s or not s.strip() for s in self.ssids):
            raise ValueError("SSID cannot be empty")
        if any(not normalize_mac(b) for b in self.bssids):
            raise ValueError("Invalid BSSID")
        self.bssids = [normalize_mac(b) for b in self.bssids]
        if not self.targets and self.ssids:
            if len(self.ssids) != 1:
                raise ValueError("Legacy multi-SSID scope cannot be mapped safely")
            self.targets = {self.ssids[0]: list(self.bssids)}
        self.targets = {
            ssid: [normalize_mac(b) for b in bssids]
            for ssid, bssids in self.targets.items()
        }
        if (set(self.targets) != set(self.ssids)
                or any(not bssids or any(not b for b in bssids)
                       for bssids in self.targets.values())
                or len([b for bssids in self.targets.values() for b in bssids])
                   != len({b for bssids in self.targets.values() for b in bssids})
                or {b for bssids in self.targets.values() for b in bssids} != set(self.bssids)):
            raise ValueError("Target mapping must match authorized SSIDs and BSSIDs")
        if any(not normalize_mac(b) for b in self.excluded_bssids):
            raise ValueError("Invalid excluded BSSID")
        self.excluded_bssids = [normalize_mac(b) for b in self.excluded_bssids]
        if any(kind not in LOCAL_CHECKS or not isinstance(paths, list)
               or any(not isinstance(path, str) or not Path(path).is_absolute()
                      for path in paths)
               for kind, paths in self.folders.items()):
            raise ValueError("Invalid local folder scope")
        self.domains = [normalize_domain(d) for d in self.domains]
        self.excluded_domains = [normalize_domain(d) for d in self.excluded_domains]
        expiry = datetime.fromisoformat(self.expires_at)
        if expiry.tzinfo is None or expiry.utcoffset() is None:
            raise ValueError("Expiry must include a timezone")

    def authorized_bssids(self, ssid):
        return set(self.targets.get(ssid, [])) - set(self.excluded_bssids)

    def permits_folder(self, folder, kind):
        return (kind in LOCAL_CHECKS
                and str(folder) in self.folders.get(kind, [])
                and datetime.fromisoformat(self.expires_at) > datetime.now(timezone.utc))

    def permits_domain(self, domain):
        return (domain in self.domains and domain not in self.excluded_domains
                and datetime.fromisoformat(self.expires_at) > datetime.now(timezone.utc))

    def permits(self, network):
        if datetime.fromisoformat(self.expires_at) <= datetime.now(timezone.utc):
            return False
        if not isinstance(network, dict) or network.get("ssid") not in self.targets:
            return False
        observed = {normalize_mac(b.get("bssid", "")) for b in network.get("bssids", [])}
        return bool(observed.intersection(self.authorized_bssids(network["ssid"])))


@dataclass
class Assessment:
    check_id: str
    target: str
    bssid: str
    outcome: str
    evidence: str
    recommendation: str = ""
    severity: str = "INFO"
    owner: str = ""
    due_date: str = ""
    status: str = "open"
    id: str = field(default_factory=lambda: uuid4().hex)
    recorded_at: str = field(default_factory=utc_now)
    reviewer: str = ""
    review_evidence: str = ""
    review_decision: str = ""
    reviewed_at: str = ""
    asset_kind: str = "wireless"


class EngagementStore:
    """The local record is not proof of asset ownership or a trusted RoE."""

    def __init__(self, root=None):
        root = root or Path(os.environ.get("LOCALAPPDATA", Path.home())) / "NetworkSecurityAuditor"
        self.root = Path(root)
        self.engagement = None
        self.assessments = []
        self.assets = {}
        self.plan = {}
        self.plan_revision = 0

    def create(self, organization, operator, ssid, bssid, expires_at):
        engagement = Engagement(organization, operator, [ssid], [bssid], expires_at)
        self.engagement = engagement
        self.assessments = []
        self.assets = {}
        self.plan = {}
        self.plan_revision = 0
        self._sync_plan()
        self.save()
        return engagement

    def create_local(self, organization, operator, folder, kind, expires_at):
        canonical = self._canonical_folder(folder)
        if kind not in LOCAL_CHECKS:
            raise ValueError("Unsupported local target type")
        engagement = Engagement(organization, operator, [], [], expires_at,
                                folders={kind: [canonical]})
        self.engagement = engagement
        self.assessments = []
        self.assets = {}
        self.plan = {}
        self.plan_revision = 0
        self._sync_plan()
        self.save()
        return engagement

    def create_domain(self, organization, operator, domain, expires_at):
        engagement = Engagement(organization, operator, [], [], expires_at,
                                domains=[normalize_domain(domain)])
        self.engagement = engagement
        self.assessments = []
        self.assets = {}
        self.plan = {}
        self.plan_revision = 0
        self._sync_plan()
        self.save()
        return engagement

    @staticmethod
    def _canonical_folder(folder):
        path = Path(folder).expanduser()
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
            raise ValueError("Linked folders cannot be added to scope")
        canonical = path.resolve(strict=True)
        if not canonical.is_dir():
            raise ValueError("Local target must be an existing folder")
        return str(canonical)

    def add_folder(self, folder, kind):
        if not self.engagement or datetime.fromisoformat(self.engagement.expires_at) <= datetime.now(timezone.utc):
            raise PermissionError("Active engagement required")
        if kind not in LOCAL_CHECKS:
            raise ValueError("Unsupported local target type")
        canonical = self._canonical_folder(folder)
        paths = self.engagement.folders.setdefault(kind, [])
        if canonical not in paths:
            paths.append(canonical)
            self._sync_plan()
            self.save()
        return canonical

    def add_domain(self, domain):
        if not self.engagement or datetime.fromisoformat(self.engagement.expires_at) <= datetime.now(timezone.utc):
            raise PermissionError("Active engagement required")
        canonical = normalize_domain(domain)
        if canonical in self.engagement.excluded_domains:
            raise ValueError("Domain is excluded")
        if canonical not in self.engagement.domains:
            self.engagement.domains.append(canonical)
            self._sync_plan()
            self.save()
        return canonical

    def exclude_domain(self, domain):
        if not self.engagement:
            raise ValueError("No engagement selected")
        canonical = normalize_domain(domain)
        if canonical not in self.engagement.excluded_domains:
            self.engagement.excluded_domains.append(canonical)
            self._sync_plan()
            self.save()

    def add_target(self, ssid, bssid):
        if not self.engagement or datetime.fromisoformat(self.engagement.expires_at) <= datetime.now(timezone.utc):
            raise PermissionError("Active engagement required")
        mac = normalize_mac(bssid)
        if not ssid or not ssid.strip() or not mac or mac in self.engagement.excluded_bssids:
            raise ValueError("Valid, non-excluded SSID and BSSID required")
        if mac in self.engagement.bssids and mac not in self.engagement.targets.get(ssid, []):
            raise ValueError("BSSID already assigned to a different SSID")
        if mac in self.engagement.targets.get(ssid, []):
            return
        self.engagement.targets.setdefault(ssid, []).append(mac)
        if ssid not in self.engagement.ssids:
            self.engagement.ssids.append(ssid)
        self.engagement.bssids.append(mac)
        self._sync_plan()
        self.save()

    def exclude_bssid(self, bssid):
        if not self.engagement:
            raise ValueError("No engagement selected")
        mac = normalize_mac(bssid)
        if not mac:
            raise ValueError("Invalid BSSID")
        if mac not in self.engagement.excluded_bssids:
            self.engagement.excluded_bssids.append(mac)
            self._sync_plan()
            self.save()

    def _sync_plan(self):
        if not self.engagement:
            return
        desired = {
            f"{bssid}/{check}": {
                "ssid": ssid, "bssid": bssid, "check_id": check,
                "status": "pending", "assessment_id": "",
            }
            for ssid in self.engagement.ssids
            for bssid in sorted(self.engagement.authorized_bssids(ssid))
            for check in PASSIVE_CHECKS
        }
        for kind, paths in self.engagement.folders.items():
            for path in paths:
                for check in LOCAL_CHECKS[kind]:
                    desired[f"local:{path}|{check}"] = {
                        "ssid": path, "bssid": "", "check_id": check,
                        "kind": kind, "status": "pending", "assessment_id": "",
                    }
        for domain in self.engagement.domains:
            if domain in self.engagement.excluded_domains:
                continue
            for check in DOMAIN_CHECKS:
                desired[f"domain:{domain}|{check}"] = {
                    "ssid": domain, "bssid": "", "check_id": check,
                    "kind": "domain", "status": "pending", "assessment_id": "",
                }
        updated = {key: self.plan.get(key, value) for key, value in desired.items()}
        if updated != self.plan:
            self.plan = updated
            self.plan_revision += 1

    def load(self, engagement_id):
        if not engagement_id.isalnum():
            raise ValueError("Invalid engagement ID")
        path = self.root / f"{engagement_id}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.engagement = Engagement(**data["engagement"])
        self.assessments = [Assessment(**item) for item in data["assessments"]]
        self.assets = data.get("assets", {})
        self.plan = data.get("plan", {})
        self.plan_revision = data.get("plan_revision", 0)
        self._sync_plan()
        return self.engagement

    def save(self):
        if not self.engagement:
            raise ValueError("No engagement selected")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.root / f"{self.engagement.id}.json"
        payload = {
            "engagement": asdict(self.engagement),
            "assessments": [asdict(item) for item in self.assessments],
            "assets": self.assets,
            "plan": self.plan,
            "plan_revision": self.plan_revision,
        }
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.root, suffix=".tmp", delete=False
        ) as handle:
            temp_path = Path(handle.name)
            json.dump(payload, handle, indent=2)
        try:
            for attempt in range(5):
                try:
                    os.replace(temp_path, path)
                    break
                except PermissionError:
                    if os.name != "nt" or attempt == 4:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        finally:
            temp_path.unlink(missing_ok=True)

    def record(self, assessment):
        if assessment.outcome not in {"confirmed", "not_detected", "inconclusive", "error", "observed"}:
            raise ValueError("Invalid outcome")
        if not self.engagement:
            raise ValueError("No engagement selected")
        if assessment.asset_kind == "wireless":
            if assessment.check_id not in PASSIVE_CHECKS + CREDENTIAL_CHECKS:
                raise ValueError("Unsupported wireless check")
            authorized = assessment.bssid in self.engagement.authorized_bssids(assessment.target)
            key = f"{assessment.bssid}/{assessment.check_id}"
        elif assessment.asset_kind in LOCAL_CHECKS:
            if assessment.check_id not in LOCAL_CHECKS[assessment.asset_kind]:
                raise ValueError("Unsupported local check")
            authorized = self.engagement.permits_folder(assessment.target, assessment.asset_kind)
            key = f"local:{assessment.target}|{assessment.check_id}"
        elif assessment.asset_kind == "domain":
            if assessment.check_id not in DOMAIN_CHECKS:
                raise ValueError("Unsupported domain check")
            authorized = self.engagement.permits_domain(assessment.target)
            key = f"domain:{assessment.target}|{assessment.check_id}"
        else:
            raise ValueError("Unsupported asset type")
        if (not authorized
                or datetime.fromisoformat(self.engagement.expires_at) <= datetime.now(timezone.utc)):
            raise PermissionError("Cannot record an out-of-scope or expired assessment")
        for old in self.assessments:
            if (old.check_id == assessment.check_id and old.bssid == assessment.bssid
                    and old.target == assessment.target):
                if old.status == "awaiting_retest" and assessment.outcome in {"not_detected", "observed"}:
                    old.status = "verified_fixed"
                elif old.status == "awaiting_retest":
                    old.status = "open"
        self.assessments.append(assessment)
        if assessment.check_id in CREDENTIAL_CHECKS and key not in self.plan:
            self.plan[key] = {
                "ssid": assessment.target, "bssid": assessment.bssid,
                "check_id": assessment.check_id, "status": "pending", "assessment_id": "",
            }
        if key in self.plan:
            self.plan[key] = {
                **self.plan[key],
                "status": ("blocked" if assessment.outcome in {"error", "inconclusive"}
                           else "completed"),
                "assessment_id": assessment.id,
            }
            self.plan_revision += 1
        self.save()

    def observe(self, network):
        if not self.engagement or not self.engagement.permits(network):
            raise PermissionError("Cannot inventory an unapproved or expired asset")
        for bssid in network.get("bssids", []):
            mac = normalize_mac(bssid.get("bssid", ""))
            if mac not in self.engagement.authorized_bssids(network["ssid"]):
                continue
            self.assets[mac] = {
                "ssid": network["ssid"],
                "authentication": network.get("authentication", ""),
                "encryption": network.get("encryption", ""),
                "signal": bssid.get("signal", ""),
                "channel": bssid.get("channel", ""),
                "last_seen": utc_now(),
            }
        self.save()

    def mark_for_retest(self, assessment_id, owner, due_date=""):
        for assessment in self.assessments:
            if assessment.id == assessment_id and assessment.outcome == "confirmed":
                if assessment.review_decision != "verified":
                    raise ValueError("A different reviewer must verify the finding before remediation tracking")
                if not owner.strip():
                    raise ValueError("An owner is required")
                assessment.owner = owner
                assessment.due_date = due_date
                assessment.status = "awaiting_retest"
                self.save()
                return assessment
        raise ValueError("Confirmed finding not found")

    def review(self, assessment_id, reviewer, decision, evidence):
        if not self.engagement:
            raise ValueError("No engagement selected")
        if decision not in {"verified", "rejected"} or not reviewer.strip() or not evidence.strip():
            raise ValueError("Reviewer, decision and review evidence are required")
        if reviewer.strip().casefold() == self.engagement.operator.strip().casefold():
            raise ValueError("The assessment operator cannot verify their own finding")
        for assessment in self.assessments:
            if assessment.id == assessment_id and assessment.outcome == "confirmed":
                if assessment.review_decision:
                    raise ValueError("Finding has already been reviewed")
                assessment.reviewer = reviewer.strip()
                assessment.review_decision = decision
                assessment.review_evidence = evidence.strip()
                assessment.reviewed_at = utc_now()
                self.save()
                return assessment
        raise ValueError("Confirmed finding not found")

    def coverage(self):
        latest = {}
        for item in self.assessments:
            latest[(item.bssid, item.check_id)] = item.outcome
        return {
            bssid: {check: latest.get((bssid, check), "not_tested") for check in CHECK_CATALOG}
            for bssid in self.engagement.bssids if bssid not in self.engagement.excluded_bssids
        } if self.engagement else {}

    def local_coverage(self):
        if not self.engagement:
            return {}
        latest = {(a.target, a.check_id): a.outcome for a in self.assessments
                  if a.asset_kind in LOCAL_CHECKS}
        return {
            f"{kind}:{path}": {check: latest.get((path, check), "not_tested")
                   for check in LOCAL_CHECKS[kind]}
            for kind, paths in self.engagement.folders.items() for path in paths
        }

    def domain_coverage(self):
        if not self.engagement:
            return {}
        latest = {(a.target, a.check_id): a.outcome for a in self.assessments
                  if a.asset_kind == "domain"}
        return {domain: {check: latest.get((domain, check), "not_tested")
                         for check in DOMAIN_CHECKS}
                for domain in self.engagement.domains
                if domain not in self.engagement.excluded_domains}

    def current_assessments(self):
        """One current result per asset and check; older results remain in the audit trail."""
        latest = {}
        for item in self.assessments:
            latest[(item.asset_kind, item.target, item.bssid, item.check_id)] = item
        return list(latest.values())

    def handoff(self):
        """Context for a separately authorized Decepticon engagement, never a RoE."""
        if not self.engagement:
            raise ValueError("No engagement selected")
        active_targets = {
            ssid: sorted(self.engagement.authorized_bssids(ssid))
            for ssid in self.engagement.ssids
        }
        return {
            "format": "network-security-auditor-context-v1",
            "not_authorization": True,
            "notice": "Informational only. Provision and approve scope in Decepticon separately.",
            "organization": self.engagement.organization,
            "targets": active_targets,
            "excluded_bssids": list(self.engagement.excluded_bssids),
            "plan_revision": self.plan_revision,
            "plan": [entry for entry in self.plan.values() if not entry.get("kind")],
            "observations": [
                {"check_id": a.check_id, "bssid": a.bssid, "outcome": a.outcome,
                 "review": a.review_decision or "pending"}
                for a in self.assessments if a.bssid in active_targets.get(a.target, [])
            ],
            "coverage": self.coverage(),
            "local_and_domain_scope_not_exported": True,
        }

    def report(self):
        if not self.engagement:
            return "No engagement selected."
        current = self.current_assessments()
        verified = [a for a in current if a.outcome == "confirmed"
                    and a.review_decision == "verified" and a.status != "verified_fixed"]
        pending = [a for a in current if a.outcome == "confirmed"
                   and not a.review_decision]
        untested = sum(outcome == "not_tested" for checks in self.coverage().values()
                       for outcome in checks.values())
        untested += sum(outcome == "not_tested" for checks in self.local_coverage().values()
                        for outcome in checks.values())
        untested += sum(outcome == "not_tested" for checks in self.domain_coverage().values()
                        for outcome in checks.values())
        lines = [f"ORGANIZATION: {self.engagement.organization}",
                 f"Operator: {self.engagement.operator}",
                 f"Scope: {', '.join(self.engagement.ssids)} | BSSID: {', '.join(self.engagement.bssids)}",
                 f"Local folders: {sum(map(len, self.engagement.folders.values()))}",
                 f"Domains: {', '.join(self.engagement.domains) or 'None'}",
                 f"Excluded domains: {', '.join(self.engagement.excluded_domains) or 'None'}",
                 f"Excluded BSSIDs: {', '.join(self.engagement.excluded_bssids) or 'None'}",
                 f"Expires: {self.engagement.expires_at}",
                 f"Plan revision: {self.plan_revision}",
                 f"Owned access points observed: {len(self.assets)}",
                 f"Checks recorded: {len(self.assessments)}",
                 "Results reflect only observed, operator-declared assets; no exploitation performed.",
                 "Local pattern matches need peer review; they do not prove compromise.",
                 "Not assessed: WPS, PMF, router configuration, connected devices, or external exposure.",
                 "",
                 "CLIENT DECISION SUMMARY",
                 f"Peer-reviewed open findings (reviewer identity self-declared): {len(verified)}",
                 f"Observed findings awaiting review: {len(pending)}",
                 f"Checks not tested: {untested}",
                 "An owner-supplied/saved key does not prove the AP currently uses it or that traffic revealed it.",
                 "An offline PMKID match depends on the provenance of the imported capture.",
                 "A password not in a breach corpus is not proof it is safe.",
                 ""]
        priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
        for item in sorted(verified, key=lambda a: priority.get(a.severity, 4)):
            lines.append(f"  {item.severity}: {item.check_id} on {item.target} ({item.bssid})"
                         f" | Owner: {item.owner or 'Unassigned'}"
                         f" | Fix: {item.recommendation or 'Investigate and remediate'}")
        for bssid, asset in sorted(self.assets.items()):
            lines.append(f"AP {bssid}: {asset['ssid']} | signal {asset['signal']}"
                         f" | channel {asset['channel']} | seen {asset['last_seen']}")
        lines.append("COVERAGE (latest observation per authorized BSSID):")
        for entry in self.plan.values():
            lines.append(f"  PLAN {entry['ssid']} {entry['bssid']} {entry['check_id']}: {entry['status']}")
        for bssid, checks in self.coverage().items():
            for check, outcome in checks.items():
                lines.append(f"  {bssid} {CHECK_CATALOG[check]}: {outcome}")
        for path, checks in self.local_coverage().items():
            for check, outcome in checks.items():
                lines.append(f"  {path} {check}: {outcome}")
        for domain, checks in self.domain_coverage().items():
            for check, outcome in checks.items():
                lines.append(f"  {domain} {check}: {outcome}")
        for item in self.assessments:
            lines.extend([
                f"[{item.outcome.upper()}] {item.check_id} on {item.target} ({item.bssid})",
                f"  Evidence: {item.evidence}",
                f"  Severity: {item.severity} | Remediation: {item.recommendation or 'None'}",
                f"  Tracking: {item.status} | Owner: {item.owner or 'Unassigned'}"
                f" | Due: {item.due_date or 'Unscheduled'}",
                f"  Observed: {item.recorded_at}",
                f"  Independent review: {item.review_decision or 'pending'}"
                f" | Reviewer: {item.reviewer or 'None'}"
                f" | Time: {item.reviewed_at or 'None'}"
                f" | Evidence: {item.review_evidence or 'None'}",
            ])
        return "\n".join(lines)
