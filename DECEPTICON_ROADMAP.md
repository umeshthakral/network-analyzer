# Decepticon-inspired capability roadmap

This Windows GUI is a local wireless auditor, not a Decepticon runtime.
The handoff export is context only; Decepticon must independently provision
its own operator-reviewed rules of engagement. Never convert an SSID/BSSID
into an IP/domain authorization or launch its agents automatically.

## Capability map

| Decepticon idea | Here today | Requirement before enabling more |
| --- | --- | --- |
| Engagement scope and exclusions | Multiple SSID/BSSID pairs, exact public domains and local folders, exclusions, 24h expiry; local operator assertion | Trusted organizational approval, asset ownership evidence and operator roles |
| Objective/coverage plan | Versioned, persisted read-only checks with explicit gaps per AP, domain and folder | Dependencies, bounded retries and resumable active-task state |
| Finding verifier and reporter | Separate named reviewer, decision, evidence, audit report | Authenticated reviewer identity, immutable evidence and reproducible validation |
| Blue investigation | Bounded offline log triage (not a sensor or continuous monitor) | Consent-based log collection, sensor health and incident retention |
| Attack/defend/verify | Read-only scan, manual remediation ownership and retest | Validated fixes, authorization to change equipment, rollback and post-change verification |
| Recon and OSINT | Authorized wireless advertisement scan, opt-in exact-domain DNS/TLS checks | Broader separately scoped domains/IPs and rate-limited passive integrations |
| Vulnerability research and source/dependency review | Bounded offline pattern checks and declared-dependency inventory without CVE claims | Validated SAST/SBOM tooling, advisory feed, reproducible vulnerability verification |
| Web/application, cloud and directory assessments | Not implemented | Per-domain specialists, test accounts, credentials storage and independent scopes |
| Wireless and IoT active assessment | Disabled legacy modules; bounded offline PMKID verification and optional passive observation on an already configured monitor adapter | Approved radio hardware, isolation, rate limits and restoration tests |
| ICS/OT and mobile | Not implemented | Dedicated lab and owner-approved operating procedures; never probe production OT by default |
| C2, persistence, phishing and post-exploitation | Not implemented | Separate red-team deployment with written RoE, isolation and deconfliction |
| Model/provider routing and specialist agents | Not implemented | Sandboxed runtime, explicit data-sharing consent, cost limits and prompt-injection defenses |
| Knowledge graph | Not implemented | Evidence provenance and access control before graph persistence |
| SDK/CLI integration | Informational JSON handoff only | Pin Decepticon release and schema, configure Docker/runtime separately, verify its trusted RoE |

Build the high-value defensive path first: trusted authorization, durable
evidence, independent review, asset coverage and fix verification. Implement
new checks as read-only, separately testable modules. Active operations should
be designed in a separate controlled runner; do not reactivate old demo code
just because a local engagement file exists. Support for external application
and cloud assets needs a new target model: Wi-Fi BSSIDs cannot establish domain,
IP, cloud account or repository scope.

Decepticon source and its published release differ. Check release-specific
contracts before integrating: https://github.com/BitterSecurity/Decepticon/blob/main/docs/architecture.md
The upstream SDK depends on runtime services:
https://github.com/BitterSecurity/Decepticon/blob/main/docs/library-usage.md
The upstream attack/defend/verify loop is a planned direction, not a shipped
capability: https://github.com/BitterSecurity/Decepticon/blob/main/docs/offensive-vaccine.md
Their code is Apache-2.0 and this repository is GPLv3; review license
obligations before copying implementations.
