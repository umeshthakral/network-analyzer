# Network Security Auditor & Remediation Tool

A comprehensive Windows application for WiFi network security analysis and remediation. Built for security analysts, consultants, and anyone who wants to secure their networks.

## Current safety boundary

The supported workflow includes a read-only, operator-scoped wireless
assessment, bounded offline source/log checks, and an opt-in DNS/TLS check
for an exact owned public domain. No attack agent or container runtime is used.
Choose **Scan & choose network**, pick the owned network, then confirm the
SSID and observed BSSID you are authorized to assess. The guided flow creates
a 24-hour engagement, immediately shows read-only results and fixes, and
suggests only applicable proof checks (saved/owner-provided key, optional
passive PMKID observation or imported PMKID for WPA2-Personal).
The main window has four assessment cards and an evidence summary. The
**Activity log** opens in a separate window and retains messages between
steps; **View results & fixes** opens the full engagement report. Less common
scope, peer-review, local-file and domain actions are in **Advanced tools**.
The legacy active modules still exist in source, but
are not enabled in the GUI because they can change Wi-Fi state or produce
unverified results.
Add other owned APs to the same
engagement with "Add Selected AP to Scope"; exclude any BSSID that must not
be assessed. An SSID never authorizes a different BSSID by itself.
"Assess Selected Network" records authentication and cipher observations
for every in-scope BSSID in the selected scan. A different operator
must review observed findings with supporting evidence before they can be
assigned for remediation. Change the router configuration yourself, rescan,
select the network again, and assess to verify the observed change.
Reports export only engagement observations, not the legacy session log.

The guided **Review this PC's saved Wi-Fi key** option is the opt-in local
credential check when the selected SSID has a matching saved profile. On
Windows, choose a profile already saved on this PC; the tool reads only that
profile with `netsh wlan show profile ... key=clear`, displays the key masked
in a temporary dialog, and offers a hold-to-reveal button and specific
remediation advice. The **Check a key supplied by the network owner** option
analyzes a passphrase you supply
when no profile is saved. Neither path saves the raw key or adds it to
reports/session logs. Closing the dialog clears its displayed
field; Python/Tk memory is not guaranteed to be securely erased. A missing
key or unsupported profile is **unknown**, not "safe." These heuristics do
not prove a passphrase has never been leaked. A scan of nearby Wi-Fi beacons
cannot recover an unsaved WPA2/WPA3 key.

For a client-facing, **redacted credential proof**, first scan and select the
authorized WPA2/WPA3-Personal SSID/BSSID and create an engagement. Review a
locally saved or owner-entered key, then select **Record redacted evidence for
selected AP** in the private dialog. Confirm which AP the key belongs to.
You can optionally check the key against Have I Been Pwned's Pwned Passwords
corpus: only the first five characters of its SHA-1 hash are sent to the
service, and the rest is compared locally. A positive match is evidence that
the owner-provided key appears in that corpus, **not** that the tool recovered
it from radio traffic or entered the network. A negative or unavailable
lookup is not a clean bill of health. The report includes a summary of
peer-reviewed findings, pending reviews, and coverage gaps; a
different reviewer must verify findings before they enter that summary.
Reviewer identity is self-declared in this local app. A breach match alone
does not establish that the AP currently uses that key; confirm its current
configuration independently before representing it as a live-network finding.

**Verify WPA2 Capture (Offline)** is a separate, opt-in proof for some weak
WPA2-Personal keys that are *not* saved on this PC. Select and authorize the
network first, then import **one** standard `WPA*01*...` PMKID record in
`.22000`/`.hc22000` text format for that exact SSID/BSSID. The app offers
a small built-in candidate set, previously imported local wordlists, a
local UTF-8 file (up to 5,000 entries / 1 MB), or an explicitly approved
download of up to 5,000 candidates from the fixed SecLists Top 10K source
over HTTPS. The bounded public cache is stored under the ignored `wordlists/`
folder; no target SSID or key is sent during that download. The verifier
checks candidates against the PMKID offline, **not by connecting to the AP**;
it never retries Wi-Fi authentication for each candidate. It
allows cancellation and only shows a key in a temporary masked dialog if it
cryptographically matches the imported PMKID. The report records the artifact
SHA-256 and number of attempts, never the matched key. A miss is
**inconclusive**, not evidence that the network is secure. This app does not
disconnect clients, join networks or generate artifacts for the import path.
After a match, the operator may separately opt in to check that one candidate
against Pwned Passwords. Only the first five characters of its SHA-1 hash are
sent; the key and network identifiers are not. The result is a corpus match,
not evidence that the corpus was the source of the network key. This uses a
hash-prefix service rather than downloading or storing a breached-password
dump.
**Capture WPA2 PMKID (Passive)** can instead listen in-app for a WPA2
EAPOL M1 PMKID on a separately configured monitor-mode interface. It requires
the optional `scapy` Python package and a supported capture driver (Npcap on
Windows), plus a monitor-capable adapter already tuned to the approved AP's
channel. It listens for up to 60 seconds, filters to the authorized
SSID/BSSID and does not save raw packets or change interface mode/channel.
On the demo machine, install the optional package with
`python -m pip install "scapy>=2.5.0"` and configure the capture driver and
monitor adapter separately; installing Scapy alone does not enable monitor
mode.
On a match, the same bounded offline check and masked reveal are used.
This has been validated with synthetic frames only, not with a real adapter.
Not every AP exposes a PMKID, and without an association occurring during
the window there may be nothing to observe. `WPA*02` EAPOL handshakes, WPA3,
enterprise authentication, and 64-hex-character raw PSKs are **not**
supported. Confirm the capture actually came from the owned AP and that the
key is still current before presenting this as a live-network finding.
The app now checks for a Windows WLAN interface before scanning and reports
when it is unavailable. A virtual Ethernet adapter cannot receive raw 802.11
frames; integrated passive capture would also require a monitor-capable
Wi-Fi adapter and a supported capture driver. A working scan alone does not
establish that capture is possible.

For a non-wireless audit, choose **New Local Engagement** and authorize a
repository or log folder, or **New Domain Engagement** and authorize one
exact domain. Additional folders/domains can be added to that engagement.
**Inspect Repository** searches bounded source files for literal-credential
and unsafe-code patterns, and inventories declared dependencies without a
CVE feed. **Triage Local Logs** counts possible failed-auth/error bursts
without storing log lines. File evidence stores relative paths and line
numbers, never matched values. Missing/unreadable/skipped files make the
assessment inconclusive. Findings are rule matches, not proof of exploitation.
Python 3.11+ is needed to parse `pyproject.toml`; on older versions its
dependency inventory is marked inconclusive.

**DNS & TLS Check** requires an explicit confirmation each time. It resolves
only the exact authorized domain, refuses private/non-public answers, and
connects to the validated IP on port 443 to inspect the hostname-validated
certificate. It makes no HTTP request or redirect. DNS/TLS diagnostics do
not test the web application or prove external exposure is absent.

"Assessment Coverage" shows both tested and not-tested checks per authorized
BSSID; a negative result is limited to the check performed, not proof the
network is safe. "Assessment Plan" persists pending, completed and blocked
read-only checks per AP, folder and domain. Loading the engagement restores
the plan; retry blocked checks after the underlying issue is addressed.
"Decepticon Handoff" exports a minimal informational JSON
packet (authorized wireless identifiers, observations and coverage). This is
**not** a Decepticon RoE or authorization file, does not launch Decepticon,
and does not enable its agents. Provision the target and review scope separately
in a Decepticon installation following its own engagement workflow. Its agent
runtime needs Docker services and its own configuration; installing an SDK
alone does not run it.
See [DECEPTICON_ROADMAP.md](DECEPTICON_ROADMAP.md) for the capability map,
missing prerequisites, and safe integration boundaries.

Legacy active demos and auto-targeting are unavailable in the GUI: they can
disconnect Wi-Fi, modify saved profiles, disclose credentials, or make unsupported
security claims. Their old implementation remains in source for review, but
must not be used as an authorized or production assessment path. An engagement
entered locally is an operator assertion, not proof of ownership. BSSID/SSID
matching is not sufficient to safely authorize active radio or router operations.

Engagement records are stored under `%LOCALAPPDATA%\NetworkSecurityAuditor` on
Windows. Retain them securely; they include network identifiers and operator
names. Load an existing engagement by its ID using "Create / load engagement"
under Advanced tools.
Each new engagement expires after 24 hours.

See [LOCAL_FEATURE_PLAN.md](LOCAL_FEATURE_PLAN.md) for the delivered local
capability checklist and explicit runtime-dependent exclusions.
The feature inventory and vulnerability examples below describe historical
modules still present in source; they are **not** claims of verified coverage
in the supported engagement report. A scan of Wi-Fi advertisements cannot
establish that WPS, PMF, a router admin account, or an external service is safe.
Broader inventory and specialist application/cloud modules still require
separate scoped integrations and tests before they can be enabled. Reviewer
identity is self-declared, not authenticated by this local app.

## Workflow

```
STEP 1: DISCOVER   →  Scan all nearby WiFi networks
STEP 2: SELECT     →  Pick one network to focus analysis on
STEP 3: ANALYZE    →  Run deep analysis on selected network only
STEP 4: MY NETWORKS →  Manually enter any network you own for analysis
STEP 5: REPORT     →  Full audit, remediation guide, export reports
```

## Features

### Network Discovery
- Scan all visible WiFi networks with signal strength, band, channel
- Security rating per network (CRITICAL/WARNING/GOOD/EXCELLENT)
- Interactive network selection for focused analysis

### Password Vulnerability Detection (Your Networks Only)
- **Saved Password Recovery** - See passwords stored on YOUR Windows system
- **WPS Vulnerability Scan** - Detect WPS-enabled networks (the #1 attack vector)
- **Crack Time Estimator** - GPU brute-force time estimation (RTX 4090 speeds)
- **Dictionary Attack Simulation** - Test passwords against real attack wordlists
- **Deep Password Analysis** - Entropy, complexity, pattern detection
- **Breach Database Check** - Check against known breaches (RockYou, Adobe, LinkedIn, etc.)

### Router Security
- Default credential detection (TP-Link, D-Link, Netgear, Jio, Airtel, etc.)
- WPS/UPnP/Remote Management vulnerability checks
- Firmware update guidance

### Network Monitoring
- ARP-based device discovery
- Unauthorized device detection
- Manufacturer identification from MAC addresses

### Reporting & Remediation
- Full security audit (all modules on selected network)
- Network scorecard (compare all analyzed networks)
- Step-by-step remediation guide
- Export reports (HTML, JSON, Text)
- Manual network analysis for any network you own

## Quick Start

### Prerequisites
- Windows 10/11
- Python 3.9+
- Run as Administrator for full functionality

### Run
```bash
# Clone the repo
git clone https://github.com/umeshthakral/network-analyzer.git
cd network-analyzer

# Run the tool
python src/main.py

# Or double-click
run.bat
```

## How to Use

1. **Scan and choose**: Click "Scan & choose network" and select an owned SSID
2. **Authorize and analyze**: Confirm written scope and the observed BSSID; read-only checks run
3. **Prove and review**: Choose an applicable proof check and an offline candidate source; have a different operator verify findings
4. **Remediate**: Assign verified findings in Advanced tools, update equipment, rescan and retest
5. **Deliver**: Open "View results & fixes" or export HTML, JSON or text; use "Activity log" for run details

Run offline unit tests with `PYTHONPATH=src python -m unittest discover -s tests`.

## Common Vulnerabilities Detected

| Vulnerability | Risk | How It's Exploited |
|--------------|------|-------------------|
| WPS Enabled | 🔴 CRITICAL | PIN brute-forced in 4-10 hours |
| WEP Encryption | 🔴 CRITICAL | Cracked in minutes (ARP replay) |
| Weak Password | 🔴 CRITICAL | Dictionary attack in seconds |
| Default Admin Credentials | 🔴 CRITICAL | admin/admin guessed instantly |
| WPA-TKIP | 🟡 HIGH | Beck-Tews attack |
| Remote Management | 🟡 HIGH | Router accessible from internet |
| UPnP Enabled | 🟡 MEDIUM | Internal services exposed |
| Default SSID | 🟡 MEDIUM | Easier target identification |

## How Passwords Get Stolen

1. **WPS PIN Attack** - Most common. Bypasses WPA2 entirely. Fix: DISABLE WPS.
2. **WPA Handshake + Dictionary** - Capture handshake, crack offline with GPU. Fix: Strong password.
3. **Router Label/Default** - Default password printed on router. Fix: Change immediately.
4. **Saved Password Extraction** - `netsh wlan show profile key=clear`. Fix: Lock your PC.
5. **Social Engineering** - Tricked into revealing it. Fix: Never share passwords.

## Project Structure

```
network-analyzer/
├── src/
│   ├── main.py                        # Main application
│   ├── gui.py                         # Windows interface
│   └── core/engagement.py             # Scope and evidence records
├── run.bat                            # Windows launcher
├── README.md                          # This file
└── LICENSE                            # GPL-3.0 License
```

## Security Best Practices

- Change default router admin credentials immediately
- Disable WPS in router settings
- Use WPA2-AES or WPA3 encryption
- Set 12+ character random WiFi passwords
- Update router firmware regularly
- Disable remote management
- Enable guest network with client isolation
- Run security audits quarterly

## Disclaimer

This tool is for **defensive security** purposes only - auditing YOUR OWN networks. Never use it to access networks you don't own without explicit permission. The password recovery feature shows passwords stored on YOUR system, not others'.

## License

GPL-3.0 License - see LICENSE file
