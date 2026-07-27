# Network Security Auditor & Remediation Tool

A comprehensive Windows application for WiFi network security analysis and remediation. Built for security analysts, consultants, and anyone who wants to secure their networks.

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
- Python 3.x
- Run as Administrator for full functionality

### Run
```bash
# Clone the repo
git clone https://github.com/umeshthakral/network-analyzer.git
cd network-analyzer

# Run the tool
python src/network_security_auditor.py

# Or double-click
run.bat
```

## How to Use

1. **Scan**: Click "Scan WiFi Networks" to discover all nearby networks
2. **Select**: Click "Select Network" and pick which one to analyze
3. **Analyze**: Run any analysis module - it focuses on the selected network only
4. **My Networks**: Use "Analyze My Network" to manually enter SSID + password for networks you own but aren't near
5. **Compare**: Use "All Networks Scorecard" to see all analyzed networks side-by-side
6. **Fix**: Follow the "Remediation Guide" for step-by-step security improvements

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
│   └── network_security_auditor.py   # Main application
├── run.bat                            # Windows launcher
├── README.md                          # This file
└── LICENSE                            # MIT License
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

MIT License - see LICENSE file
