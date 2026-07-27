"""Security standards compliance, maturity scoring, and professional remediation reports."""

import subprocess
import re
import math
from datetime import datetime


class SecurityStandardsChecker:
    def check_standards(self, network):
        out = []
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        out.append(f"SECURITY STANDARDS COMPLIANCE ASSESSMENT\nNetwork: {ssid}\n")

        # NIST SP 800-63B
        out.append("=" * 50)
        out.append("1. NIST SP 800-63B - DIGITAL IDENTITY GUIDELINES\n")
        nist_checks = [
            "Minimum 8 characters (user), 12+ (admin)",
            "No composition rules (mixed case NOT mandatory)",
            "No periodic password changes (unless breach)",
            "Check against known breached passwords",
            "Allow all printable ASCII + Unicode + spaces",
            "No password hints or knowledge-based auth",
            "Rate-limit authentication attempts",
            "Use MFA wherever possible",
        ]
        for c in nist_checks: out.append(f"   {c}")
        out.append(f"\n   NIST: {len(nist_checks)} guidelines applicable")

        # OWASP
        out.append("\n" + "=" * 50)
        out.append("2. OWASP WIRELESS SECURITY CHECKLIST\n")
        owasp = [
            ("Encryption: WPA2-AES or WPA3", 'wpa2' in auth or 'wpa3' in auth),
            ("No WEP or WPA-TKIP", 'wep' not in auth and 'tkip' not in encryption),
            ("WPS disabled", None),
            ("Strong PSK (12+ chars, random)", None),
            ("802.11w (PMF) enabled", None),
            ("Client isolation (public networks)", None),
        ]
        score = sum(1 for _, r in owasp if r is True)
        for check, result in owasp:
            icon = "PASS" if result is True else ("FAIL" if result is False else "CHECK MANUALLY")
            out.append(f"   {icon}: {check}")
        out.append(f"\n   OWASP Score: {score}/{len(owasp)} verified")

        # PCI DSS
        out.append("\n" + "=" * 50)
        out.append("3. PCI DSS v4.0 - WIRELESS REQUIREMENTS\n")
        pci = [
            ("Req 4.2.1: Strong cryptography (WPA2-AES/WPA3)", 'wpa2' in auth or 'wpa3' in auth),
            ("Req 4.2.1: No WEP", 'wep' not in auth),
            ("Req 1.2.3: Firewall between wireless and CDE", None),
            ("Req 2.2.1: Change default vendor settings", None),
            ("Req 6.3.1: Regular firmware updates", None),
            ("Req 11.2.1: Quarterly wireless scanning", None),
        ]
        pci_score = sum(1 for _, r in pci if r is True)
        for check, result in pci:
            icon = "PASS" if result is True else ("FAIL" if result is False else "VERIFY")
            out.append(f"   {icon}: {check}")
        out.append(f"\n   PCI DSS: {pci_score}/{len(pci)} verified")

        # Maturity
        out.append("\n" + "=" * 50)
        out.append("4. SECURITY MATURITY SCORE (1-5)\n")
        maturity = self._calculate_maturity(network)
        for category, level, description in maturity:
            bar = "\u2588" * level + "\u2591" * (5 - level)
            out.append(f"   {category:<20} [{bar}] Level {level}/5")
            out.append(f"   {'':20} {description}")

        avg_level = sum(m[1] for m in maturity) / len(maturity) if maturity else 0
        out.append(f"\n{'='*50}")
        out.append(f"\nCOMPLIANCE SUMMARY FOR: {ssid}")
        out.append(f"   Security Maturity: {avg_level:.1f}/5.0")
        if avg_level >= 4: out.append("\n   ENTERPRISE-GRADE SECURITY")
        elif avg_level >= 3: out.append("\n   ADEQUATE - Improvements recommended")
        elif avg_level >= 2: out.append("\n   BELOW STANDARD - Significant improvements needed")
        else: out.append("\n   CRITICAL - Immediate remediation required")
        out.append(f"\nPRIORITY ACTIONS:")
        out.append("   1. Upgrade to WPA3")
        out.append("   2. Enable 802.11w Protected Management Frames")
        out.append("   3. Implement quarterly security assessments")
        return '\n'.join(out)

    def _calculate_maturity(self, network):
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])
        cats = []
        if 'wpa3' in auth: cats.append(("Encryption", 5, "WPA3 - Best available"))
        elif 'wpa2' in auth and 'aes' in encryption: cats.append(("Encryption", 3, "WPA2-AES - Good"))
        elif 'wpa2' in auth: cats.append(("Encryption", 2, "WPA2 - Adequate"))
        elif 'wpa' in auth: cats.append(("Encryption", 1, "WPA-TKIP - Deprecated"))
        else: cats.append(("Encryption", 1, "Unknown/Weak"))
        cats.append(("Coverage", 4 if len(bssids) >= 2 else 3, "Multi-band" if len(bssids) >= 2 else "Single band"))
        cats.append(("Mgmt Frames", 2, "802.11w status unknown"))
        cats.append(("Monitoring", 2, "Basic - Run regular scans"))
        cats.append(("Policy", 2, "Unknown - Document policies"))
        cats.append(("Patching", 2, "Unknown - Verify firmware"))
        return cats


class RemediationReportGenerator:
    def generate_report(self, network, all_networks):
        out = []
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        out.append("=" * 60)
        out.append("   PROFESSIONAL SECURITY REMEDIATION REPORT")
        out.append("=" * 60)
        out.append(f"\n  Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        out.append(f"  Network: {ssid}")
        out.append(f"  Auth: {auth}  |  Encryption: {encryption}")
        if bssids: out.append(f"  Bands: {', '.join(b.get('band','?') for b in bssids)}")

        findings = self._collect_findings(network, all_networks)
        critical = [f for f in findings if f['severity'] == 'CRITICAL']
        high = [f for f in findings if f['severity'] == 'HIGH']
        medium = [f for f in findings if f['severity'] == 'MEDIUM']
        low = [f for f in findings if f['severity'] == 'LOW']

        out.append(f"\n{'-'*60}")
        out.append(f"\nEXECUTIVE SUMMARY\n")
        out.append(f"  Findings: {len(critical)} Critical, {len(high)} High, {len(medium)} Medium, {len(low)} Low")

        out.append(f"\n{'-'*60}")
        out.append(f"\nDETAILED FINDINGS & REMEDIATION\n")
        for i, f in enumerate(findings, 1):
            sev = f['severity']
            icon = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[-]', 'LOW': '[.]'}.get(sev, '[?]')
            out.append(f"\n  Finding #{i}: {icon} [{sev}] {f['title']}")
            out.append(f"  Description: {f['description']}")
            out.append(f"  Impact: {f['impact']}")
            out.append(f"  Remediation:")
            for step in f['remediation']: out.append(f"    -> {step}")
            out.append(f"  Effort: {f['effort']}  |  Timeline: {f['timeline']}")

        phases = [
            ("Phase 1: Immediate (0-48h)", critical),
            ("Phase 2: Short-term (1-2 weeks)", high),
            ("Phase 3: Medium-term (1 month)", medium),
            ("Phase 4: Ongoing (Quarterly)", low),
        ]
        out.append(f"\n{'-'*60}")
        out.append(f"\nREMEDIATION ROADMAP\n")
        for name, items in phases:
            out.append(f"\n  {name}")
            if items:
                for f in items: out.append(f"    - {f['title']} [{f['effort']}]")
            else: out.append(f"    No findings")

        out.append(f"\n{'-'*60}")
        out.append(f"\nCOMPLIANCE MAPPING\n")
        out.append("  NIST SP 800-63B | OWASP Wireless | PCI DSS v4.0 | ISO 27001 | CIS Benchmarks")

        out.append(f"\n{'-'*60}")
        out.append(f"\nNEXT STEPS\n")
        out.append("  1. Review report with IT team / security consultant")
        out.append("  2. Prioritize Critical findings for immediate remediation")
        out.append("  3. Schedule quarterly security audits")
        out.append("  4. Document all changes made")
        out.append(f"\n  Tool: https://github.com/umeshthakral/network-analyzer")
        return '\n'.join(out)

    def _collect_findings(self, network, all_networks):
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])
        ssid = network.get('ssid', '')
        findings = []

        if 'wep' in auth:
            findings.append({'title': 'WEP Encryption', 'severity': 'CRITICAL',
                'description': 'WEP cracked in minutes via ARP replay.',
                'impact': 'Complete network compromise within minutes.',
                'remediation': ['Change to WPA2-AES or WPA3', 'Set strong password'],
                'effort': '2 hours', 'timeline': 'Immediate (24h)'})

        if 'open' in auth:
            findings.append({'title': 'Open Network', 'severity': 'CRITICAL',
                'description': 'No encryption. All traffic visible.',
                'impact': 'Complete exposure of all data.',
                'remediation': ['Enable WPA2-AES or WPA3', 'Set strong password'],
                'effort': '1 hour', 'timeline': 'Immediate (24h)'})

        if 'wpa' in auth and 'wpa2' not in auth:
            findings.append({'title': 'Deprecated WPA-TKIP', 'severity': 'HIGH',
                'description': 'WPA-TKIP has known weaknesses (Beck-Tews attack).',
                'impact': 'Traffic decryption possible.',
                'remediation': ['Upgrade to WPA2-AES or WPA3'],
                'effort': '1 hour', 'timeline': 'Short-term (1 week)'})

        if 'wpa2' in auth:
            findings.append({'title': '802.11w (PMF) Not Verified', 'severity': 'MEDIUM',
                'description': 'Without PMF, vulnerable to deauth attacks.',
                'impact': 'Clients can be disconnected, handshakes captured.',
                'remediation': ['Enable 802.11w (PMF) in router settings'],
                'effort': '30 min', 'timeline': 'Medium-term (1 month)'})

        if 'wpa2' in auth and 'wpa3' not in auth:
            findings.append({'title': 'Upgrade to WPA3 Recommended', 'severity': 'LOW',
                'description': 'WPA3 provides SAE handshake and mandatory PMF.',
                'impact': 'WPA2 secure with strong password, WPA3 more resistant.',
                'remediation': ['Check router for WPA3 support', 'Enable WPA3-Personal'],
                'effort': '1 hour', 'timeline': 'Ongoing (Quarterly)'})

        if len(bssids) == 1:
            findings.append({'title': 'Single Band Operation', 'severity': 'LOW',
                'description': 'Only one band active, limiting performance.',
                'impact': 'Reduced performance and coverage.',
                'remediation': ['Enable both 2.4GHz and 5GHz bands'],
                'effort': '30 min', 'timeline': 'Ongoing'})

        similar = [n.get('ssid','') for n in all_networks if n != network and
                   (ssid.lower() in n.get('ssid','').lower() or n.get('ssid','').lower() in ssid.lower())]
        if similar:
            findings.append({'title': 'Similar SSIDs Nearby', 'severity': 'MEDIUM',
                'description': f'Similar networks: {", ".join(similar[:3])}. Evil twin risk.',
                'impact': 'Clients may connect to rogue access point.',
                'remediation': ['Enable 802.11w (PMF)', 'Use WPA3-SAE'],
                'effort': '1 hour', 'timeline': 'Short-term (2 weeks)'})

        return findings


class ManualNetworkAnalyzer:
    def __init__(self):
        self.last_score = None

    def analyze_network(self, ssid, password, encryption, brand):
        out = [f"COMPREHENSIVE ANALYSIS: {ssid}", "=" * 60]

        out.append(f"\nENCRYPTION:")
        if 'WEP' in encryption.upper(): out.append("   WEP - cracked in MINUTES")
        elif 'WPA3' in encryption.upper(): out.append("   WPA3 - Excellent")
        elif 'WPA2' in encryption.upper(): out.append("   WPA2-AES - Good if password is strong")
        elif 'WPA' in encryption.upper(): out.append("   WPA-TKIP - Known vulnerabilities")
        elif 'OPEN' in encryption.upper(): out.append("   OPEN - No encryption")

        pw_lower = password.lower()
        charset = sum([26 if any(c.islower() for c in password) else 0,
                       26 if any(c.isupper() for c in password) else 0,
                       10 if any(c.isdigit() for c in password) else 0,
                       32 if any(c in '!@#$%^&*' for c in password) else 0])
        if charset == 0: charset = 10
        entropy = len(password) * math.log2(charset)
        gpu_sec = (charset ** len(password)) / 1_000_000_000

        out.append(f"\nPASSWORD:")
        out.append(f"   Length: {len(password)} chars")
        out.append(f"   Entropy: {entropy:.1f} bits")
        out.append(f"   GPU crack: {self._fmt_time(gpu_sec)}")

        common = ["password", "12345678", "admin", "welcome", "qwerty", "letmein",
                  "123456", "iloveyou", "sunshine", "princess", "monkey", "dragon"]
        out.append(f"\nDICTIONARY CHECK:")
        found = any(w in pw_lower for w in common)
        if found: out.append(f"   FOUND in common password lists")
        else: out.append(f"   Not in common dictionary")
        if ssid and ssid.lower().replace(' ', '') in pw_lower:
            out.append(f"   Password contains SSID name!")

        pats = []
        for y in range(1990, 2030):
            if str(y) in password: pats.append(f"Year: {y}"); break
        if password.isdigit(): pats.append("Numbers only")
        if password.isalpha(): pats.append("Letters only")
        if re.search(r'(.)\1{2,}', password): pats.append("Repeated chars")
        out.append(f"\nPATTERNS:")
        if pats:
            for p in pats: out.append(f"   {p}")
        else: out.append(f"   No obvious patterns")

        score = 100
        if 'WEP' in encryption.upper(): score -= 40
        elif 'OPEN' in encryption.upper(): score -= 50
        if len(password) < 8: score -= 35
        elif len(password) < 10: score -= 15
        types_count = sum([any(c.isupper() for c in password), any(c.islower() for c in password),
                          any(c.isdigit() for c in password), any(c in '!@#$%^&*' for c in password)])
        if types_count < 2: score -= 20
        if found: score -= 25
        score = max(0, min(100, score))

        grade = "A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 55 else ("D" if score >= 40 else "F")))
        self.last_score = {'ssid': ssid, 'score': score, 'grade': grade}

        out.append(f"\n{'='*60}")
        out.append(f"\nSCORE: {score}/100 - Grade {grade}")
        out.append(f"\nFIXES: WPA2-AES/WPA3 + 12+ char random password + disable WPS")
        return '\n'.join(out)

    def _fmt_time(self, s):
        if s < 60: return f"{s:.0f} seconds"
        if s < 3600: return f"{s/60:.0f} minutes"
        if s < 86400: return f"{s/3600:.0f} hours"
        if s < 86400*365: return f"{s/86400:.0f} days"
        return f"{s/(86400*365):,.0f} years"


class NetworkScorecard:
    def generate_scorecard(self, networks):
        out = []
        if not networks:
            out.append("No networks analyzed yet.")
            out.append("\nUse 'Analyze My Network' to add networks.")
            return '\n'.join(out)
        out.append(f"{len(networks)} networks analyzed:\n")
        out.append(f"{'SSID':<25} {'Score':<8} {'Grade':<12} {'Encryption':<14}")
        out.append("-" * 65)
        for n in networks:
            s = n.get('score', {})
            sc = s.get('score', 0) if isinstance(s, dict) else 0
            gr = s.get('grade', 'N/A') if isinstance(s, dict) else 'N/A'
            out.append(f"{n['ssid'][:24]:<25} {sc:<8} {gr:<12} {n.get('encryption', 'Unknown')[:13]:<14}")
        scores = [n.get('score', {}).get('score', 0) if isinstance(n.get('score'), dict) else 0 for n in networks]
        out.append(f"\nAvg: {sum(scores)/len(scores):.0f}/100 | Best: {max(scores)} | Worst: {min(scores)}")
        if any(s < 40 for s in scores):
            out.append(f"Critically vulnerable networks - fix immediately!")
        return '\n'.join(out)


class RouterConfigurationChecker:
    def check_configuration(self):
        out = []
        try:
            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True)
            gateway = None
            for line in ipconfig.stdout.split('\n'):
                if 'Default Gateway' in line:
                    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if m and m.group(1) != '0.0.0.0': gateway = m.group(1); break
            out.append(f"Gateway: {gateway if gateway else 'Not detected'}\n")
        except: pass

        checks = [
            "DISABLE WPS - PIN cracked in hours",
            "CHANGE admin password from default",
            "DISABLE remote management (unless VPN)",
            "DISABLE UPnP if not needed",
            "UPDATE firmware to latest",
            "ENABLE guest network with isolation",
            "VERIFY firewall is ON",
        ]
        out.append("Router Security Checklist:")
        for c in checks: out.append(f"  {c}")
        out.append(f"\nAccess router: http://{gateway if 'gateway' in dir() else '192.168.1.1'}")
        return '\n'.join(out)
