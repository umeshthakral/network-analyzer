"""Active credential validation: saved profiles, dictionary check, WPS, router admin."""

import os
import re
import subprocess
import urllib.request
import urllib.error
import base64


class CredentialAuditTool:
    def audit_credentials(self, target_network=None):
        from core.network_utils import parse_netsh_profile_names, extract_key_content
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                  capture_output=True, text=True)
            if result.returncode != 0:
                return "Failed. Run as Administrator."
            profiles = parse_netsh_profile_names(result.stdout)
            target_ssid = target_network.get('ssid', '') if target_network else ''
            out = []
            if target_ssid:
                out.append(f"Checking if '{target_ssid}' credential is saved on this system...\n")
            else:
                out.append(f"Found {len(profiles)} saved WiFi profiles\n")

            found = False
            for name in profiles:
                if target_ssid and name.lower() != target_ssid.lower():
                    continue
                found = True
                try:
                    detail = subprocess.run(
                        ['netsh', 'wlan', 'show', 'profile', f'name={name}', 'key=clear'],
                        capture_output=True, text=True)
                    password = extract_key_content(detail.stdout) or "Not found"
                    risk = self._assess_risk(password)
                    out.append(f"  SSID: {name}")
                    out.append(f"  Credential: {password}")
                    out.append(f"  Risk: {risk}\n")
                    if risk.startswith('WEAK') or risk.startswith('MEDIUM'):
                        out.append(f"  Anyone with admin access to this PC can see this credential\n")
                except:
                    out.append(f"  {name}: Error reading\n")
            if target_ssid and not found:
                out.append(f"  '{target_ssid}' is NOT saved on this system.")
                out.append(f"  Use 'Analyze My Network' to enter credential manually.\n")
            return '\n'.join(out)
        except Exception as e:
            return f"Error: {str(e)}"

    def _assess_risk(self, pw):
        if pw == "Not found": return "N/A"
        if len(pw) < 8: return "WEAK (<8 chars)"
        if pw.isdigit(): return "WEAK (numbers only)"
        if pw.isalpha(): return "MEDIUM (letters only)"
        if len(pw) < 10: return "MEDIUM"
        types = sum([any(c.isupper() for c in pw), any(c.islower() for c in pw),
                     any(c.isdigit() for c in pw), any(c in '!@#$%^&*' for c in pw)])
        return "STRONG" if types >= 3 and len(pw) >= 12 else "MEDIUM"


class WPSConfigurationChecker:
    def scan_single_network(self, network):
        out = []
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        out.append(f"WPS Configuration Analysis for: {ssid}\n")
        out.append("How WPS PIN testing works:")
        out.append("  WPS PIN is 8 digits, verified in 2 halves (4+3+1 checksum)")
        out.append("  Reduces possibilities from 100M to just 11,000")
        out.append("  Automated tools can test all PINs in 4-10 hours\n")
        if 'wep' in auth or 'open' in auth:
            out.append("  N/A - Encryption is already trivially weak")
        elif 'wpa3' in auth:
            out.append("  WPA3 uses SAE instead of WPS - safer")
        else:
            out.append("  HIGH RISK: If WPS is enabled, credential can be discovered")
            out.append("  regardless of its strength via PIN enumeration")
            out.append("  FIX: Log into router admin panel and DISABLE WPS")
        return '\n'.join(out)


class ActiveCredentialValidator:
    def __init__(self, wordlist_manager=None, task_control=None, config=None):
        self.wordlist_manager = wordlist_manager
        self.task_control = task_control
        self.config = config
        self.router_defaults = {
            'jio': ['jiocentrum', 'admin', 'password', 'jiocentrum123'],
            'airtel': ['admin', 'password', '12345678', 'airtel123'],
            'tp-link': ['admin', 'admin', '1234', 'password'],
            'd-link': ['admin', 'admin', '1234', 'password'],
            'netgear': ['admin', 'password', '1234'],
            'linksys': ['admin', 'admin', ''],
            'tenda': ['admin', 'admin', '12345678'],
        }

    def validate_credentials(self, network, log_callback=None):
        def log(msg):
            if log_callback: log_callback(msg)
        ssid = network.get('ssid', 'Unknown')
        auth = network.get('authentication', '').lower()
        self._last_auth_hint = auth
        found_password = None
        found_method = None

        # Method 1: Saved profiles
        log("\nMETHOD 1: Checking saved Windows profiles...")
        saved_pw = self._check_saved_profiles(ssid)
        if saved_pw:
            log(f"   FOUND! Credential: {saved_pw}")
            found_password = saved_pw
            found_method = "Saved Windows Profile"
        else:
            log(f"   Not saved on this system")

        # Method 2a: Targeted Pattern Check (fast, SSID-based guesses)
        if not found_password and 'open' not in auth:
            log(f"\nMETHOD 2a: Targeted Pattern Check (SSID-based guesses)...")
            ssid_clean = re.sub(r'[^a-zA-Z0-9]', '', ssid.lower())
            targeted = [ssid_clean, ssid_clean + "123", ssid_clean + "@123",
                       ssid_clean + "1234", ssid_clean[::-1]]
            for brand_key, defaults in self.router_defaults.items():
                if brand_key in ssid.lower():
                    targeted = targeted + defaults; break
            targeted = list(dict.fromkeys(targeted))
            log(f"   Testing {len(targeted)} targeted patterns for '{ssid}'...")
            for p in targeted[:8]:
                log(f"     - {p}")
            if len(targeted) > 8:
                log(f"     ... and {len(targeted)-8} more")

            pw = self._try_passwords(ssid, targeted, log)
            if pw:
                log(f"\n   CREDENTIAL FOUND: '{pw}' via pattern matching!")
                log(f"   Your credential follows a predictable pattern based on SSID")
                found_password = pw
                found_method = "Targeted Pattern Check"

        # Method 2b: Full Dictionary Validation (only if targeted failed)
        if not found_password and 'open' not in auth:
            log(f"\nMETHOD 2b: Full Dictionary Validation (exposure database)...")
            db_passwords = []
            if self.wordlist_manager:
                db_passwords = self.wordlist_manager.get_passwords()
                if self.wordlist_manager.has_wordlists():
                    log(f"   Loaded {len(db_passwords):,} entries from security databases")
                    log(f"   Sources: SecLists, NCSC Top 100K, DarkWeb exposures")
                else:
                    log(f"   No wordlists downloaded - using {len(db_passwords)} built-in entries")
                    log(f"   Click 'Manage Wordlists' to download 100K+ real entries")

            if db_passwords:
                pw = self._try_passwords(ssid, db_passwords, log)
                if pw:
                    log(f"\n   CREDENTIAL FOUND: '{pw}' in exposure database!")
                    log(f"   This credential exists in public security wordlists")
                    found_password = pw
                    found_method = "Dictionary Validation (Exposure DB)"
            else:
                log(f"   No dictionary available - download wordlists first")

        # Method 3: WPS
        if not found_password and 'wpa' in auth:
            log(f"\nMETHOD 3: Testing WPS connection...")
            wps_result = self._try_wps(ssid, log)
            if wps_result:
                log(f"   WPS connection SUCCEEDED!")
                found_method = "WPS Configuration Weakness"

        # Method 4: Router admin
        if not found_password:
            log(f"\nMETHOD 4: Testing router admin credentials...")
            admin_result = self._try_router_admin(ssid, log)
            if admin_result:
                log(f"   Router admin access possible!")
                found_method = "Router Admin Default Credentials"

        log(f"\n{'='*60}")
        if found_password:
            log(f"\nCREDENTIAL VALIDATED: {found_password} via {found_method}")
            log(f"\nYOUR NETWORK IS VULNERABLE!")
            log(f"\nFIXES:")
            log(f"   1. Change credential to 12+ random characters")
            log(f"   2. Disable WPS in router settings")
            log(f"   3. Change router admin credential")
            log(f"   4. Use WPA2-AES or WPA3")
        else:
            log(f"\nCredential NOT validated by automated methods")
            log(f"\nPossible reasons: strong credential, WPS disabled, no saved profile")
            log(f"\nAdvanced GPU-based testing could still succeed")
            log(f"\nTo be fully secure: WPA3 + 16+ random characters + disable WPS")
        return ""

    def _check_saved_profiles(self, target_ssid):
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'profiles'],
                                  capture_output=True, text=True, timeout=10)
            from core.network_utils import parse_netsh_profile_names, extract_key_content
            for name in parse_netsh_profile_names(result.stdout):
                if name.lower() == target_ssid.lower():
                    detail = subprocess.run(
                        ['netsh', 'wlan', 'show', 'profile', f'name={name}', 'key=clear'],
                        capture_output=True, text=True, timeout=10)
                    pw = extract_key_content(detail.stdout)
                    if pw:
                        return pw
        except: pass
        return None

    def _try_passwords(self, ssid, passwords, log_callback):
        from core.network_utils import (
            is_wifi_connected_to, build_wlan_profile_xml, parse_netsh_profile_names,
        )

        # Step 0: Disconnect and remove ALL saved profiles for this network
        # This prevents false positives from Windows auto-connecting with saved credentials
        log_callback("   Preparing: removing any saved profiles to avoid false positives...")
        try:
            subprocess.run(['netsh', 'wlan', 'disconnect'], capture_output=True, timeout=8)
            profiles_result = subprocess.run(
                ['netsh', 'wlan', 'show', 'profiles'],
                capture_output=True, text=True, timeout=8,
            )
            for name in parse_netsh_profile_names(profiles_result.stdout):
                if name.lower() == ssid.lower():
                    subprocess.run(
                        ['netsh', 'wlan', 'delete', 'profile', f'name={name}'],
                        capture_output=True, timeout=8,
                    )
            import time; time.sleep(0.5)
        except: pass

        auth_hint = getattr(self, '_last_auth_hint', 'WPA2-Personal')

        tried = 0
        import time as _time
        start = _time.time()
        for pw in passwords:
            if self.task_control and self.task_control.is_cancelled():
                log_callback(f"   Cancelled after {tried} attempts")
                return None
            if not pw or len(pw) < 8: continue
            tried += 1
            if tried == 1:
                log_callback(f"   Starting dictionary validation ({len(passwords):,} entries)...")
            elif tried % 10 == 0:
                elapsed = _time.time() - start
                rate = tried / elapsed if elapsed > 0 else 0
                log_callback(f"   Progress: {tried:,} tried, {rate:.0f} pw/sec, ~{len(passwords) - tried:,} remaining")
            try:
                xml = build_wlan_profile_xml(ssid, pw, auth_hint)
                pf = os.path.join(os.environ.get('TEMP', 'C:\\Windows\\Temp'), f'_nsa_{ssid[:8]}.xml')
                with open(pf, 'w') as f: f.write(xml)
                subprocess.run(['netsh', 'wlan', 'add', 'profile', f'filename={pf}'], capture_output=True, timeout=10)
                subprocess.run(['netsh', 'wlan', 'connect', f'name={ssid}'], capture_output=True, text=True, timeout=10)
                # Verify BEFORE deleting the profile -- Windows needs it for the connection
                _time.sleep(1.5)
                if is_wifi_connected_to(ssid):
                    # Cleanup
                    subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                    try: os.remove(pf)
                    except: pass
                    log_callback(f"   VERIFIED: Connected with credential '{pw}'")
                    return pw
                # Cleanup
                subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                try: os.remove(pf)
                except: pass
            except:
                try: subprocess.run(['netsh', 'wlan', 'delete', 'profile', f'name={ssid}'], capture_output=True, timeout=8)
                except: pass
        elapsed = _time.time() - start
        rate = tried / elapsed if elapsed > 0 else 0
        log_callback(f"   None of {tried} entries worked (verified - no false positives, {rate:.0f} pw/sec)")
        return None

    def _try_wps(self, ssid, log_callback):
        if self.task_control and self.task_control.is_cancelled():
            log_callback("   Cancelled by user")
            return False
        try:
            result = subprocess.run(['netsh', 'wlan', 'connect', f'name={ssid}', 'wps=yes'],
                                  capture_output=True, text=True, timeout=15)
            if self.task_control and self.task_control.is_cancelled():
                log_callback("   Cancelled by user")
                return False
            output = (result.stdout + result.stderr).upper()
            if 'WPS' in output:
                log_callback("   WPS is AVAILABLE on this router")
                if 'SUCCESS' in output or 'COMPLETED' in output:
                    return True
        except: pass
        return False

    def _try_router_admin(self, ssid, log_callback):
        gateway = None
        try:
            ipconfig = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=10)
            for line in ipconfig.stdout.split('\n'):
                if 'Default Gateway' in line:
                    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if m and m.group(1) != '0.0.0.0': gateway = m.group(1); break
        except: pass
        if not gateway: gateway = '192.168.1.1'

        for username, password in [('admin','admin'),('admin','password'),('admin','1234'),
                                     ('admin','jiocentrum'),('root','admin'),('admin','')]:
            if self.task_control and self.task_control.is_cancelled():
                log_callback("   Cancelled by user")
                return False
            try:
                url = f"http://{gateway}/"
                auth = base64.b64encode(f"{username}:{password}".encode()).decode()
                req = urllib.request.Request(url, headers={'Authorization': f'Basic {auth}', 'User-Agent': 'Mozilla/5.0'})
                response = urllib.request.urlopen(req, timeout=5)
                content = response.read().decode('utf-8', errors='ignore')[:500].lower()
                if 'login' not in content and 'password' not in content:
                    log_callback(f"   ACCESSIBLE with: {username}/{password}")
                    return True
            except urllib.error.HTTPError:
                continue
            except: continue
        return False
