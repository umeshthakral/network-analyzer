"""WiFi network scanning and device discovery."""

import subprocess
import re


def wifi_scan_readiness():
    """Check that Windows exposes a Wi-Fi interface; this is not a monitor-mode test."""
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, text=True, timeout=8,
        )
    except (OSError, subprocess.SubprocessError):
        return False, "Windows Wi-Fi interface check failed."
    if result.returncode or "no wireless interface" in result.stdout.lower():
        return False, (
            "No usable Windows Wi-Fi interface/WLAN service is available. "
            "A virtual Ethernet adapter cannot scan or capture radio traffic. "
            "Use a physical Wi-Fi PC or attach a compatible USB adapter to this machine."
        )
    return True, "Wi-Fi interface available for scanning; monitor-mode capture is not verified."


class WiFiSecurityScanner:
    def parse_networks(self, output):
        networks = []
        current = None
        bssids = []
        for line in output.splitlines():
            line = line.strip()
            ssid = re.match(r'^SSID\s+\d+\s*:\s*(.*)$', line)
            if ssid:
                if current is not None:
                    current['bssids'] = bssids
                    networks.append(current)
                current = {'ssid': ssid.group(1)}
                bssids = []
            elif current is None:
                continue
            elif re.match(r'^BSSID\s+\d+\s*:', line):
                bssids.append({'bssid': line.split(':', 1)[1].strip() if ':' in line else ''})
            elif ':' in line:
                key = line.split(':', 1)[0].strip().lower()
                value = line.split(':', 1)[1].strip()
                if bssids: bssids[-1][key] = value
                else: current[key] = value
        if current is not None:
            current['bssids'] = bssids
            networks.append(current)
        return networks

    def get_security_rating(self, net):
        auth = net.get('authentication', '').lower()
        encryption = net.get('encryption', '').lower()
        if 'wep' in auth or 'open' in auth: return 'CRITICAL', '\U0001f534'
        if 'wpa3' in auth: return 'EXCELLENT', '\U0001f7e2'
        if 'wpa2' in auth:
            return ('WARNING', '\U0001f7e1') if 'tkip' in encryption else ('GOOD', '\U0001f7e2')
        if 'wpa' in auth: return 'WARNING', '\U0001f7e1'
        return 'UNKNOWN', '\u26aa'

    def format_scan_report(self, networks):
        out = [f"Found {len(networks)} WiFi networks:\n"]
        out.append(f"{'#':<4} {'SSID':<25} {'Security':<10} {'Auth':<18} {'Encryption':<10} {'Band':<10} {'Signal'}")
        out.append("\u2500" * 90)
        for i, net in enumerate(networks, 1):
            ssid = net.get('ssid', 'Unknown')[:24]
            auth = net.get('authentication', 'Unknown')[:17]
            encryption = net.get('encryption', 'Unknown')[:9]
            rating, icon = self.get_security_rating(net)
            bssids = net.get('bssids', [])
            band = bssids[0].get('band', 'N/A') if bssids else 'N/A'
            signal = bssids[0].get('signal', 'N/A') if bssids else 'N/A'
            out.append(f"{i:<4} {ssid:<25} {rating:<10} {auth:<18} {encryption:<10} {band:<10} {signal}")
        out.append("\u2500" * 90)
        return '\n'.join(out)

    def format_single_network(self, net):
        out = []
        ssid = net.get('ssid', 'Unknown')
        rating, icon = self.get_security_rating(net)
        out.append(f"  SSID:          {ssid}")
        out.append(f"  Authentication: {net.get('authentication', 'Unknown')}")
        out.append(f"  Encryption:    {net.get('encryption', 'Unknown')}")
        out.append(f"  Security:      {icon} {rating}")
        for i, b in enumerate(net.get('bssids', []), 1):
            out.append(f"  BSSID {i}:       {b.get('bssid', 'N/A')}")
            out.append(f"    Band:         {b.get('band', 'N/A')}")
            out.append(f"    Channel:      {b.get('channel', 'N/A')}")
            out.append(f"    Signal:       {b.get('signal', 'N/A')}")
            out.append(f"    Radio:        {b.get('radio type', 'N/A')}")
        return '\n'.join(out)


class NetworkDeviceScanner:
    def scan_devices(self):
        out = []
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
            if result.returncode == 0:
                devices = []
                for line in result.stdout.split('\n'):
                    if 'dynamic' in line.lower() or 'static' in line.lower():
                        parts = line.split()
                        if len(parts) >= 3:
                            devices.append({'ip': parts[0], 'mac': parts[1], 'type': parts[2]})
                out.append(f"Found {len(devices)} devices:\n")
                out.append(f"{'IP':<18} {'MAC':<20} {'Type'}")
                out.append("\u2500" * 45)
                for d in devices:
                    out.append(f"{d['ip']:<18} {d['mac']:<20} {d['type']}")
                out.append(f"\nReview for unknown devices regularly")
            else:
                out.append("Could not scan")
        except Exception as e:
            out.append(f"Error: {str(e)}")
        return '\n'.join(out)
