"""Safe Windows network helpers shared by audit modules."""

import ipaddress
import re
import subprocess
from typing import Dict, Optional


_OUI_VENDORS = {
    "00:03:7F": "Atheros Communications",
    "00:0C:43": "Routerboard / MikroTik",
    "00:14:22": "Dell",
    "00:16:3E": "Xensource",
    "00:17:88": "Philips Lighting",
    "00:1A:11": "Google",
    "00:1B:63": "Apple",
    "00:1D:AA": "DrayTek",
    "00:1E:C2": "Apple",
    "00:1F:3A": "Samsung Electronics",
    "00:21:6A": "Intel Corporate",
    "00:22:48": "Dell",
    "00:24:D7": "Samsung Electronics",
    "00:25:9C": "Cisco Systems",
    "00:26:BB": "Cisco Systems",
    "00:27:19": "Cisco-Linksys",
    "00:30:AB": "Delta Networks",
    "00:50:56": "VMware",
    "04:18:D6": "Ubiquiti",
    "08:00:27": "Oracle VirtualBox",
    "08:55:31": "Cisco Meraki",
    "0C:8B:FD": "Cisco Systems",
    "10:27:F5": "Cisco Systems",
    "10:7B:44": "ASUSTek Computer",
    "14:CC:20": "TP-Link Technologies",
    "18:31:BF": "ASUSTek Computer",
    "18:65:90": "Apple",
    "18:D6:C7": "Cisco Systems",
    "1C:57:DC": "Cisco Meraki",
    "20:4E:7F": "Netgear",
    "24:4B:FE": "ASUSTek Computer",
    "24:5A:4C": "Ubiquiti",
    "28:6A:BA": "Apple",
    "2C:30:33": "Netgear",
    "2C:3A:28": "Fujitsu",
    "30:05:5C": "Cisco Systems",
    "30:57:14": "Cisco Meraki",
    "34:31:C4": "AVM GmbH",
    "34:E8:94": "TP-Link Technologies",
    "38:2C:4A": "Apple",
    "3C:37:86": "Cisco Systems",
    "40:16:7E": "ASUSTek Computer",
    "40:B0:34": "Apple",
    "44:94:FC": "Netgear",
    "48:22:54": "Cisco Systems",
    "4C:ED:FB": "ASUSTek Computer",
    "50:C7:BF": "TP-Link Technologies",
    "54:27:1E": "Ubiquiti",
    "58:9C:FC": "Cisco Systems",
    "5C:CF:7F": "Cisco Meraki",
    "60:38:E0": "Belkin International",
    "60:5B:30": "Cisco Systems",
    "64:16:66": "Cisco Meraki",
    "64:66:B3": "Cisco Systems",
    "68:72:51": "Ubiquiti",
    "6C:3B:6B": "Cisco Systems",
    "70:4F:57": "TP-Link Technologies",
    "70:72:CF": "Apple",
    "74:83:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "7C:8B:CA": "Cisco Meraki",
    "80:2A:A8": "Ubiquiti",
    "84:16:F9": "Cisco Systems",
    "84:D8:1B": "TP-Link Technologies",
    "88:3A:30": "Cisco Systems",
    "8C:3B:AD": "Netgear",
    "90:72:40": "Apple",
    "94:10:3E": "Belkin International",
    "98:DA:C4": "TP-Link Technologies",
    "9C:20:7B": "Apple",
    "A0:40:A0": "Apple",
    "A4:2B:8C": "Hewlett Packard",
    "A8:5E:45": "Cisco Systems",
    "AC:84:C6": "TP-Link Technologies",
    "AC:86:74": "Open Mesh / Datto",
    "B0:4A:39": "TP-Link Technologies",
    "B4:FB:E4": "Cisco Systems",
    "B8:27:EB": "Raspberry Pi",
    "BC:5F:F4": "ASUSTek Computer",
    "C0:25:E9": "Apple",
    "C0:56:27": "Belkin International",
    "C4:41:1E": "Belkin International",
    "C8:3A:35": "Tenda Technology",
    "CC:2D:E0": "Apple",
    "D0:37:45": "TP-Link Technologies",
    "D4:61:9D": "TP-Link Technologies",
    "D8:07:B6": "TP-Link Technologies",
    "DC:A6:32": "Raspberry Pi",
    "E0:63:DA": "Ubiquiti",
    "E4:95:6E": "Apple",
    "E8:48:B8": "TP-Link Technologies",
    "EC:08:6B": "TP-Link Technologies",
    "F0:9F:C2": "Ubiquiti",
    "F4:F2:6D": "TP-Link Technologies",
    "F8:1A:67": "TP-Link Technologies",
    "FC:EC:DA": "Ubiquiti",
}


def normalize_mac(value: str) -> str:
    compact = re.sub(r"[^0-9A-Fa-f]", "", value or "")
    if len(compact) != 12:
        return ""
    return ":".join(compact[index:index + 2].upper() for index in range(0, 12, 2))


def mac_vendor(value: str) -> str:
    mac = normalize_mac(value)
    if not mac:
        return "Unknown"
    first_octet = int(mac[:2], 16)
    if first_octet & 0x02:
        return "Locally administered / randomized MAC"
    return _OUI_VENDORS.get(mac[:8], "Unknown vendor")


def is_private_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def command_output(command, timeout: int = 10) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return (result.stdout or "") + (result.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return ""


def get_default_gateway() -> Optional[str]:
    output = command_output(["ipconfig"])
    for line in output.splitlines():
        if "Default Gateway" not in line:
            continue
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        if match and match.group(0) != "0.0.0.0":
            return match.group(0)
    return None


def connected_wifi_details() -> Dict[str, str]:
    output = command_output(["netsh", "wlan", "show", "interfaces"])
    details = {
        "state": "Unknown",
        "ssid": "",
        "bssid": "",
        "authentication": "",
        "cipher": "",
        "channel": "",
        "profile": "",
    }
    for raw in output.splitlines():
        if ":" not in raw:
            continue
        key, value = (part.strip() for part in raw.split(":", 1))
        normalized = key.lower()
        # Exact key match only — avoid BSSID matching SSID, AP BSSID, etc.
        if normalized == "state":
            details["state"] = value
        elif normalized == "ssid":
            details["ssid"] = value
        elif normalized in ("bssid", "ap bssid"):
            details["bssid"] = value
        elif normalized == "authentication":
            details["authentication"] = value
        elif normalized == "cipher":
            details["cipher"] = value
        elif normalized == "channel":
            details["channel"] = value
        elif normalized == "profile":
            details["profile"] = value
    return details


def is_wifi_connected_to(target_ssid: str) -> bool:
    """True only when interface State is exactly 'connected' to target_ssid.

    Critical: never use ``'connected' in text`` — it matches 'disconnected'.
    """
    if not target_ssid:
        return False
    details = connected_wifi_details()
    state = (details.get("state") or "").strip().lower()
    # Reject disconnected / disconnecting / authenticating / etc.
    if state != "connected":
        return False
    current = (details.get("ssid") or "").strip()
    # Exact SSID match (case-insensitive). Do not use substring of full netsh dump.
    return current.lower() == target_ssid.strip().lower()


def xml_escape(value: str) -> str:
    """Escape text for inclusion in WLAN profile XML elements."""
    if value is None:
        return ""
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def wlan_auth_encryption(auth_hint: str = "") -> tuple:
    """Map scan auth string to netsh profile authentication + encryption values."""
    auth = (auth_hint or "").lower()
    if "wpa3" in auth:
        return "WPA3SAE", "AES"
    if "wpa2" in auth or "wpa" in auth:
        return "WPA2PSK", "AES"
    if "wep" in auth:
        return "open", "WEP"
    return "WPA2PSK", "AES"


def build_wlan_profile_xml(ssid: str, password: str, auth_hint: str = "") -> str:
    """Build a valid WLANProfile XML for WPA2/WPA3 personal networks."""
    auth, encryption = wlan_auth_encryption(auth_hint)
    safe_ssid = xml_escape(ssid)
    safe_pw = xml_escape(password)
    return (
        '<?xml version="1.0"?>'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
        f"<name>{safe_ssid}</name>"
        "<SSIDConfig><SSID>"
        f"<name>{safe_ssid}</name>"
        "</SSID></SSIDConfig>"
        "<connectionType>ESS</connectionType>"
        "<connectionMode>manual</connectionMode>"
        "<MSM><security><authEncryption>"
        f"<authentication>{auth}</authentication>"
        f"<encryption>{encryption}</encryption>"
        "<useOneX>false</useOneX>"
        "</authEncryption><sharedKey>"
        "<keyType>passPhrase</keyType>"
        "<protected>false</protected>"
        f"<keyMaterial>{safe_pw}</keyMaterial>"
        "</sharedKey></security></MSM>"
        "</WLANProfile>"
    )


def parse_netsh_profile_names(output: str) -> list:
    """Parse profile names from `netsh wlan show profiles` (exact name after colon)."""
    names = []
    for line in (output or "").splitlines():
        if "All User Profile" not in line and "User Profile" not in line:
            continue
        if ":" not in line:
            continue
        name = line.split(":", 1)[1].strip()
        if name:
            names.append(name)
    return names


def extract_key_content(profile_detail_output: str) -> Optional[str]:
    """Extract Key Content from `netsh wlan show profile ... key=clear`."""
    for line in (profile_detail_output or "").splitlines():
        # Match only the Key Content line (not "Security key : Present")
        if "Key Content" not in line:
            continue
        if ":" not in line:
            continue
        value = line.split(":", 1)[1].strip()
        return value if value else None
    return None


def is_supported_capture_file(path: str) -> bool:
    return path.lower().endswith((".pcap", ".pcapng", ".cap", ".hc22000"))
