"""Passive PMKID observation on an already-configured monitor-mode adapter."""

import hashlib
import time

from core.network_utils import normalize_mac
from core.offline_pmkid import PMKIDRecord

try:
    from scapy.all import Dot11, EAPOL, get_if_list, sniff
except ImportError:
    Dot11 = EAPOL = get_if_list = sniff = None


def capture_interfaces():
    if get_if_list is None:
        raise RuntimeError("Install Scapy and a supported packet-capture driver first")
    return get_if_list()


def parse_m1_pmkid(eapol, ap_mac, client_mac, ssid):
    """Extract only a WPA2 pairwise M1 PMKID KDE, not arbitrary captured traffic."""
    if len(eapol) < 99 or eapol[1] != 3:
        return None
    length = int.from_bytes(eapol[2:4], "big")
    if length < 95 or len(eapol) < length + 4:
        return None
    frame = eapol[:length + 4]
    key_info = int.from_bytes(frame[5:7], "big")
    if (key_info & 7) != 2 or not key_info & 8 or not key_info & 0x80 or key_info & 0x100:
        return None
    size = int.from_bytes(frame[97:99], "big")
    if 99 + size != len(frame):
        return None
    try:
        ap = bytes.fromhex(normalize_mac(ap_mac).replace(":", ""))
        client = bytes.fromhex(normalize_mac(client_mac).replace(":", ""))
        ssid_bytes = ssid.encode("utf-8")
    except (ValueError, AttributeError, UnicodeError):
        return None
    if len(ap) != 6 or len(client) != 6 or not 1 <= len(ssid_bytes) <= 32:
        return None
    data = frame[99:]
    offset = 0
    while offset + 2 <= len(data):
        kind, size = data[offset:offset + 2]
        offset += 2
        if offset + size > len(data):
            return None
        value = data[offset:offset + size]
        if kind == 0xdd and size == 20 and value[:4] == b"\x00\x0f\xac\x04":
            pmkid = value[4:]
            source = (f"WPA*01*{pmkid.hex()}*{ap.hex()}*{client.hex()}*"
                      f"{ssid_bytes.hex()}***\n").encode("ascii")
            return PMKIDRecord(
                ssid, ssid_bytes, normalize_mac(ap_mac), ap, client,
                pmkid, hashlib.sha256(source).hexdigest(),
            )
        offset += size
    return None


def capture_pmkid(interface, network, engagement, timeout=60, cancel=None, progress=None):
    """Listen without mode switching, association, injection or persistent capture."""
    if sniff is None:
        raise RuntimeError("Scapy and a supported monitor-mode capture driver are required")
    if not interface or interface not in capture_interfaces():
        raise ValueError("Select a capture interface from the available list")
    if not engagement.permits(network):
        raise PermissionError("Selected SSID/BSSID is outside the active engagement")
    if "wpa2" not in network.get("authentication", "").lower() or \
            "personal" not in network.get("authentication", "").lower():
        raise ValueError("Only observed WPA2-Personal networks are supported")
    if not 1 <= timeout <= 120:
        raise ValueError("Capture duration must be between 1 and 120 seconds")
    allowed = engagement.authorized_bssids(network["ssid"]).intersection(
        {normalize_mac(b.get("bssid", "")) for b in network.get("bssids", [])}
    )
    found = []

    def on_packet(packet):
        try:
            if not packet.haslayer(Dot11) or not packet.haslayer(EAPOL):
                return
            wifi = packet[Dot11]
            if int(wifi.FCfield) & 3 != 2:
                return
            ap = normalize_mac(wifi.addr2 or "")
            if ap not in allowed:
                return
            record = parse_m1_pmkid(bytes(packet[EAPOL]), ap, wifi.addr1, network["ssid"])
            if record:
                found.append(record)
        except (AttributeError, TypeError, ValueError):
            return

    deadline = time.monotonic() + timeout
    try:
        while not found and time.monotonic() < deadline:
            if cancel is not None and cancel.is_set():
                return None
            if not engagement.permits(network):
                raise PermissionError("Engagement expired during capture")
            sniff(iface=interface, timeout=min(2, max(0.1, deadline - time.monotonic())),
                  store=False, prn=on_packet, stop_filter=lambda _packet: bool(found))
            if progress is not None:
                progress(max(0, int(deadline - time.monotonic())))
    except (OSError, RuntimeError):
        raise RuntimeError("Capture failed: verify monitor mode, driver and adapter channel") from None
    return found[0] if found else None
