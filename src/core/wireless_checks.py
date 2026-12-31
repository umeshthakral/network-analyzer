"""Read-only checks based strictly on fields returned by the Wi-Fi scan."""

from core.engagement import Assessment
from core.network_utils import normalize_mac


def assess_wireless(network, engagement):
    if not engagement.permits(network):
        raise PermissionError("Network or BSSID is outside the active engagement or scope expired")
    ssid = network["ssid"]
    bssids = {
        normalize_mac(b.get("bssid", ""))
        for b in network["bssids"]
        if normalize_mac(b.get("bssid", "")) in engagement.authorized_bssids(ssid)
    }
    auth = network.get("authentication", "").lower()
    cipher = network.get("encryption", "").lower()
    if "wep" in auth or auth == "open":
        outcome, severity, recommendation = "confirmed", "CRITICAL", "Use WPA2-AES or WPA3"
    elif "wpa3" in auth:
        outcome, severity, recommendation = "not_detected", "INFO", ""
    elif "wpa2" in auth:
        outcome, severity, recommendation = "not_detected", "INFO", ""
    elif auth == "wpa" or auth.startswith("wpa-personal"):
        outcome, severity, recommendation = "confirmed", "HIGH", "Upgrade to WPA2-AES or WPA3"
    else:
        outcome, severity, recommendation = "inconclusive", "INFO", "Confirm authentication on the router"
    results = []
    for bssid in sorted(bssids):
        results.append(Assessment(
            "wireless.authentication", ssid, bssid, outcome,
            f"Scan reports authentication={auth or 'unknown'}",
            recommendation, severity,
        ))
        if not cipher:
            results.append(Assessment(
                "wireless.cipher", ssid, bssid, "inconclusive",
                "Scan did not report a cipher", "Check cipher in router settings",
            ))
        else:
            results.append(Assessment(
                "wireless.cipher", ssid, bssid, "not_detected",
                f"Scan reports encryption={cipher}",
            ))
            results.append(Assessment(
                "wireless.tkip", ssid, bssid,
                "confirmed" if "tkip" in cipher else "not_detected",
                f"Scan reports encryption={cipher}",
                "Disable TKIP; use AES/CCMP" if "tkip" in cipher else "",
                "HIGH" if "tkip" in cipher else "INFO",
            ))
    return results
