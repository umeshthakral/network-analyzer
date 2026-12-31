"""Explicit, read-only audit of a Wi-Fi credential saved on this Windows PC."""

import re
import subprocess
from dataclasses import dataclass

from core.engagement import Assessment
from core.network_utils import normalize_mac, parse_netsh_profile_names


@dataclass(frozen=True)
class PasswordReview:
    verdict: str
    length: int
    reasons: tuple[str, ...]
    fixes: tuple[str, ...]


def list_saved_profiles():
    """List names only; never enumerate or print stored keys."""
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "profiles"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise RuntimeError("Could not list local Wi-Fi profiles") from None
    if result.returncode:
        raise RuntimeError("Could not list local Wi-Fi profiles")
    return list(dict.fromkeys(parse_netsh_profile_names(result.stdout)))


def read_saved_passphrase(profile):
    """Read one enumerated profile; caller must not log or persist the result."""
    if not profile or profile not in list_saved_profiles():
        raise ValueError("Select a profile saved on this Windows machine")
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "profile", f"name={profile}", "key=clear"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise RuntimeError("Could not inspect the selected profile") from None
    if result.returncode:
        raise RuntimeError("Could not inspect the selected profile")
    # A missing key is unknown (e.g. enterprise auth), never a successful password check.
    for line in result.stdout.splitlines():
        match = re.fullmatch(r"\s*Key Content\s*:\s*(.*?)\s*", line)
        if match:
            return match.group(1) or None
    return None


def review_passphrase(password, ssid=""):
    """Heuristics only, not a crack attempt or breach check; never return the key."""
    reasons = []
    if len(password) < 12:
        reasons.append("Short shared passphrase; use at least 16 random characters or 4-5 unrelated words.")
    if len(password) < 8:
        reasons.append("Below the WPA2-Personal passphrase minimum.")
    if password.isdigit():
        reasons.append("Numbers-only pattern is easy to guess.")
    if any(word in password.casefold() for word in
           ("password", "admin", "welcome", "letmein", "qwerty", "123456")):
        reasons.append("Contains a common guessable word or sequence.")
    if re.search(r"(.)\1{3,}", password):
        reasons.append("Contains a long repeated-character sequence.")
    fragment = re.sub(r"[^a-z0-9]", "", ssid.casefold())
    if len(fragment) >= 4 and fragment in re.sub(r"[^a-z0-9]", "", password.casefold()):
        reasons.append("Contains the network name.")
    return PasswordReview(
        "Needs improvement" if reasons else "No obvious weak pattern found (not proof of safety)",
        len(password),
        tuple(reasons),
        (
            "Set a unique 16-20+ character random passphrase or 4-5 unrelated words in the router.",
            "Enable WPA3-Personal where supported (otherwise WPA2-AES), and disable WPS.",
            "After changing the router key, reconnect your devices and remove old saved profiles.",
        ),
    )


def assess_wifi_credential(password, network, engagement, bssid, source,
                           breach_checker=None, profile_name=None):
    """Create redacted observations; never infer a key from the Wi-Fi scan."""
    if source not in {"saved_on_this_pc", "owner_entered"} or not password:
        raise ValueError("An owner-provided credential and its source are required")
    mac = normalize_mac(bssid)
    if (not engagement.permits(network)
            or mac not in engagement.authorized_bssids(network["ssid"])
            or mac not in {normalize_mac(b.get("bssid", "")) for b in network.get("bssids", [])}):
        raise PermissionError("This SSID/BSSID is outside the active engagement")
    auth = network.get("authentication", "").lower()
    if "personal" not in auth or not ("wpa2" in auth or "wpa3" in auth):
        raise ValueError("Credential evidence requires an observed WPA2/WPA3-Personal network")

    ssid = network["ssid"]
    if source == "saved_on_this_pc" and profile_name != ssid:
        raise ValueError("Saved profile must match the selected SSID")
    review = review_passphrase(password, ssid)
    origin = "Saved locally" if source == "saved_on_this_pc" else "Entered by the operator"
    observations = [Assessment(
        "wireless.credential_pattern", ssid, mac,
        "confirmed" if review.reasons else "not_detected",
        f"{origin}; {len(review.reasons)} local weak-pattern rule(s) matched; "
        f"length {review.length}. "
        f"{'Rules: ' + '; '.join(review.reasons) + '. ' if review.reasons else ''}"
        "Not recovered from Wi-Fi traffic. "
        "No rule match does not establish a safe password.",
        "Use a unique random Wi-Fi passphrase, enable WPA3-Personal where possible, "
        "disable WPS, and rotate the shared key on all devices."
        if review.reasons else "",
        "MEDIUM" if review.reasons else "INFO",
    )]
    if breach_checker is not None:
        observations.append(assess_password_breach(
            password, ssid, mac, breach_checker, origin="Owner-provided key"
        ))
    return observations


def assess_password_breach(password, ssid, bssid, breach_checker,
                           origin="Verified WPA2 candidate"):
    """Check one supplied value via hash-prefix lookup and retain no secret."""
    count, _description = breach_checker.check_password(password)
    if not isinstance(count, int) or isinstance(count, bool) or count < -1:
        raise ValueError("Invalid breach-check response")
    outcome = "confirmed" if count > 0 else "not_detected" if count == 0 else "inconclusive"
    evidence = (
        f"{origin}; Pwned Passwords returned {count:,} occurrence(s) via a SHA-1 "
        "prefix lookup. This corpus match alone does not establish which AP uses the key."
        if count > 0 else
        f"{origin}; no match in the queried Pwned Passwords corpus at this time. "
        "A zero count is not proof of safety."
        if count == 0 else
        "Pwned Passwords lookup unavailable; exposure is unknown."
    )
    return Assessment(
        "wireless.credential_breach", ssid, normalize_mac(bssid), outcome, evidence,
        "Rotate this Wi-Fi key, update authorized devices and remove obsolete saved profiles."
        if count > 0 else "",
        "HIGH" if count > 0 else "INFO",
    )
