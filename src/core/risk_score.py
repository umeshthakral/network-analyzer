"""Risk score calculator - single 0-100 security score for dashboards."""


def calculate_risk_score(network, findings=None, attack_results=None):
    """
    Calculate security score 0-100 (100 = fully secure).
    Returns (score, grade, breakdown_list)
    """
    score = 100
    breakdown = []

    auth = (network or {}).get('authentication', '').lower()
    encryption = (network or {}).get('encryption', '').lower()
    ssid = (network or {}).get('ssid', 'Unknown')

    # Encryption scoring
    if 'wep' in auth or 'open' in auth:
        score -= 40
        breakdown.append(("-40", "Critical encryption: WEP/Open"))
    elif 'wpa' in auth and 'wpa2' not in auth and 'wpa3' not in auth:
        score -= 20
        breakdown.append(("-20", "Deprecated WPA-TKIP"))
    elif 'wpa2' in auth and 'tkip' in encryption:
        score -= 15
        breakdown.append(("-15", "WPA2 with TKIP"))
    elif 'wpa2' in auth:
        score -= 5
        breakdown.append(("-5", "WPA2 (upgrade to WPA3 recommended)"))
    elif 'wpa3' in auth:
        breakdown.append(("+0", "WPA3 excellent"))

    # Attack results
    if attack_results:
        for name, success in attack_results.items():
            if success:
                if 'WPS' in name:
                    score -= 25
                    breakdown.append(("-25", f"{name} succeeded"))
                elif 'Dictionary' in name:
                    score -= 30
                    breakdown.append(("-30", f"{name} cracked password"))
                elif 'Router' in name:
                    score -= 25
                    breakdown.append(("-25", f"{name} admin default"))
                elif 'Extract' in name:
                    score -= 10
                    breakdown.append(("-10", f"{name} found saved passwords"))
                else:
                    score -= 10
                    breakdown.append(("-10", f"{name} succeeded"))

    # Findings from remediation
    if findings:
        for f in findings:
            sev = f.get('severity', '')
            if sev == 'CRITICAL':
                score -= 15
                breakdown.append(("-15", f"Critical: {f.get('title', '')}"))
            elif sev == 'HIGH':
                score -= 10
                breakdown.append(("-10", f"High: {f.get('title', '')}"))
            elif sev == 'MEDIUM':
                score -= 5
                breakdown.append(("-5", f"Medium: {f.get('title', '')}"))

    score = max(0, min(100, score))

    if score >= 85:
        grade = "A - EXCELLENT"
        color = "#27ae60"
        label = "ENTERPRISE-GRADE"
    elif score >= 70:
        grade = "B - GOOD"
        color = "#2ecc71"
        label = "ADEQUATE"
    elif score >= 55:
        grade = "C - FAIR"
        color = "#f39c12"
        label = "NEEDS IMPROVEMENT"
    elif score >= 40:
        grade = "D - WEAK"
        color = "#e67e22"
        label = "BELOW STANDARD"
    else:
        grade = "F - CRITICAL"
        color = "#e74c3c"
        label = "IMMEDIATE ACTION REQUIRED"

    return {
        'score': score,
        'grade': grade,
        'color': color,
        'label': label,
        'ssid': ssid,
        'breakdown': breakdown
    }
