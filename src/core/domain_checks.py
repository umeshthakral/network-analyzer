"""Explicitly scoped DNS and HTTPS certificate observations (no HTTP requests)."""

import ipaddress
import socket
import ssl
import time

from core.engagement import Assessment, normalize_domain


def _result(check, domain, outcome, evidence, recommendation="", severity="INFO"):
    return Assessment(check, domain, "", outcome, evidence, recommendation,
                      severity, asset_kind="domain")


def assess_domain(domain, engagement):
    domain = normalize_domain(domain)
    if not engagement.permits_domain(domain):
        raise PermissionError("Domain outside active engagement or scope expired")

    try:
        answers = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        addresses = {answer[4][0] for answer in answers}
        if not addresses or len(addresses) > 16:
            raise ValueError("No DNS answers or more than 16 addresses")
        # Never connect to a private, reserved, loopback or link-local endpoint.
        if any(not ipaddress.ip_address(value).is_global for value in addresses):
            raise ValueError("DNS included a non-public address; no connection made")
    except (OSError, ValueError) as exc:
        reason = ("non-public or unsupported DNS answer" if isinstance(exc, ValueError)
                  else "DNS resolution failed")
        return [
            _result("domain.dns", domain, "inconclusive", reason),
            _result("domain.tls", domain, "inconclusive", "TLS skipped because DNS was not safe to use"),
        ]

    results = [_result(
        "domain.dns", domain, "observed",
        f"{len(addresses)} public DNS address(es) resolved. Does not establish ownership or service security.",
    )]
    # Connect to the validated IP, not a newly resolved hostname (DNS rebinding).
    address = sorted(addresses)[0]
    try:
        with socket.create_connection((address, 443), timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=domain) as conn:
                certificate = conn.getpeercert()
        expiry = certificate.get("notAfter")
        if not expiry:
            raise ValueError("Certificate expiry unavailable")
        days = (ssl.cert_time_to_seconds(expiry) - time.time()) / 86400
        if days <= 14:
            results.append(_result(
                "domain.tls", domain, "confirmed",
                f"Validated certificate expires in {max(0, int(days))} days",
                "Renew the certificate before expiry", "MEDIUM",
            ))
        else:
            results.append(_result(
                "domain.tls", domain, "observed",
                f"Hostname-validated TLS certificate expires in {int(days)} days. "
                "No HTTP or application security checks were performed.",
            ))
    except ssl.SSLCertVerificationError as exc:
        expired = getattr(exc, "verify_code", None) == 10
        results.append(_result(
            "domain.tls", domain, "confirmed" if expired else "inconclusive",
            "TLS certificate expired" if expired else "TLS certificate could not be validated",
            "Renew the certificate" if expired else "Verify TLS configuration manually",
            "HIGH" if expired else "INFO",
        ))
    except (OSError, ValueError, ssl.SSLError):
        results.append(_result(
            "domain.tls", domain, "inconclusive",
            "HTTPS/443 connection or certificate inspection failed",
        ))
    return results
