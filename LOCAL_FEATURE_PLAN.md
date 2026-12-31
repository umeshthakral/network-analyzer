# Local capability implementation plan

This is the delivery checklist for Decepticon-inspired capabilities that can
run inside this Windows Python app without the Decepticon agent/Docker runtime.
"Complete" below means a bounded, evidence-backed local implementation, NOT
feature parity with Decepticon or proof that a target is secure.

## Scope and acceptance criteria

1. [x] Wireless engagement: explicit owned SSID/BSSID pairs, expiry and BSSID
   exclusions. Active legacy demonstrations are hidden; unrelated nearby APs
   cannot be assessed through the supported GUI.
2. [x] Wireless read-only checks: scan-advertised authentication/cipher/TKIP,
   with unobserved capabilities clearly marked `not_tested` or `inconclusive`.
3. [x] Persisted plan, coverage, peer-review decision, manual remediation owner,
   and retest. The assessor's name cannot serve as the reviewer; reviewer
   identity is still self-declared, not authenticated.
4. [x] Local target scope: add an explicitly approved repository folder or
   log folder without requiring a Wi-Fi target. Resolve the path, reject
   symlink/junction roots and exclude linked children. Expiry must still apply.
5. [x] Offline source checks: bounded read-only scan for literal credential
   candidates and potentially unsafe constructs. Store rule, relative path
   and line number, NEVER a matched credential or source line. Results are
   candidates until peer review, not proven exploitability.
6. [x] Offline dependency inventory: parse supported manifests/lockfile
   metadata without downloading packages or claiming CVE coverage. Distinguish
   missing manifests and unsupported formats from a clean bill of health.
7. [x] Local log triage: bounded read-only failed-auth/error counts with
   per-file/line-number evidence only; no raw log lines, user IDs or IPs stored.
   No sensor, continuous monitoring or complete detection coverage is implied.
8. [x] Opt-in domain diagnostics: scope exact domain(s), explicitly confirm
   each run, query DNS and connect to HTTPS/443 with timeouts. Do not follow
   redirects, brute force, enumerate subdomains, or claim remote application
   security; classify failures as inconclusive, not safe. Prevent localhost,
   cloud metadata and private/reserved IP destinations.
9. [x] GUI: create/load local or wireless engagements, add targets, run only
   supported checks, show plan/coverage and review, and export HTML (escaped),
   JSON and text. Legacy active checks stay disabled.
10. [x] Verification: offline unit tests for scope expiry, wrong asset, link
    traversal, bounded scan, redaction, classification, plan persistence and
    report export; document Windows UI smoke-test limits.
11. [x] Owner-authorized credential review: explicitly select a profile saved
    on this Windows PC, read its existing key without changing Wi-Fi state,
    show it masked and temporarily reveal it on demand. An entered-passphrase
    alternative and rule-based fixes work without a saved profile. Never put
    the plaintext key into the session log, engagement record or export; a
    missing key is unknown, not "secure." This does not recover unsaved keys
    from nearby networks.
12. [x] Customer-facing proof: with an approved SSID/BSSID, optionally query
    Pwned Passwords using a SHA-1 hash prefix only, store redacted evidence
    of a match, and separate pending from independently reviewed findings in
    the report. A positive match proves exposure of an owner-provided key in
    that corpus; it is not proof of Wi-Fi password recovery or network entry.
13. [x] Bounded offline WPA2-Personal PMKID verification: import one
    operator-provided `WPA*01` record for the selected, approved SSID/BSSID,
    check at most 5,000 candidate passphrases without any live Wi-Fi operation,
    privately reveal only a cryptographic match and export redacted evidence.
    Missing capture, stronger keys, unsupported handshakes and WPA3 cannot be
    classified as safe. Capture origin validation is external.
14. [x] Optional passive capture path: on a separately configured
    monitor-mode adapter with Scapy and a capture driver, listen for a WPA2
    M1 PMKID for the approved BSSID for at most 60 seconds. No mode/channel
    changes, deauthentication, association or packet persistence. A missing
    PMKID is inconclusive; hardware operation remains unvalidated.
15. [x] Guided dashboard: scan opens network selection, scoped read-only checks
    run after written-scope confirmation, and context-aware proof options are
    suggested for the selected security mode. Advanced actions live behind
    one button; activity is retained in a pop-up log, not the main pane.
16. [x] Bounded offline candidates: re-use previously imported lists or built-ins,
    select a local file, or explicitly download at most 5,000 common candidates
    from a fixed HTTPS source. Check candidates only against an authorized
    WPA2-Personal PMKID. Legacy live attempts remain disabled.
17. [x] Optional exposure check after a PMKID match: query Pwned Passwords for
    only that verified candidate, transmit a SHA-1 prefix only, and record the
    redacted count/outcome. No breached-password dump is downloaded or stored.

Validation: `PYTHONPATH=src python -B -m unittest discover -s tests -v`
passes 48 tests; 1 symlink-child test is skipped where Windows does not
permit creating directory links. The GUI module imports and source parses.
The desktop GUI and a real authorized domain have **not** been exercised
end-to-end in this session. Any previously opened Tk window predates these
changes: close and relaunch it for a manual smoke test. Do not run domain
checks without explicit ownership approval.

## Runtime-dependent or unavailable integrations: NOT in this build

- Decepticon autonomous agent graphs, model routing, LLM skill orchestration,
  graph database, Docker/OpenShell sandbox, Kali toolchain and C2 sessions.
- Exploitation, credential attacks, phishing, persistence, wireless frame
  injection, AD/cloud/ICS/mobile specialists and automatic patch execution.
- AutoBot's local sensor/Blue mode, a continuous attack/defend/verify loop,
  and cloud/repo/provider-specific integrations needing credentials or their
  own deployment. A local log reader is not a Blue sensor.
- Vulnerability/CVE claims without an up-to-date, authenticated advisory
  source and matching package/version rules; no such feed is included.

## Guardrails

All targets are operator-declared. The app does not verify legal ownership or
authenticate reviewers. File and domain scope remain independent of Wi-Fi
scope. Checks use bounded resources and record only minimized evidence.
An exported context packet is NOT Decepticon authorization. Never turn an
SSID/BSSID into domain/IP permission or reactivate the legacy attack modules.

Source: https://github.com/BitterSecurity/Decepticon/blob/main/docs/engagement-workflow.md
Runtime boundary: https://github.com/BitterSecurity/Decepticon/blob/main/docs/architecture.md
