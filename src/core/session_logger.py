"""Comprehensive session logger - records every action, result, and value used."""

import json
import os
from datetime import datetime


class SessionLogger:
    def __init__(self, log_dir):
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self.log_file = os.path.join(log_dir, 'session_log.json')
        self.detail_file = os.path.join(log_dir, 'session_detail.txt')
        self.events = []
        self._load()

    def _load(self):
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, 'r') as f:
                    self.events = json.load(f)
            except:
                self.events = []

    def _save(self):
        with open(self.log_file, 'w') as f:
            json.dump(self.events, f, indent=2)
        # Also write human-readable detail log
        with open(self.detail_file, 'w', encoding='utf-8') as f:
            f.write(self.generate_detail_log())

    def log(self, event_type, action, target="", success=False, values=None, details=None):
        """Log any event with structured data"""
        entry = {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'event_type': event_type,
            'action': action,
            'target': target,
            'success': success,
            'values_used': values or {},
            'details': details or {}
        }
        self.events.append(entry)
        self._save()
        return entry

    # Convenience methods for common event types
    def log_scan(self, networks_found, networks_data):
        self.log('SCAN', 'WiFi network scan', '',
                 success=networks_found > 0,
                 values={'networks_found': networks_found},
                 details={'networks': [{k: v for k, v in n.items() if k != 'bssids'}
                          for n in (networks_data or [])]})

    def log_password_found(self, method, target, password):
        self.log('PASSWORD_FOUND', method, target,
                 success=True,
                 values={'password': password, 'method': method})

    def log_attack_attempt(self, attack_type, target, attempt_count, elapsed, result, found_value=None):
        self.log('ATTACK', f'{attack_type} ({attempt_count} attempts, {elapsed:.1f}s)', target,
                 success=result,
                 values={'attempts': attempt_count, 'elapsed_seconds': round(elapsed, 1),
                        'found_value': found_value} if found_value else
                        {'attempts': attempt_count, 'elapsed_seconds': round(elapsed, 1)})

    def log_wps_check(self, target, wps_available, connected=False):
        self.log('WPS_CHECK', 'WPS vulnerability check', target,
                 success=wps_available,
                 values={'wps_available': wps_available, 'connected': connected})

    def log_router_check(self, target, credentials_tested, found_creds=None):
        self.log('ROUTER_CHECK', f'Router admin check ({credentials_tested} credentials)', target,
                 success=found_creds is not None,
                 values={'credentials_tested': credentials_tested, 'found_credentials': found_creds})

    def log_analysis(self, analysis_type, target, score=0, findings=None):
        self.log('ANALYSIS', analysis_type, target,
                 success=True,
                 values={'score': score},
                 details={'findings': findings or []})

    def log_breach_check(self, password_masked, found_count):
        self.log('BREACH_CHECK', 'HaveIBeenPwned API check', '',
                 success=found_count > 0,
                 values={'password_length': len(password_masked) if password_masked else 0,
                        'breach_count': found_count})

    # Report generation
    def get_events(self):
        return self.events

    def get_by_type(self, event_type):
        return [e for e in self.events if e['event_type'] == event_type]

    def get_successful(self):
        return [e for e in self.events if e['success']]

    def get_passwords_found(self):
        return [e for e in self.events
                if e['event_type'] in ('PASSWORD_FOUND', 'ATTACK')
                and e.get('values_used', {}).get('found_value')]

    def generate_detail_log(self):
        """Generate human-readable detailed log"""
        lines = []
        lines.append("=" * 70)
        lines.append("  NETWORK SECURITY AUDITOR - DETAILED SESSION LOG")
        lines.append("=" * 70)
        lines.append(f"  Session: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"  Total events: {len(self.events)}")
        lines.append("")

        for i, e in enumerate(self.events, 1):
            status = "SUCCESS" if e['success'] else "INFO" if e['event_type'] == 'SCAN' else "FAILED"
            lines.append(f"[{i:03d}] {e['timestamp']} [{status}] {e['event_type']}")
            lines.append(f"      Action: {e['action']}")
            if e['target']:
                lines.append(f"      Target: {e['target']}")
            if e.get('values_used'):
                for k, v in e['values_used'].items():
                    if k == 'password':
                        lines.append(f"      {k}: {v}")
                    elif isinstance(v, (int, float)):
                        lines.append(f"      {k}: {v:,}" if isinstance(v, int) and v > 999 else f"      {k}: {v}")
                    else:
                        lines.append(f"      {k}: {v}")
            if e.get('details'):
                for k, v in e['details'].items():
                    if isinstance(v, list) and len(v) > 5:
                        lines.append(f"      {k}: [{len(v)} items]")
                    elif not isinstance(v, (list, dict)):
                        lines.append(f"      {k}: {v}")
            lines.append("")

        # Summary
        passwords = self.get_passwords_found()
        if passwords:
            lines.append("-" * 70)
            lines.append("  PASSWORDS DISCOVERED:")
            for p in passwords:
                lines.append(f"  [{p['timestamp']}] {p['action']}")
                lines.append(f"    Target: {p['target']}")
                lines.append(f"    Value:  {p['values_used'].get('found_value', 'N/A')}")
            lines.append("")

        return '\n'.join(lines)

    def generate_report(self):
        """Generate comprehensive final report"""
        events = self.events
        if not events:
            return None

        successful = self.get_successful()
        passwords = self.get_passwords_found()

        report = []
        report.append("=" * 65)
        report.append("  NETWORK SECURITY AUDIT - COMPREHENSIVE REPORT")
        report.append("=" * 65)
        report.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"  Total operations: {len(events)}")
        report.append(f"  Successful actions: {len(successful)}")
        report.append(f"  Networks tested: {len(set(e.get('target','') for e in events if e.get('target')))}")
        report.append(f"  Passwords discovered: {len(passwords)}")
        report.append("")

        # Event timeline
        report.append("-" * 65)
        report.append("  EVENT TIMELINE:")
        report.append("-" * 65)
        for i, e in enumerate(events, 1):
            status = "[OK]" if e['success'] else "[--]" if e['event_type'] == 'SCAN' else "[!!]"
            target = f" on {e['target']}" if e.get('target') else ""
            report.append(f"  {i:03d}. {status} {e['timestamp']} | {e['event_type']}: {e['action']}{target}")
            vals = e.get('values_used', {})
            if vals.get('found_value'):
                report.append(f"       >>> FOUND: {vals['found_value']}")
            elif vals.get('password'):
                report.append(f"       Password: {vals['password']}")

        # Passwords discovered
        if passwords:
            report.append(f"\n{'-'*65}")
            report.append("  CREDENTIALS DISCOVERED:")
            report.append(f"{'-'*65}")
            for p in passwords:
                report.append(f"  [{p['timestamp']}] {p['action']}")
                report.append(f"    Target: {p['target']}")
                report.append(f"    Credential: {p['values_used'].get('found_value', 'N/A')}")
                report.append("")

        # Attack summary
        attacks = self.get_by_type('ATTACK')
        if attacks:
            report.append("-" * 65)
            report.append("  ATTACK SUMMARY:")
            report.append("-" * 65)
            for a in attacks:
                status = "BREACHED" if a['success'] else "RESISTED"
                report.append(f"  [{status}] {a['action']}")
                vals = a.get('values_used', {})
                if vals.get('attempts'):
                    report.append(f"    Attempts: {vals['attempts']:,} in {vals.get('elapsed_seconds', 0):.1f}s")
                if vals.get('found_value'):
                    report.append(f"    Found: {vals['found_value']}")

        # Remediation
        report.append(f"\n{'-'*65}")
        report.append("  RECOMMENDED ACTIONS:")
        report.append(f"{'-'*65}")
        if any(e['event_type'] == 'WPS_CHECK' and e['success'] for e in events):
            report.append("  [CRITICAL] Disable WPS on all routers")
        if any(e['event_type'] == 'ATTACK' and e['success'] and 'Dictionary' in e.get('action','') for e in events):
            report.append("  [CRITICAL] Change weak WiFi passwords to 12+ random chars")
        if any(e['event_type'] == 'PASSWORD_FOUND' and 'netsh' in e.get('action','') for e in events):
            report.append("  [HIGH] Lock PCs, use strong Windows passwords")
        if any(e['event_type'] == 'ROUTER_CHECK' and e['success'] for e in events):
            report.append("  [CRITICAL] Change router admin passwords")
        if any(e['event_type'] == 'BREACH_CHECK' and e['success'] for e in events):
            report.append("  [HIGH] Passwords found in breach databases - change immediately")
        report.append("  [ONGOING] Run quarterly security audits")
        report.append("  [ONGOING] Update router firmware")
        report.append("  [ONGOING] Upgrade to WPA3 where supported")

        report.append(f"\n{'='*65}")
        report.append("  Report: https://github.com/umeshthakral/network-analyzer")
        report.append(f"  Detail log: {self.detail_file}")

        return '\n'.join(report)

    def export_json(self, filepath):
        with open(filepath, 'w') as f:
            json.dump({
                'report_type': 'Network Security Audit',
                'generated': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'total_events': len(self.events),
                'successful': len(self.get_successful()),
                'passwords_discovered': len(self.get_passwords_found()),
                'events': self.events
            }, f, indent=2)

    def clear(self):
        self.events = []
        self._save()
