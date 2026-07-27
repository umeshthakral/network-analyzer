"""Professional PDF-ready HTML report generator."""

from datetime import datetime
import os

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',Arial,sans-serif;color:#2c3e50;background:#f5f6fa;padding:20px}
.container{max-width:1000px;margin:0 auto;background:#fff;padding:40px;border-radius:8px;box-shadow:0 2px 20px rgba(0,0,0,.1)}
.header{text-align:center;border-bottom:3px solid #3498db;padding-bottom:20px;margin-bottom:30px}
.header h1{color:#2c3e50;font-size:28px}
.header .sub{color:#7f8c8d;font-size:14px;margin-top:5px}
.meta{display:flex;justify-content:space-between;margin-bottom:30px}
.meta div{flex:1;text-align:center;padding:15px;background:#f8f9fa;border-radius:6px;margin:0 5px}
.meta .value{font-size:32px;font-weight:bold;color:#3498db}
.meta .label{font-size:11px;color:#7f8c8d;text-transform:uppercase;margin-top:5px}
.meta .danger .value{color:#e74c3c}
.meta .success .value{color:#27ae60}
.section{margin:30px 0}
.section h2{color:#2980b9;border-bottom:2px solid #ecf0f1;padding-bottom:8px;margin-bottom:15px;font-size:18px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#34495e;color:#fff;padding:10px 8px;text-align:left;font-weight:600}
td{padding:8px;border-bottom:1px solid #ecf0f1}
tr:hover{background:#f8f9fa}
.finding{padding:12px;margin:10px 0;border-radius:4px;border-left:4px solid}
.critical{background:#ffeaea;border-color:#e74c3c}
.high{background:#fff3cd;border-color:#f39c12}
.medium{background:#fff8e1;border-color:#f1c40f}
.low{background:#e8f5e9;border-color:#27ae60}
.footer{margin-top:40px;padding-top:20px;border-top:1px solid #ecf0f1;text-align:center;color:#95a5a6;font-size:12px}
@media print{body{background:#fff;padding:0}.container{box-shadow:none;border-radius:0;max-width:100%}}
"""


def generate_html_report(session_logger, config, output_path):
    events = session_logger.get_events()
    successful = session_logger.get_successful()
    passwords = session_logger.get_passwords_found()

    client = config.get('client_name', '') or 'Client'
    company = config.get('company_name', 'Network Security Auditor')
    footer = config.get('report_footer', '')
    redact = config.get('password_redact', True)

    def r(pw):
        if not pw or not redact:
            return pw or 'N/A'
        if len(pw) <= 2:
            return '**'
        return pw[0] + '*' * (len(pw) - 2) + pw[-1]

    now = datetime.now().strftime('%Y-%m-%d %H:%M')

    rows = ""
    for i, e in enumerate(events, 1):
        status = "SUCCESS" if e['success'] else "INFO"
        target = e.get('target', '')
        action = e.get('action', '')
        vals = e.get('values_used', {})
        found = vals.get('found_value') or vals.get('found_password') or vals.get('password') or ''
        color = '#27ae60' if e['success'] else '#e74c3c'
        rows += f"<tr><td>{i}</td><td>{e['timestamp']}</td><td>{e['event_type']}</td><td>{action}</td><td>{target}</td><td style='color:{color}'>{status}</td><td>{r(str(found))}</td></tr>"

    pw_rows = ""
    for p in passwords:
        pw_rows += f"<tr><td>{p['timestamp']}</td><td>{p['action']}</td><td>{p['target']}</td><td style='color:#e74c3c'>{r(str(p.get('values_used', {}).get('found_value', '')))}</td></tr>"

    pw_table = f"<table><tr><th>Time</th><th>Method</th><th>Target</th><th>Credential</th></tr>{pw_rows}</table>" if pw_rows else "<p>No credentials were discovered during this audit.</p>"

    networks_tested = len(set(e.get('target', '') for e in events if e.get('target')))

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Security Audit Report - {client}</title>
<style>{CSS}</style></head><body>
<div class="container">
<div class="header">
    <h1>Network Security Audit Report</h1>
    <div class="sub">Prepared for: <strong>{client}</strong> | {now}</div>
</div>

<div class="meta">
    <div><div class="value">{len(events)}</div><div class="label">Total Operations</div></div>
    <div class="danger"><div class="value">{len(successful)}</div><div class="label">Vulnerabilities Found</div></div>
    <div class="danger"><div class="value">{len(passwords)}</div><div class="label">Passwords Discovered</div></div>
    <div><div class="value">{networks_tested}</div><div class="label">Networks Tested</div></div>
</div>

<div class="section">
    <h2>Credentials Discovered</h2>
    {pw_table}
</div>

<div class="section">
    <h2>Complete Event Timeline</h2>
    <table><tr><th>#</th><th>Time</th><th>Type</th><th>Action</th><th>Target</th><th>Result</th><th>Value</th></tr>
    {rows}
    </table>
</div>

<div class="section">
    <h2>Recommendations</h2>
    <div class="finding critical"><strong>CRITICAL:</strong> Change all discovered passwords immediately. Disable WPS on all routers. Change default router admin credentials.</div>
    <div class="finding high"><strong>HIGH:</strong> Upgrade to WPA3 where supported. Enable Protected Management Frames (802.11w). Use 12+ character random passwords.</div>
    <div class="finding medium"><strong>MEDIUM:</strong> Implement quarterly security audits. Lock PCs when unattended. Review router firmware updates.</div>
    <div class="finding low"><strong>LOW:</strong> Document wireless security policies. Train users on security best practices.</div>
</div>

<div class="footer">
    <p>Generated by {company}</p>
    <p>{footer}</p>
    <p>Confidential - For authorized recipients only</p>
</div>
</div></body></html>"""

    os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else '.', exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    return output_path
