"""Application configuration - loaded from config.json with safe defaults."""

import json
import os


DEFAULTS = {
    "demo_max_attempts": 300,
    "deep_scan_max_attempts": 5000,
    "password_redact": True,
    "show_try_yourself": True,
    "client_name": "",
    "company_name": "Network Security Auditor",
    "report_footer": "https://github.com/umeshthakral/network-analyzer",
    "auto_clear_logs_on_exit": False,
    "wordlist_default_source": "NCSC-100K",
}


class AppConfig:
    def __init__(self, config_path=None):
        if config_path is None:
            base = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
            config_path = os.path.join(base, 'config.json')
        self.config_path = config_path
        self.data = dict(DEFAULTS)
        self._load()

    def _load(self):
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    self.data.update(loaded)
            except Exception:
                pass

    def save(self):
        try:
            with open(self.config_path, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, indent=2)
        except Exception:
            pass

    def get(self, key, default=None):
        return self.data.get(key, DEFAULTS.get(key, default))

    def set(self, key, value):
        self.data[key] = value
        self.save()

    def redact(self, password):
        """Return password or redacted form based on config."""
        if not password:
            return password
        if self.get('password_redact', True):
            if len(password) <= 2:
                return '**'
            return password[0] + ('*' * (len(password) - 2)) + password[-1]
        return password

    def reveal(self, password):
        """Always return full password (for internal verified use)."""
        return password
