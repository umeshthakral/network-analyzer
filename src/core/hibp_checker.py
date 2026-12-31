"""Have I Been Pwned API checker using k-anonymity (password NEVER sent)."""

import hashlib
import urllib.request
import urllib.error


class HIBPChecker:
    API_URL = "https://api.pwnedpasswords.com/range/"

    def check_password(self, password):
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1_hash[:5], sha1_hash[5:]
        try:
            req = urllib.request.Request(
                self.API_URL + prefix,
                headers={'User-Agent': 'NetworkSecurityAuditor', 'Add-Padding': 'true'})
            with urllib.request.urlopen(req, timeout=10) as response:
                payload = response.read(1_000_001)
            if len(payload) > 1_000_000:
                return -1, "Pwned Passwords response exceeded size limit"
            data = payload.decode('ascii')
            for line in data.splitlines():
                parts = line.split(':')
                if len(parts) == 2 and parts[0].strip() == suffix:
                    count = int(parts[1].strip())
                    return count, self._describe(count)
            return 0, "No match in current Pwned Passwords response"
        except Exception:
            return -1, "Pwned Passwords lookup unavailable"

    def _describe(self, count):
        if count > 10_000_000: return f"Found {count:,} times - EXTREMELY common breach password"
        if count > 1_000_000: return f"Found {count:,} times - Very common breach password"
        if count > 100_000: return f"Found {count:,} times - Common breach password"
        if count > 100: return f"Found {count:,} times"
        return f"Found {count} times - Rare but still breached"
