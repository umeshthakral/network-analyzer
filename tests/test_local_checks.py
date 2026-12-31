import json
import socket
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.domain_checks import assess_domain
from core.engagement import Assessment, EngagementStore, normalize_domain
from core.local_checks import assess_logs, assess_repository
from gui import NetworkSecurityAuditor


class LocalChecksTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.store = EngagementStore(self.root / "engagements")
        self.expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        self.store.create_local("Example Org", "Assessor", self.repo, "repository", self.expiry)
        self.store.add_folder(self.logs, "logs")

    def test_source_evidence_never_includes_secret_or_source_line(self):
        secret = "S3cretValue123!"
        (self.repo / ".env").write_text(f'PASSWORD="{secret}"\n', encoding="utf-8")
        (self.repo / "app.py").write_text("subprocess.run('a', shell=True)\n", encoding="utf-8")
        (self.repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
        (self.repo / "package-lock.json").write_text(
            '{"packages":{"":{"name":"app"},"node_modules/example":{"version":"1.0.0"}}}',
            encoding="utf-8",
        )
        results = assess_repository(self.repo, self.store.engagement)
        self.assertEqual({result.check_id for result in results},
                         {"source.credential_pattern", "source.unsafe_pattern", "source.dependencies"})
        self.assertEqual(results[0].outcome, "confirmed")
        self.assertEqual(results[1].outcome, "confirmed")
        self.assertEqual(results[2].outcome, "observed")
        self.assertIn("2 declared dependencies", results[2].evidence)
        for result in results:
            self.store.record(result)
        self.assertNotIn(secret, self.store.report())
        self.assertNotIn(secret, json.dumps(self.store.handoff()))
        self.assertIn(".env:1", self.store.report())
        self.assertEqual(len(self.store.plan), 5)
        self.assertEqual(self.store.local_coverage()[f"repository:{self.repo}"]
                         ["source.dependencies"], "observed")

    def test_unreadable_scope_or_large_file_cannot_claim_clear(self):
        (self.repo / "huge.py").write_bytes(b"a" * 256_001)
        results = assess_repository(self.repo, self.store.engagement)
        self.assertEqual(results[0].outcome, "inconclusive")
        self.assertIn("incomplete", results[0].evidence)
        with self.assertRaises(PermissionError):
            assess_repository(self.logs, self.store.engagement)
        with self.assertRaises(PermissionError):
            self.store.record(Assessment("source.dependencies", str(self.logs), "",
                                         "observed", "Unapproved scope", asset_kind="repository"))

    def test_linked_root_rejected(self):
        with patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaises(ValueError):
                self.store.add_folder(self.repo, "repository")

    def test_linked_child_is_not_followed(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text('PASSWORD="never-record-this-value"\n', encoding="utf-8")
        link = self.repo / "linked"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Creating directory symlinks is not permitted on this host")
        results = assess_repository(self.repo, self.store.engagement)
        self.assertEqual(results[0].outcome, "not_detected")

    def test_log_triage_keeps_counts_not_log_text(self):
        user_info = "alice@example.net 203.0.113.42"
        (self.logs / "events.log").write_text(
            (f"failed login {user_info}\n" * 5) + (f"ERROR {user_info}\n" * 10),
            encoding="utf-8",
        )
        results = assess_logs(self.logs, self.store.engagement)
        self.assertEqual([r.outcome for r in results], ["confirmed", "confirmed"])
        for result in results:
            self.store.record(result)
        self.assertNotIn(user_info, self.store.report())
        self.assertIn("events.log:1", self.store.report())
        reloaded = EngagementStore(self.store.root)
        reloaded.load(self.store.engagement.id)
        self.assertEqual(reloaded.local_coverage()[f"logs:{self.logs}"]["log.auth_failures"],
                         "confirmed")

    def test_domain_scope_blocks_private_dns_without_connecting(self):
        self.store.add_domain("owned.example.org")
        with patch("core.domain_checks.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("169.254.169.254", 443))
        ]), patch("core.domain_checks.socket.create_connection") as connect:
            results = assess_domain("owned.example.org", self.store.engagement)
        self.assertTrue(all(r.outcome == "inconclusive" for r in results))
        connect.assert_not_called()
        self.assertNotIn(str(self.repo), json.dumps(self.store.handoff()))
        self.assertNotIn("owned.example.org", json.dumps(self.store.handoff()))

    def test_domain_tls_uses_resolved_public_ip_and_hostname(self):
        self.store.add_domain("owned.example.org")
        cert = {"notAfter": (datetime.now(timezone.utc) + timedelta(days=60))
                .strftime("%b %d %H:%M:%S %Y GMT")}
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = cert
        with patch("core.domain_checks.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))
        ]), patch("core.domain_checks.socket.create_connection") as connect, \
                patch("core.domain_checks.ssl.create_default_context", return_value=context):
            results = assess_domain("owned.example.org", self.store.engagement)
        self.assertEqual([r.outcome for r in results], ["observed", "observed"])
        connect.assert_called_once_with(("93.184.216.34", 443), timeout=5)
        self.assertEqual(context.wrap_socket.call_args.kwargs["server_hostname"], "owned.example.org")

    def test_unapproved_and_reserved_domains_rejected(self):
        for name in ("localhost", "127.0.0.1", "https://owned.example.org",
                     "*.example.org", "metadata.google.internal"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalize_domain(name)
        self.store.add_domain("owned.example.org")
        with self.assertRaises(PermissionError):
            assess_domain("other.example.org", self.store.engagement)
        self.store.exclude_domain("owned.example.org")
        with self.assertRaises(PermissionError):
            assess_domain("owned.example.org", self.store.engagement)
        self.assertNotIn("domain:owned.example.org|domain.tls", self.store.plan)

    def test_html_export_escapes_operator_controlled_data(self):
        self.store.engagement.organization = "<script>alert(1)</script>"
        auditor = object.__new__(NetworkSecurityAuditor)
        auditor.engagements = self.store
        auditor._log = lambda _message: None
        auditor._status = lambda _message: None
        output = self.root / "report.html"
        with patch("gui.filedialog.asksaveasfilename", return_value=str(output)):
            auditor._export_report()
        html = output.read_text(encoding="utf-8")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_expired_local_and_domain_scopes_are_blocked(self):
        self.store.add_domain("owned.example.org")
        self.store.engagement.expires_at = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        with self.assertRaises(PermissionError):
            assess_repository(self.repo, self.store.engagement)
        with self.assertRaises(PermissionError):
            assess_domain("owned.example.org", self.store.engagement)


if __name__ == "__main__":
    unittest.main()
