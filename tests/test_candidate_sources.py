import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.candidate_sources import (
    CACHE_NAME, COMMON_URL, download_common_candidates, prepared_candidates,
)
from core.wordlist_manager import WordlistManager


class FakeResponse:
    def __init__(self, content, url=COMMON_URL):
        self.content = content
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def geturl(self):
        return self.url

    def read(self, limit):
        return self.content[:limit]


class CandidateSourceTests(unittest.TestCase):
    @patch("core.candidate_sources.urllib.request.urlopen")
    def test_download_is_bounded_filters_invalid_entries_and_uses_a_fixed_source(self, urlopen):
        urlopen.return_value = FakeResponse(b"tiny\npassword123\npassword123\nshort\nWelcome2026!\n")
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(download_common_candidates(folder), 2)
            self.assertEqual(prepared_candidates(folder), ["password123", "Welcome2026!"])
            request = urlopen.call_args.args[0]
            self.assertEqual(request.full_url, COMMON_URL)
            self.assertNotIn("Office", request.full_url)
            self.assertTrue((Path(folder) / CACHE_NAME).is_file())

    @patch("core.candidate_sources.urllib.request.urlopen")
    def test_bad_response_cannot_replace_a_working_cache(self, urlopen):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder) / CACHE_NAME
            cache.write_text("oldpassword123\n", encoding="utf-8")
            urlopen.return_value = FakeResponse(b"password123\n", "https://untrusted.example/list")
            with self.assertRaises(ValueError):
                download_common_candidates(folder)
            self.assertEqual(prepared_candidates(folder), ["oldpassword123"])

    def test_builtin_list_works_without_download_or_saved_database(self):
        with tempfile.TemporaryDirectory() as folder:
            candidates = prepared_candidates(folder)
            self.assertIn("password123", candidates)
            self.assertLessEqual(len(candidates), 5_000)

    def test_previously_imported_database_is_reused_without_long_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = WordlistManager(folder)
            manager._import_passwords(
                ["tiny", "password123", "x" * 200, "Welcome2026!"],
                "offline-fixture",
            )
            self.assertEqual(
                prepared_candidates(folder, manager),
                ["password123", "Welcome2026!"],
            )
