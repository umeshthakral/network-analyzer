"""Bounded, opt-in candidate preparation for offline WPA2 verification."""

import os
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from core.offline_pmkid import MAX_CANDIDATES, MAX_WORDLIST_BYTES
from core.wordlist_manager import builtin_candidates


COMMON_URL = ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
              "Passwords/Common-Credentials/10k-most-common.txt")
CACHE_NAME = "common_5k.txt"


def _clean_candidates(lines):
    result = []
    seen = set()
    for line in lines:
        value = line.rstrip("\r\n")
        if (8 <= len(value) <= 63 and value.isascii()
                and all(32 <= ord(char) <= 126 for char in value)
                and value not in seen):
            result.append(value)
            seen.add(value)
        if len(result) >= MAX_CANDIDATES:
            break
    return result


def prepared_candidates(wordlist_dir, manager=None):
    """Prefer a bounded public cache, then previously imported lists, then built-ins."""
    cache = Path(wordlist_dir) / CACHE_NAME
    if cache.is_file():
        with cache.open("rb") as handle:
            data = handle.read(MAX_WORDLIST_BYTES + 1)
        if len(data) > MAX_WORDLIST_BYTES:
            raise ValueError("Cached candidate list exceeds the 1 MB limit")
        try:
            return _clean_candidates(data.decode("utf-8").splitlines())
        except UnicodeError:
            raise ValueError("Cached candidate list must be UTF-8") from None
    if manager is not None and manager.has_wordlists():
        return _clean_candidates(manager.get_candidate_passwords(MAX_CANDIDATES))
    return _clean_candidates(builtin_candidates())


def download_common_candidates(wordlist_dir):
    """Fetch a fixed public source after the UI has obtained explicit consent."""
    folder = Path(wordlist_dir)
    if not folder.is_dir():
        raise ValueError("Candidate cache directory does not exist")
    request = urllib.request.Request(COMMON_URL, headers={"User-Agent": "NetworkSecurityAuditor"})
    with urllib.request.urlopen(request, timeout=15) as response:
        destination = urllib.parse.urlparse(response.geturl())
        if destination.scheme != "https" or destination.hostname != "raw.githubusercontent.com":
            raise ValueError("Candidate download redirected outside the approved source")
        data = response.read(MAX_WORDLIST_BYTES + 1)
    if len(data) > MAX_WORDLIST_BYTES:
        raise ValueError("Public candidate list exceeds the 1 MB limit")
    try:
        candidates = _clean_candidates(data.decode("utf-8").splitlines())
    except UnicodeError:
        raise ValueError("Public candidate list must be UTF-8") from None
    if not candidates:
        raise ValueError("Public candidate list has no supported WPA2 passphrases")
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                         dir=folder, delete=False) as handle:
            temp_path = Path(handle.name)
            handle.write("\n".join(candidates) + "\n")
        os.replace(temp_path, folder / CACHE_NAME)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return len(candidates)
