"""Bounded, offline observations of operator-scoped source and log folders."""

import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from core.engagement import Assessment, EngagementStore

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9/3.10 can still run the other checks.
    tomllib = None


MAX_FILES = 500
MAX_FILE_BYTES = 256_000
MAX_LOG_BYTES = 1_000_000
MAX_TOTAL_BYTES = 8_000_000
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "target", "__pycache__"}
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".yaml",
                   ".yml", ".json", ".xml", ".toml", ".properties", ".env"}
LOG_SUFFIXES = {".log", ".txt", ".jsonl"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "package.json",
             "package-lock.json", "pom.xml"}
LITERAL = re.compile(
    r"""(?i)\b(?:api[_-]?key|secret|access[_-]?token|password)\b\s*[:=]\s*([\"'])([^\"'\r\n]{8,})\1"""
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
UNSAFE = {
    "shell=True": re.compile(r"\bshell\s*=\s*True\b"),
    "TLS verification disabled": re.compile(r"\bverify\s*=\s*False\b"),
    "pickle deserialization": re.compile(r"\bpickle\.loads\s*\("),
}
AUTH_FAILURE = re.compile(
    r"failed (?:login|password|authentication)|invalid user|authentication failed|401 unauthorized",
    re.IGNORECASE,
)
ERROR = re.compile(r"\b(?:ERROR|FATAL|CRITICAL)\b", re.IGNORECASE)


def _files(root, kind):
    """Never traverse links, and cap file count and total bytes."""
    suffixes = SOURCE_SUFFIXES if kind == "repository" else LOG_SUFFIXES
    selected = []
    total_bytes = 0
    limited = False
    inspected = 0
    def onerror(_error):
        nonlocal limited
        limited = True

    for current, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        dirs[:] = sorted(
            name for name in dirs
            if name not in SKIP_DIRS
            and not (Path(current) / name).is_symlink()
            and not getattr(Path(current) / name, "is_junction", lambda: False)()
            and (Path(current) / name).resolve().is_relative_to(root)
        )
        for name in sorted(files):
            inspected += 1
            if inspected > 5000:
                return selected, True
            path = Path(current) / name
            if (path.is_symlink()
                    or (path.suffix.lower() not in suffixes
                        and not (kind == "repository" and
                                 (name in MANIFESTS or name == ".env" or name.startswith(".env."))))
                    or not path.resolve().is_relative_to(root)):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                limited = True
                continue
            maximum = MAX_FILE_BYTES if kind == "repository" else MAX_LOG_BYTES
            if size > maximum:
                limited = True
                continue
            if len(selected) == MAX_FILES or total_bytes + size > MAX_TOTAL_BYTES:
                return selected, True
            total_bytes += size
            selected.append(path)
    return selected, limited


def _observation(check, folder, outcome, evidence, recommendation="", severity="INFO"):
    return Assessment(check, folder, "", outcome, evidence, recommendation,
                      severity, asset_kind=("repository" if check.startswith("source.") else "logs"))


def _inventory(path, raw):
    """Count declared dependencies only; no package download or CVE inference."""
    if path.name == "requirements.txt":
        return sum(bool(re.match(r"^[A-Za-z0-9_.-]+(?:\[[\w,.-]+\])?\s*(?:[<>=!~]=?.*)?$", line))
                   and not line.startswith(("#", "-"))
                   for line in raw.decode("utf-8", errors="replace").splitlines())
    if path.name == "pyproject.toml":
        if tomllib is None:
            raise ValueError("pyproject.toml requires Python 3.11+")
        data = tomllib.loads(raw.decode("utf-8"))
        project = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        return len(project.get("dependencies", [])) + len(poetry)
    if path.name == "package.json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Invalid package.json")
        fields = [data.get(key, {}) for key in ("dependencies", "devDependencies")]
        if any(not isinstance(field, dict) for field in fields):
            raise ValueError("Invalid dependency map")
        return sum(len(field) for field in fields)
    if path.name == "package-lock.json":
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
            raise ValueError("Unsupported lockfile version")
        return max(0, len(data["packages"]) - 1)
    if path.name == "pom.xml":
        if b"<!DOCTYPE" in raw.upper():
            raise ValueError("DOCTYPE not supported")
        root = ET.fromstring(raw)
        return len(root.findall(".//{*}dependencies/{*}dependency"))
    raise ValueError("Unsupported manifest")


def assess_repository(folder, engagement):
    root = Path(EngagementStore._canonical_folder(folder))
    if not engagement.permits_folder(str(root), "repository"):
        raise PermissionError("Repository outside active engagement or scope expired")
    files, limited = _files(root, "repository")
    matches = {"source.credential_pattern": [], "source.unsafe_pattern": []}
    manifest_count = 0
    dependency_count = 0
    parse_errors = 0
    readable = 0
    for path in files:
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            limited = True
            continue
        if len(raw) > MAX_FILE_BYTES:
            limited = True
            continue
        readable += 1
        relative = path.relative_to(root).as_posix()
        if path.name in MANIFESTS:
            manifest_count += 1
            try:
                dependency_count += _inventory(path, raw)
            except (ValueError, TypeError, ET.ParseError, UnicodeError):
                parse_errors += 1
        if (path.suffix.lower() not in SOURCE_SUFFIXES
                and path.name != ".env"
                and not path.name.startswith(".env.")):
            continue
        for line_no, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
            if PRIVATE_KEY.search(line):
                matches["source.credential_pattern"].append(f"{relative}:{line_no} private-key marker")
            match = LITERAL.search(line)
            if match and not any(word in match.group(2).lower()
                                 for word in ("example", "placeholder", "changeme", "your_", "${")):
                matches["source.credential_pattern"].append(f"{relative}:{line_no} literal assignment")
            for label, pattern in UNSAFE.items():
                if pattern.search(line):
                    matches["source.unsafe_pattern"].append(f"{relative}:{line_no} {label}")
    observations = []
    for check, evidence in matches.items():
        summary = f"{len(evidence)} matching locations in {readable} files"
        if evidence:
            summary += "; " + ", ".join(evidence[:12])
        if limited:
            summary += "; scan incomplete (limits or unreadable files)"
        observations.append(_observation(
            check, str(root), "confirmed" if evidence else "inconclusive" if limited or not readable else "not_detected",
            summary, "Review each match and remove exposed values or unsafe calls" if evidence else "",
            "HIGH" if evidence and check == "source.credential_pattern" else "MEDIUM" if evidence else "INFO",
        ))
    inventory = (f"{dependency_count} declared dependencies in {manifest_count} manifest(s); "
                 f"{parse_errors} parse errors. No vulnerability database checked.")
    if limited:
        inventory += " Scan incomplete."
    observations.append(_observation(
        "source.dependencies", str(root),
        "observed" if manifest_count and not parse_errors and not limited else "inconclusive",
        inventory,
        "Review dependency versions using an approved vulnerability feed" if manifest_count else "",
    ))
    return observations


def assess_logs(folder, engagement):
    root = Path(EngagementStore._canonical_folder(folder))
    if not engagement.permits_folder(str(root), "logs"):
        raise PermissionError("Log folder outside active engagement or scope expired")
    files, limited = _files(root, "logs")
    counts = {"log.auth_failures": 0, "log.error_burst": 0}
    locations = {key: [] for key in counts}
    readable = 0
    for path in files:
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_LOG_BYTES + 1)
        except OSError:
            limited = True
            continue
        if len(raw) > MAX_LOG_BYTES:
            limited = True
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        readable += 1
        relative = path.relative_to(root).as_posix()
        for line_no, line in enumerate(lines, 1):
            for check, rule in (("log.auth_failures", AUTH_FAILURE), ("log.error_burst", ERROR)):
                if rule.search(line):
                    counts[check] += 1
                    if len(locations[check]) < 12:
                        locations[check].append(f"{relative}:{line_no}")
    results = []
    for check, count in counts.items():
        threshold = 5 if check == "log.auth_failures" else 10
        evidence = f"{count} matching lines in {readable} log files"
        if locations[check]:
            evidence += "; locations " + ", ".join(locations[check])
        if limited:
            evidence += "; scan incomplete (limits or unreadable files)"
        results.append(_observation(
            check, str(root),
            "confirmed" if count >= threshold else "inconclusive" if limited or not readable
            else "observed" if count else "not_detected",
            evidence,
            "Investigate log context and tune detection rules" if count >= threshold else "",
            "MEDIUM" if count >= threshold else "INFO",
        ))
    return results
