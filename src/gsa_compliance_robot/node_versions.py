"""Generic Node.js version policy checks for any repository.

Pure text-in / findings-out so the same keywords work on a local checkout, on
file contents fetched through the GitHub contents API, or on the runtime that
is executing the suite (``node --version``).

Every finding is a plain dict ``{feature, type, expected, actual, source}`` so
it can be appended directly to compliance discrepancy lists.

Finding types:
    VULNERABLE_NODE_VERSION           pinned version inside a vulnerable range
    POSSIBLY_VULNERABLE_NODE_VERSION  floating spec that may resolve into one
    UNPINNED_NODE_VERSION             alias / open range / unparseable spec

The default policy encodes CVE-2026-143945 (Node.js JSON.parse memory
corruption): 26.0.0 - 26.15.0 and 27.0.0 alpha builds through
27.0.0-alpha.0.3.0 are affected; fixed in 26.15.1 and 27.0.0-alpha.0.4.0.
Override with ``vulnerable_ranges`` (JSON string or list of dicts with
``id``, ``min``, ``max``, ``fixed``).
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

__all__ = [
    "DEFAULT_VULNERABLE_RANGES",
    "FEATURE",
    "NODE_FILE_NAMES",
    "NodeVersionChecks",
]

FEATURE = "Node.js Version"

DEFAULT_VULNERABLE_RANGES: tuple[dict[str, str], ...] = (
    {
        "id": "CVE-2026-143945",
        "min": "26.0.0-0",
        "max": "26.15.0",
        "fixed": "26.15.1",
    },
    {
        "id": "CVE-2026-143945",
        "min": "27.0.0-0",
        "max": "27.0.0-alpha.0.3.0",
        "fixed": "27.0.0-alpha.0.4.0",
    },
)

NODE_FILE_NAMES: tuple[str, ...] = (
    ".nvmrc",
    ".node-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    "package.json",
    "Dockerfile",
    ".github/workflows",
)

_VERSION_RE = re.compile(
    r"^[v=]*(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.]+))?$"
)

Key = tuple[int, int, int, int, tuple[tuple[int, Any], ...]]


def _pre_key(pre: str | None) -> tuple[tuple[int, Any], ...]:
    if not pre:
        return ()
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))


def _parse_exact(text: str) -> Key | None:
    m = _VERSION_RE.match(text.strip())
    if not m or any(g is None or not g.isdigit() for g in m.groups()[:3]):
        return None
    major, minor, patch, pre = m.groups()
    return (int(major), int(minor), int(patch), 0 if pre else 1, _pre_key(pre))


def _open_floor(spec: str) -> Key | None:
    """Lower bound of a ``>=X`` spec when X is a full version, else a partial floor."""
    m = re.match(r"^>=\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.]+))?$", spec)
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    return (
        int(major),
        int(minor or 0),
        int(patch or 0),
        0 if pre else 1,
        _pre_key(pre),
    )


def _floor(major: int, minor: int = 0, patch: int = 0) -> Key:
    return (major, minor, patch, 0, ())


def _load_ranges(raw: Any) -> list[dict[str, Any]]:
    ranges = json.loads(raw) if isinstance(raw, str) and raw.strip() else raw
    ranges = ranges or DEFAULT_VULNERABLE_RANGES
    loaded = []
    for item in ranges:
        lo, hi = _parse_exact(item["min"]), _parse_exact(item["max"])
        if lo is None or hi is None:
            raise ValueError(f"Invalid vulnerable range: {item!r}")
        loaded.append({**item, "_lo": lo, "_hi": hi})
    return loaded


def _finding(ftype: str, expected: str, actual: str, source: str) -> dict[str, Any]:
    return {
        "feature": FEATURE,
        "type": ftype,
        "expected": expected,
        "actual": actual,
        "source": source,
    }


def _partial_bounds(spec: str) -> tuple[Key, Key] | None:
    """Return ``(lower, upper_exclusive)`` for a partial or ^/~ spec, else None."""
    op = spec[:1] if spec[:1] in ("^", "~") else ""
    m = _VERSION_RE.match(spec[len(op) :].strip())
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) and m.group(2).isdigit() else None
    patch = int(m.group(3)) if m.group(3) and m.group(3).isdigit() else None
    lower = _parse_exact(spec[len(op) :].strip()) or _floor(
        major, minor or 0, patch or 0
    )
    if op == "^" and major == 0 and minor is not None:
        if minor == 0 and patch is not None:
            return lower, _floor(0, 0, patch + 1)
        return lower, _floor(0, minor + 1)
    if op != "^" and minor is not None:
        return lower, _floor(major, minor + 1)
    return lower, _floor(major + 1)


class NodeVersionChecks:
    """Robot library applying a Node.js vulnerable-version policy."""

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(self, vulnerable_ranges: Any = None) -> None:
        self._ranges = _load_ranges(vulnerable_ranges)

    def evaluate_node_version_spec(
        self, spec: str, source: str = "input"
    ) -> list[dict[str, Any]]:
        """Return findings for one Node.js version spec (``22.1.0``, ``^26``, ``lts/*``)."""
        findings: list[dict[str, Any]] = []
        for part in str(spec).split("||"):
            findings.extend(self._evaluate_single(part.strip().strip("'\""), source))
        return findings

    def _evaluate_single(self, spec: str, source: str) -> list[dict[str, Any]]:
        spec = spec.removeprefix("node@").removeprefix("nodejs@")
        exact = _parse_exact(spec)
        if exact is not None:
            return self._exact_findings(spec, exact, source)
        floor = _open_floor(spec)
        if floor is not None:
            return self._floor_findings(spec, floor, source)
        bounds = _partial_bounds(spec) if _VERSION_RE.match(spec.lstrip("^~")) else None
        if bounds is None:
            return [
                _finding(
                    "UNPINNED_NODE_VERSION",
                    "exact Node.js version (e.g. 24.x.y)",
                    spec or "<empty>",
                    source,
                )
            ]
        return self._range_findings(spec, bounds, source)

    def _exact_findings(self, spec: str, key: Key, source: str) -> list[dict[str, Any]]:
        for rule in self._ranges:
            if rule["_lo"] <= key <= rule["_hi"]:
                return [
                    _finding(
                        "VULNERABLE_NODE_VERSION",
                        f">= {rule['fixed']} ({rule['id']})",
                        spec,
                        source,
                    )
                ]
        return []

    def _floor_findings(
        self, spec: str, floor: Key, source: str
    ) -> list[dict[str, Any]]:
        """``>=X`` is unpinned and intersects every vulnerable range above its floor."""
        findings = [
            _finding(
                "UNPINNED_NODE_VERSION",
                "exact Node.js version (e.g. 24.x.y)",
                spec,
                source,
            )
        ]
        for rule in self._ranges:
            if floor <= rule["_hi"]:
                findings.append(
                    _finding(
                        "POSSIBLY_VULNERABLE_NODE_VERSION",
                        f"minimum >= {rule['fixed']} ({rule['id']})",
                        spec,
                        source,
                    )
                )
        return findings

    def _range_findings(
        self, spec: str, bounds: tuple[Key, Key], source: str
    ) -> list[dict[str, Any]]:
        lower, upper = bounds
        findings = []
        for rule in self._ranges:
            if lower <= rule["_hi"] and upper > rule["_lo"]:
                findings.append(
                    _finding(
                        "POSSIBLY_VULNERABLE_NODE_VERSION",
                        f"pin >= {rule['fixed']} ({rule['id']})",
                        spec,
                        source,
                    )
                )
        return findings

    def extract_node_versions(self, path: str, text: str) -> list[dict[str, str]]:
        """Return ``[{source, spec}]`` declared by one known Node-related file."""
        name = path.rsplit("/", 1)[-1]
        if name in {".nvmrc", ".node-version"}:
            specs = _first_line(text)
        elif name == ".tool-versions":
            specs = re.findall(r"^\s*node(?:js)?\s+(\S+)", text, re.M)
        elif name in {"mise.toml", ".mise.toml"}:
            specs = _mise_specs(text)
        elif name == "package.json":
            specs = _package_json_specs(text)
        elif name.startswith("Dockerfile") or name.endswith(".Dockerfile"):
            specs = _dockerfile_specs(text)
        elif path.startswith(".github/workflows/"):
            specs = _workflow_specs(text)
        else:
            specs = []
        return [{"source": path, "spec": s} for s in specs]

    def scan_node_versions_in_files(self, files: dict[str, str]) -> dict[str, Any]:
        """Evaluate ``{path: text}`` and return ``{versions, findings}``."""
        versions: list[dict[str, str]] = []
        findings: list[dict[str, Any]] = []
        for path, text in sorted(files.items()):
            for entry in self.extract_node_versions(path, text or ""):
                versions.append(entry)
                findings.extend(
                    self.evaluate_node_version_spec(entry["spec"], entry["source"])
                )
        return {"versions": versions, "findings": findings}

    def scan_local_repo_node_versions(self, repo_root: str) -> dict[str, Any]:
        """Scan a local checkout for Node.js version declarations."""
        root = Path(repo_root)
        files: dict[str, str] = {}
        candidates = [root / n for n in NODE_FILE_NAMES if not n.startswith(".github")]
        candidates += root.glob("Dockerfile*")
        candidates += (root / ".github" / "workflows").glob("*.y*ml")
        for p in candidates:
            if p.is_file():
                files[p.relative_to(root).as_posix()] = p.read_text(
                    encoding="utf-8", errors="replace"
                )
        return self.scan_node_versions_in_files(files)

    def get_runtime_node_version(self, node_binary: str = "node") -> str:
        """Return ``node --version`` for the current runtime, or '' if node is absent."""
        try:
            done = subprocess.run(
                [node_binary, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return ""
        return done.stdout.strip() if done.returncode == 0 else ""

    def summarize_node_findings(self, findings: list[dict[str, Any]]) -> dict[str, int]:
        """Count findings by type."""
        counts: dict[str, int] = {}
        for f in findings:
            counts[f["type"]] = counts.get(f["type"], 0) + 1
        return counts


def _first_line(text: str) -> list[str]:
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            return [line]
    return []


def _mise_specs(text: str) -> list[str]:
    inline = re.findall(r'^\s*node(?:js)?\s*=\s*"([^"]+)"', text, re.M)
    table = re.findall(
        r'^\s*node(?:js)?\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"', text, re.M
    )
    return inline + table


def _package_json_specs(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    specs = []
    if isinstance(data.get("engines"), dict) and data["engines"].get("node"):
        specs.append(str(data["engines"]["node"]))
    if isinstance(data.get("volta"), dict) and data["volta"].get("node"):
        specs.append(str(data["volta"]["node"]))
    return specs


def _dockerfile_specs(text: str) -> list[str]:
    specs = []
    for tag in re.findall(r"^\s*FROM\s+(?:\S+/)?node:([^\s@]+)", text, re.M | re.I):
        specs.append(tag.split("-", 1)[0] if re.match(r"\d", tag) else tag)
    specs += re.findall(r"^\s*ARG\s+NODE_VERSION=([^\s]+)", text, re.M)
    return specs


def _workflow_specs(text: str) -> list[str]:
    specs: list[str] = []
    for raw in re.findall(r"^\s*node-version:\s*(.+)$", text, re.M):
        raw = raw.split("#", 1)[0].strip()
        if raw.startswith("["):
            specs += [s.strip().strip("'\"") for s in raw.strip("[]").split(",")]
        elif raw and "${{" not in raw:
            specs.append(raw.strip("'\""))
    return [s for s in specs if s]
