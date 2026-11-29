"""Target-file handling, live/dead separation and impact categorisation.

This module is detection-and-reporting only. It parses operator-supplied
target lists, separates targets that responded from those that did not,
categorises findings by impact class from scan evidence, and renders a
categorised report with offline help recommendations. It never exploits,
uploads, deletes or modifies anything on a target.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

IMPACT_CLASSES = ("read", "write", "delete", "upload-risk", "other")

_UPLOAD_HINTS = ("upload", "file upload", "unrestricted file", "webshell", "shell upload")
_DELETE_HINTS = ("delete", "deletion", "remove file", "arbitrary file deletion")
_WRITE_HINTS = ("write", "modify", "update", "stored", "injection", "rce", "command execution")
_READ_HINTS = ("read", "disclosure", "exposure", "leak", "traversal", "lfi", "ssrf", "idor")


def iter_target_lines(path: str | Path, chunk_size: int = 65536) -> Iterator[str]:
    """Yield target lines from a file, streaming so large files stay cheap."""
    buffer = ""
    with Path(path).open("r", encoding="utf-8", errors="ignore") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            buffer += chunk
            lines = buffer.split("\n")
            buffer = lines.pop()
            yield from lines
    if buffer:
        yield buffer


def parse_targets(source: str) -> list[str]:
    """Parse a single target or a target file into a deduped target list.

    ``source`` is treated as a file path when it names an existing file;
    otherwise it is a single target. Blank lines and ``#`` comments are
    skipped; order is preserved and duplicates are removed.
    """
    path = Path(source)
    lines: Iterable[str] = iter_target_lines(path) if path.is_file() else [source]
    targets: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key = line.lower()
        if key in seen:
            continue
        seen.add(key)
        targets.append(line)
    return targets


def separate_live_dead(targets: list[str], live_urls: Iterable[str]) -> dict[str, list[str]]:
    """Split targets into live (responded) and dead (no response)."""
    live_set = {url.lower().rstrip("/") for url in live_urls}

    def _is_live(target: str) -> bool:
        candidate = target.lower().rstrip("/")
        if candidate in live_set:
            return True
        return any(candidate in url or url in candidate for url in live_set)

    live = [t for t in targets if _is_live(t)]
    dead = [t for t in targets if t not in live]
    return {"live": live, "dead": dead}


def categorize_impact(finding: Any) -> str:
    """Classify a finding's impact from its evidence text.

    Classes: ``upload-risk`` (file-upload / shell-upload risk signals),
    ``delete``, ``write``, ``read`` and ``other``. This is a reporting
    label derived from scan evidence only; nothing is exploited.
    """
    if isinstance(finding, dict):
        text = " ".join(
            str(finding.get(key, "")) for key in ("title", "category", "description", "asset")
        ).lower()
    else:
        text = " ".join(
            str(getattr(finding, key, "")) for key in ("title", "category", "description", "asset")
        ).lower()
    if any(hint in text for hint in _UPLOAD_HINTS):
        return "upload-risk"
    if any(hint in text for hint in _DELETE_HINTS):
        return "delete"
    if any(hint in text for hint in _WRITE_HINTS):
        return "write"
    if any(hint in text for hint in _READ_HINTS):
        return "read"
    return "other"


_RECOMMENDATIONS = {
    "upload-risk": (
        "Restrict upload types with an allowlist, store uploads outside the web root, "
        "and verify with an authorized re-test of the upload flow."
    ),
    "delete": (
        "Enforce authorization checks on every delete action and confirm with an "
        "authorized re-test using a disposable test record."
    ),
    "write": (
        "Validate and encode all stored input, enforce authorization on write actions, "
        "and re-test the affected flow with authorized test data."
    ),
    "read": (
        "Enforce object-level authorization on reads, minimise exposed data, and "
        "re-test with two authorized test accounts."
    ),
    "other": (
        "Review the evidence, apply the vendor guidance for this class, and re-test "
        "within the authorized scope."
    ),
}


def recommend(finding: Any) -> str:
    """Offline help text: what the finding means and the next authorized step."""
    impact = categorize_impact(finding)
    title = finding.get("title", "finding") if isinstance(finding, dict) else getattr(finding, "title", "finding")
    return f"{title}: impact class {impact}. Next authorized step: {_RECOMMENDATIONS[impact]}"


def build_categorized_report(
    targets: list[str],
    live_urls: Iterable[str],
    findings_by_target: dict[str, list[Any]],
) -> str:
    """Render a Markdown report: live/dead split, then findings by impact class."""
    split = separate_live_dead(targets, live_urls)
    lines = ["# TRISHUL target report", ""]
    lines.append(f"Targets: {len(targets)} | Live: {len(split['live'])} | Dead: {len(split['dead'])}")
    lines.append("")
    lines.append("## Live targets")
    lines.extend(f"- {target}" for target in split["live"]) if split["live"] else lines.append("- none")
    lines.append("")
    lines.append("## Dead targets")
    lines.extend(f"- {target}" for target in split["dead"]) if split["dead"] else lines.append("- none")
    lines.append("")
    lines.append("## Findings by impact class")
    for impact in IMPACT_CLASSES:
        lines.append(f"### {impact}")
        found = False
        for target, findings in findings_by_target.items():
            for finding in findings:
                if categorize_impact(finding) != impact:
                    continue
                found = True
                title = finding.get("title", "finding") if isinstance(finding, dict) else getattr(finding, "title", "finding")
                lines.append(f"- [{target}]({target}) — {title}")
                lines.append(f"  - Help: {recommend(finding)}")
        if not found:
            lines.append("- none")
        lines.append("")
    lines.append("Detection and reporting only. No exploitation was performed.")
    return "\n".join(lines) + "\n"
