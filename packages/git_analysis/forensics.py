"""Safe Git subprocess forensics for staged diffs, unstaged diffs, and history.

All Git commands are invoked with argument lists (shell=False) so untrusted
paths, branch names, or repository contents can never inject shell commands.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import re
import subprocess
import threading
from typing import Callable

from sentinel_engine.scanner import SentinelScanner
from sentinel_shared.models import Finding, ScanScope


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GitAnalysisError(RuntimeError):
    """Raised when Git analysis cannot proceed."""


class GitNotARepositoryError(GitAnalysisError):
    """Raised when the target directory is not inside a Git working tree."""


@dataclass(slots=True, frozen=True)
class GitCommitRef:
    """Compact commit metadata linked to an exposure event."""

    commit_hash: str
    short_hash: str
    author_name: str
    author_date: str
    subject: str
    change_type: str  # "added" | "removed"

    def to_dict(self) -> dict[str, str]:
        return {
            "commit_hash": self.commit_hash,
            "short_hash": self.short_hash,
            "author_name": self.author_name,
            "author_date": self.author_date,
            "subject": self.subject,
            "change_type": self.change_type,
        }


@dataclass(slots=True, frozen=True)
class GitExposure:
    """Historical exposure record correlated strictly by keyed HMAC fingerprint."""

    fingerprint: str
    rule_id: str
    first_seen_commit: str
    first_seen_date: str
    first_seen_author: str
    latest_seen_commit: str
    latest_seen_date: str
    affected_commits: tuple[GitCommitRef, ...]
    affected_branches: tuple[str, ...]
    file_paths: tuple[str, ...]
    in_working_tree: bool
    was_deleted: bool
    reappeared: bool
    exposure_note: str

    def to_dict(self) -> dict[str, object]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "first_seen_commit": self.first_seen_commit,
            "first_seen_date": self.first_seen_date,
            "first_seen_author": self.first_seen_author,
            "latest_seen_commit": self.latest_seen_commit,
            "latest_seen_date": self.latest_seen_date,
            "affected_commits": [c.to_dict() for c in self.affected_commits],
            "affected_branches": list(self.affected_branches),
            "file_paths": list(self.file_paths),
            "in_working_tree": self.in_working_tree,
            "was_deleted": self.was_deleted,
            "reappeared": self.reappeared,
            "exposure_note": self.exposure_note,
        }


@dataclass(slots=True, frozen=True)
class HistoryScanResult:
    """Aggregated outcome of a streaming Git commit-history scan."""

    commits_inspected: int
    exposures: tuple[GitExposure, ...]
    cancelled: bool = False


def _run_git(
    repo_path: Path,
    args: list[str],
    *,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=repo_path,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitAnalysisError("Git executable was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitAnalysisError(f"Git command timed out after {timeout}s.") from exc


def is_git_repository(path: str | Path) -> bool:
    """Return True if path resides inside a Git working tree."""
    target = Path(path).resolve()
    if not target.exists():
        return False
    check_dir = target if target.is_dir() else target.parent
    try:
        proc = _run_git(check_dir, ["rev-parse", "--is-inside-work-tree"], timeout=10)
    except GitAnalysisError:
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def get_repo_root(path: str | Path) -> Path:
    """Resolve the top-level Git repository root or raise GitNotARepositoryError."""
    target = Path(path).resolve()
    check_dir = target if target.is_dir() else target.parent
    proc = _run_git(check_dir, ["rev-parse", "--show-toplevel"], timeout=10)
    if proc.returncode != 0:
        raise GitNotARepositoryError(f"Not a Git repository: {target}")
    return Path(proc.stdout.strip()).resolve()


def _parse_diff_added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, new_line_number, line_content) for added diff lines."""
    added: list[tuple[str, int, str]] = []
    current_file: str | None = None
    next_line = 0

    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current_file = None
            elif target.startswith("b/"):
                current_file = target[2:]
            else:
                current_file = target
            continue
        if raw.startswith("@@ "):
            match = _HUNK_HEADER_RE.match(raw)
            next_line = int(match.group(1)) if match else 1
            continue
        if current_file is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added.append((current_file, next_line, raw[1:]))
            next_line += 1
        elif not raw.startswith("-") and not raw.startswith("\\"):
            next_line += 1

    return added


def scan_git_diff(
    scanner: SentinelScanner,
    repo_path: str | Path,
    *,
    staged: bool = True,
) -> list[Finding]:
    """Scan only added lines in staged or unstaged Git diffs."""
    root = get_repo_root(repo_path)
    args = ["diff", "--no-color", "--no-ext-diff", "-U0"]
    if staged:
        args.append("--cached")
    proc = _run_git(root, args, timeout=30)
    if proc.returncode != 0:
        raise GitAnalysisError(f"git diff failed: {proc.stderr.strip()}")

    added_lines = _parse_diff_added_lines(proc.stdout)
    findings: list[Finding] = []
    for file_path, line_no, text in added_lines:
        line_findings, _ = scanner.scan_text(text, file_path)
        for item in line_findings:
            updated_loc = replace(item.location, line_number=line_no)
            findings.append(replace(item, location=updated_loc))
    return findings


def _branches_containing_commit(root: Path, commit_hash: str) -> tuple[str, ...]:
    proc = _run_git(
        root,
        ["branch", "--contains", commit_hash, "--format=%(refname:short)"],
        timeout=10,
    )
    if proc.returncode != 0:
        return ()
    branches = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return tuple(sorted(set(branches)))


def analyze_git_history(
    scanner: SentinelScanner,
    repo_path: str | Path,
    *,
    max_commits: int = 500,
    branch: str | None = None,
    working_tree_fingerprints: set[str] | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, str], None] | None = None,
) -> HistoryScanResult:
    """Stream Git commit diffs to trace when secrets were added, removed, or re-added."""
    root = get_repo_root(repo_path)
    active_fps = working_tree_fingerprints if working_tree_fingerprints is not None else set()

    marker = "__SNT_COMMIT__"
    cmd = [
        "git",
        "log",
        "--no-color",
        "--no-ext-diff",
        "--find-renames",
        "--reverse",
        f"-n{max(1, max_commits)}",
        f"--pretty=format:{marker}%H%x1f%h%x1f%an%x1f%aI%x1f%s",
        "-p",
        "-U0",
    ]
    if branch:
        cmd.append(branch)

    # Track per-fingerprint timeline without keeping raw secrets in memory.
    events_by_fp: dict[str, list[GitCommitRef]] = {}
    rule_by_fp: dict[str, str] = {}
    paths_by_fp: dict[str, set[str]] = {}

    current_commit: tuple[str, str, str, str, str] | None = None
    current_file: str | None = None
    commits_seen = 0
    cancelled = False

    def inspect_diff_line(text: str, change_type: str) -> None:
        if current_commit is None or not current_file or not text:
            return
        if len(text) > 10_000:
            return
        found, _ = scanner.scan_text(text, current_file)
        commit_hash, short_hash, author, date_str, subject = current_commit
        for item in found:
            fp = item.fingerprint
            rule_by_fp.setdefault(fp, item.rule_id)
            paths_by_fp.setdefault(fp, set()).add(current_file)
            history = events_by_fp.setdefault(fp, [])
            # Avoid duplicate entries for the same commit and change type.
            if not history or (
                history[-1].commit_hash != commit_hash
                or history[-1].change_type != change_type
            ):
                history.append(
                    GitCommitRef(
                        commit_hash=commit_hash,
                        short_hash=short_hash,
                        author_name=author,
                        author_date=date_str,
                        subject=subject,
                        change_type=change_type,
                    )
                )

    proc = subprocess.Popen(
        cmd,
        cwd=root,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if cancel_event and cancel_event.is_set():
                cancelled = True
                proc.terminate()
                break

            line = raw_line.rstrip("\r\n")
            if line.startswith(marker):
                payload = line[len(marker):].split("\x1f")
                if len(payload) == 5:
                    current_commit = (
                        payload[0],
                        payload[1],
                        payload[2],
                        payload[3],
                        payload[4],
                    )
                    commits_seen += 1
                    current_file = None
                    if progress_callback:
                        progress_callback(commits_seen, current_commit[1])
                continue

            if line.startswith("+++ "):
                target = line[4:].strip()
                if target == "/dev/null":
                    continue
                current_file = target[2:] if target.startswith("b/") else target
                continue
            if line.startswith("--- "):
                target = line[4:].strip()
                if target != "/dev/null":
                    current_file = target[2:] if target.startswith("a/") else target
                continue
            if line.startswith("+") and not line.startswith("+++"):
                inspect_diff_line(line[1:], "added")
            elif line.startswith("-") and not line.startswith("---"):
                inspect_diff_line(line[1:], "removed")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            stderr_out = proc.stderr.read().strip()
            proc.stderr.close()
        else:
            stderr_out = ""

    if not cancelled and proc.returncode not in (0, None):
        raise GitAnalysisError(f"git log failed: {stderr_out}")

    exposures: list[GitExposure] = []
    for fp, events in events_by_fp.items():
        first = events[0]
        latest = events[-1]
        in_tree = fp in active_fps
        saw_removed = any(ev.change_type == "removed" for ev in events)
        saw_add_after_remove = False
        removed_yet = False
        for ev in events:
            if ev.change_type == "removed":
                removed_yet = True
            elif ev.change_type == "added" and removed_yet:
                saw_add_after_remove = True
                break

        branches = _branches_containing_commit(root, first.commit_hash)
        if not in_tree and saw_removed:
            note = (
                "No longer present in current working tree, but still exposed in Git history. "
                "Removing a value from source does NOT revoke the credential."
            )
        elif in_tree and saw_add_after_remove:
            note = (
                "Credential was previously removed and later reappeared in Git history. "
                "Rotate it and investigate how it was reintroduced."
            )
        else:
            note = (
                "Present in Git history and active in working tree. "
                "Rotate the credential first before removing it from code."
            )

        exposures.append(
            GitExposure(
                fingerprint=fp,
                rule_id=rule_by_fp[fp],
                first_seen_commit=first.short_hash,
                first_seen_date=first.author_date,
                first_seen_author=first.author_name,
                latest_seen_commit=latest.short_hash,
                latest_seen_date=latest.author_date,
                affected_commits=tuple(events),
                affected_branches=branches,
                file_paths=tuple(sorted(paths_by_fp[fp])),
                in_working_tree=in_tree,
                was_deleted=saw_removed and not in_tree,
                reappeared=saw_add_after_remove,
                exposure_note=note,
            )
        )

    exposures.sort(key=lambda e: e.first_seen_date)
    return HistoryScanResult(
        commits_inspected=commits_seen,
        exposures=tuple(exposures),
        cancelled=cancelled,
    )


def enrich_findings_with_history(
    findings: list[Finding] | tuple[Finding, ...],
    exposures: tuple[GitExposure, ...] | list[GitExposure],
) -> list[Finding]:
    """Attach Git historical exposure metadata to matching findings by fingerprint."""
    by_fp = {exp.fingerprint: exp for exp in exposures}
    enriched: list[Finding] = []
    for item in findings:
        exp = by_fp.get(item.fingerprint)
        if exp is None:
            enriched.append(item)
        else:
            enriched.append(
                replace(
                    item,
                    first_seen_commit=exp.first_seen_commit,
                    latest_seen_commit=exp.latest_seen_commit,
                    in_working_tree=exp.in_working_tree,
                )
            )
    return enriched


def scope_label(scope: ScanScope) -> str:
    labels = {
        ScanScope.WORKING_TREE: "Working tree (current files)",
        ScanScope.STAGED: "Staged Git changes",
        ScanScope.UNSTAGED: "Unstaged Git changes",
        ScanScope.HISTORY: "Git commit history",
        ScanScope.FULL: "Full repository (working tree + Git history)",
    }
    return labels[scope]
