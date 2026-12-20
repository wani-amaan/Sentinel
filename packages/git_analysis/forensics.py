"""Safe Git subprocess forensics for staged index, unstaged diffs, and history.

All Git commands are invoked with argument lists (shell=False) so untrusted
paths, branch names, or repository contents can never inject shell commands.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time
from typing import Callable

from sentinel_engine.scanner import SentinelScanner
from sentinel_shared.models import (
    ExposureStatus,
    Finding,
    ScanError,
    ScanResult,
    ScanScope,
    ScanSummary,
    count_findings_by_severity,
    utc_now_iso,
)


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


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
    exposure_status: ExposureStatus = ExposureStatus.CURRENT_AND_HISTORICAL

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
            "exposure_status": self.exposure_status.value,
            "exposure_note": self.exposure_note,
        }


@dataclass(slots=True, frozen=True)
class HistoryScanResult:
    """Aggregated outcome of a streaming Git commit-history scan."""

    commits_inspected: int
    exposures: tuple[GitExposure, ...]
    cancelled: bool = False


@dataclass(slots=True, frozen=True)
class StagedIndexEntry:
    """Parsed entry from git diff --cached --name-status -z."""

    status: str  # A, M, D, R, C, T, U
    path: str
    old_path: str | None = None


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


def _run_git_bytes(
    repo_path: Path,
    args: list[str],
    *,
    timeout: int = 30,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=repo_path,
            shell=False,
            capture_output=True,
            text=False,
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


def _parse_name_status_z(raw: bytes) -> list[StagedIndexEntry]:
    """Parse NUL-delimited output from git diff --cached --name-status -z."""
    if not raw:
        return []
    tokens = [tok.decode("utf-8", errors="replace") for tok in raw.split(b"\x00")]
    entries: list[StagedIndexEntry] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        status_tok = tokens[idx]
        idx += 1
        if not status_tok:
            continue
        code = status_tok[0].upper()
        if code in {"R", "C"}:
            if idx + 1 >= total:
                break
            old_path = tokens[idx]
            new_path = tokens[idx + 1]
            idx += 2
            entries.append(
                StagedIndexEntry(
                    status=code,
                    path=new_path.replace("\\", "/"),
                    old_path=old_path.replace("\\", "/"),
                )
            )
        else:
            if idx >= total:
                break
            path = tokens[idx]
            idx += 1
            entries.append(
                StagedIndexEntry(
                    status=code,
                    path=path.replace("\\", "/"),
                )
            )
    return entries


def _new_scan_id() -> str:
    return f"SCN-{secrets.token_hex(6).upper()}"


def list_staged_index_entries(repo_path: str | Path) -> list[StagedIndexEntry]:
    """Return NUL-safe staged entries directly from the Git index."""
    root = get_repo_root(repo_path)
    proc = _run_git_bytes(
        root,
        ["diff", "--cached", "--name-status", "-z", "--find-renames"],
        timeout=30,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitAnalysisError(f"git diff --cached failed: {stderr}")
    return _parse_name_status_z(proc.stdout)


def scan_git_index(
    scanner: SentinelScanner,
    repo_path: str | Path,
    *,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int, str], None] | None = None,
) -> ScanResult:
    """Scan actual staged Git index blobs (not working-tree files).

    Correctly handles newly staged files, modified staged files, unstaged edits
    to already-staged files (reads the index version via `git show :<path>`),
    deletions, renames, copies, and staged secrets later removed from disk.
    Preserves multiline secrets and Python AST context.
    """
    started_at = utc_now_iso()
    start_perf = time.perf_counter()
    root = get_repo_root(repo_path)
    entries = list_staged_index_entries(root)

    _scanner_cfg = getattr(scanner, "config", None) or getattr(scanner, "_config", None)
    max_bytes = int(getattr(_scanner_cfg, "max_file_bytes", 2_000_000))
    findings: list[Finding] = []
    errors: list[ScanError] = []
    files_discovered = len(entries)
    files_scanned = 0
    files_skipped_binary = 0
    files_skipped_size = 0
    files_skipped_excluded = 0
    cancelled = False

    for index_pos, entry in enumerate(entries, start=1):
        if cancel_event and cancel_event.is_set():
            cancelled = True
            break

        if entry.status == "D":
            # Deleted from the index: no staged blob exists to scan.
            files_skipped_excluded += 1
            if progress_callback:
                progress_callback(index_pos, files_discovered, f"{entry.path} (deleted)")
            continue

        rel_path = entry.path
        index_spec = f":{rel_path}"

        if progress_callback:
            progress_callback(index_pos, files_discovered, rel_path)

        # Check object size before loading blob bytes into memory.
        size_proc = _run_git(root, ["cat-file", "-s", index_spec], timeout=15)
        if size_proc.returncode != 0:
            errors.append(
                ScanError(
                    path=rel_path,
                    error_type="git_index_read_error",
                    message=f"Could not inspect staged blob '{rel_path}': {size_proc.stderr.strip()}",
                    recoverable=True,
                )
            )
            continue

        try:
            blob_size = int(size_proc.stdout.strip())
        except ValueError:
            blob_size = 0

        if blob_size > max_bytes:
            files_skipped_size += 1
            continue

        blob_proc = _run_git_bytes(root, ["show", index_spec], timeout=30)
        if blob_proc.returncode != 0:
            stderr = blob_proc.stderr.decode("utf-8", errors="replace").strip()
            errors.append(
                ScanError(
                    path=rel_path,
                    error_type="git_index_read_error",
                    message=f"Could not read staged blob '{rel_path}': {stderr}",
                    recoverable=True,
                )
            )
            continue

        raw_bytes = blob_proc.stdout
        if len(raw_bytes) > max_bytes:
            files_skipped_size += 1
            continue
        if b"\x00" in raw_bytes[:8192]:
            files_skipped_binary += 1
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        file_findings, file_errors = scanner.scan_text(text, rel_path)
        files_scanned += 1
        if file_errors:
            errors.append(
                ScanError(
                    path=rel_path,
                    error_type="scan_text_error",
                    message=str(file_errors),
                    recoverable=True,
                )
            )

        exists_on_disk = (root / rel_path).is_file()
        for item in file_findings:
            findings.append(
                replace(
                    item,
                    in_working_tree=exists_on_disk,
                    exposure_status=ExposureStatus.STAGED_INDEX,
                )
            )

    elapsed = time.perf_counter() - start_perf
    summary = ScanSummary(
        files_discovered=files_discovered,
        files_scanned=files_scanned,
        files_skipped_binary=files_skipped_binary,
        files_skipped_size=files_skipped_size,
        files_skipped_excluded=files_skipped_excluded,
        error_count=len(errors),
        findings_count=len(findings),
        findings_by_severity=count_findings_by_severity(findings),
        elapsed_seconds=elapsed,
    )
    return ScanResult(
        scan_id=_new_scan_id(),
        target_path=str(root),
        scope=ScanScope.STAGED,
        started_at=started_at,
        completed_at=utc_now_iso(),
        findings=tuple(findings),
        errors=tuple(errors),
        summary=summary,
        cancelled=cancelled,
    )


def scan_git_diff(
    scanner: SentinelScanner,
    repo_path: str | Path,
    *,
    staged: bool = True,
) -> list[Finding]:
    """Scan added lines in staged or unstaged Git diffs.

    Prefer scan_git_index() when scanning the full staged Git index (preserves
    multiline secrets and Python AST context).
    """
    root = get_repo_root(repo_path)
    args = ["diff", "--no-color", "--no-ext-diff", "-U0"]
    if staged:
        args.append("--cached")
    proc = _run_git(root, args, timeout=30)
    if proc.returncode != 0:
        raise GitAnalysisError(f"git diff failed: {proc.stderr.strip()}")

    exposure_tag = ExposureStatus.STAGED_INDEX if staged else ExposureStatus.UNSTAGED_DIFF
    added_lines = _parse_diff_added_lines(proc.stdout)
    findings: list[Finding] = []
    for file_path, line_no, text in added_lines:
        line_findings, _ = scanner.scan_text(text, file_path)
        for item in line_findings:
            updated_loc = replace(item.location, line_number=line_no)
            findings.append(
                replace(
                    item,
                    location=updated_loc,
                    exposure_status=exposure_tag,
                )
            )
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
    wt_known = working_tree_fingerprints is not None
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

    events_by_fp: dict[str, list[GitCommitRef]] = {}
    rule_by_fp: dict[str, str] = {}
    paths_by_fp: dict[str, set[str]] = {}

    current_commit: tuple[str, str, str, str, str] | None = None
    current_file: str | None = None
    commits_seen = 0
    cancelled = False

    # Buffer consecutive added/removed PEM key blocks so multiline keys are tracked.
    pem_buffer_type: str | None = None
    pem_buffer_lines: list[str] = []

    def record_findings(found: list[Finding], change_type: str) -> None:
        if current_commit is None or not current_file:
            return
        commit_hash, short_hash, author, date_str, subject = current_commit
        for item in found:
            fp = item.fingerprint
            rule_by_fp.setdefault(fp, item.rule_id)
            paths_by_fp.setdefault(fp, set()).add(current_file)
            history = events_by_fp.setdefault(fp, [])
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

    max_hunk_lines = 2_000
    max_hunk_bytes = 256_000
    overlap_lines = 80
    overlap_max_bytes = 16_000

    def flush_pem_buffer(keep_overlap: bool = False) -> None:
        nonlocal pem_buffer_type, pem_buffer_lines
        if pem_buffer_type and pem_buffer_lines and current_file:
            block = "\n".join(pem_buffer_lines)
            if len(block) <= (max_hunk_bytes + overlap_max_bytes + 60_000):
                found, _ = scanner.scan_text(block, current_file)
                record_findings(found, pem_buffer_type)
            if keep_overlap:
                tail: list[str] = []
                tail_bytes = 0
                for item in reversed(pem_buffer_lines[-overlap_lines:]):
                    add_len = len(item) + 1
                    if tail and tail_bytes + add_len > overlap_max_bytes:
                        break
                    tail.append(item)
                    tail_bytes += add_len
                if tail and len(tail) < len(pem_buffer_lines):
                    pem_buffer_lines = list(reversed(tail))
                    return
        pem_buffer_type = None
        pem_buffer_lines = []

    def inspect_diff_line(text: str, change_type: str) -> None:
        nonlocal pem_buffer_type, pem_buffer_lines
        if current_commit is None or not current_file:
            return
        if len(text) > 50_000:
            flush_pem_buffer(keep_overlap=False)
            return
        # Buffer contiguous same-change-type diff lines (PEM + general multiline secrets).
        if pem_buffer_type is not None and pem_buffer_type != change_type:
            flush_pem_buffer(keep_overlap=False)
        current_size = sum(len(x) + 1 for x in pem_buffer_lines)
        if len(pem_buffer_lines) >= max_hunk_lines or (current_size + len(text)) > max_hunk_bytes:
            flush_pem_buffer(keep_overlap=True)
        pem_buffer_type = change_type
        pem_buffer_lines.append(text)
        if _PEM_END_RE.search(text):
            flush_pem_buffer(keep_overlap=False)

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
                flush_pem_buffer()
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
                flush_pem_buffer()
                target = line[4:].strip()
                if target == "/dev/null":
                    continue
                current_file = target[2:] if target.startswith("b/") else target
                continue
            if line.startswith("--- "):
                flush_pem_buffer()
                target = line[4:].strip()
                if target != "/dev/null":
                    current_file = target[2:] if target.startswith("a/") else target
                continue
            if line.startswith("@@ "):
                flush_pem_buffer()
                continue
            if line.startswith("+") and not line.startswith("+++"):
                inspect_diff_line(line[1:], "added")
            elif line.startswith("-") and not line.startswith("---"):
                inspect_diff_line(line[1:], "removed")
        flush_pem_buffer()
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
        was_deleted = saw_removed and not in_tree

        if saw_add_after_remove and (in_tree or not wt_known):
            exp_status = ExposureStatus.REAPPEARED
            note = (
                "Reappeared: credential was previously removed and later reintroduced in Git history. "
                "Rotate it and investigate how it returned. Revocation status: UNVERIFIED."
            )
        elif wt_known and not in_tree:
            exp_status = ExposureStatus.HISTORICAL_DELETED
            was_deleted = True
            note = (
                "Deleted from current working tree, but still exposed in Git history. "
                "Deletion does NOT revoke a credential. Revocation status: UNVERIFIED."
            )
        elif not wt_known and saw_removed:
            exp_status = ExposureStatus.HISTORICAL_DELETED
            note = (
                "Removed in a later Git commit, but still exposed in Git history "
                "(working-tree presence not checked in history-only scan). "
                "Deletion does NOT revoke a credential. Revocation status: UNVERIFIED."
            )
        elif not wt_known:
            exp_status = ExposureStatus.CURRENT_AND_HISTORICAL
            note = (
                "Found in Git commit history (run Full scan to compare against working tree). "
                "Treat as exposed until rotated. Revocation status: UNVERIFIED."
            )
        else:
            exp_status = ExposureStatus.CURRENT_AND_HISTORICAL
            note = (
                "Previously committed and still active in working tree. "
                "Rotate the credential before removing it from code. Revocation status: UNVERIFIED."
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
                was_deleted=was_deleted,
                reappeared=saw_add_after_remove,
                exposure_note=note,
                exposure_status=exp_status,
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
                    exposure_status=exp.exposure_status,
                )
            )
    return enriched


def scope_label(scope: ScanScope) -> str:
    labels = {
        ScanScope.WORKING_TREE: "Working tree (current files)",
        ScanScope.STAGED: "Staged Git index",
        ScanScope.UNSTAGED: "Unstaged Git diff",
        ScanScope.HISTORY: "Git commit history",
        ScanScope.FULL: "Full repository (working tree + Git history)",
    }
    return labels[scope]
