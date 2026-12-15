import os
from dataclasses import dataclass
from pathlib import Path

from secrets_hunter.detection.patterns.git_references import (
    GIT_DIFF_HUNK_RE,
    GIT_OBJECT_ID_RE,
    GIT_RAW_DIFF_HEADER_RE,
)

from secrets_hunter.scanning.cancellation import (
    ScanCancellation,
    ScanCancelledError
)
from secrets_hunter.scanning.failures import OperationalScanError
from secrets_hunter.scanning.read_result import (
    SourceBytes,
    SourceCancelled,
    SourceReadFailure
)
from secrets_hunter.scanning.modes.git_history.process import GitProcessRunner


REGULAR_FILE_MODES = frozenset({"100644", "100755"})
ADDED_LINE_DIFF_OPTIONS = (
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--text",
    "--unified=0",
    "--inter-hunk-context=0",
)


@dataclass(frozen=True)
class StagedChange:
    repo_rel_path: str
    old_blob: str | None
    new_blob: str


class GitHistoryReader:
    """Read file blobs from Git history or the index."""

    CONTROL_OUTPUT_BYTES = 64 * 1024

    def __init__(
        self,
        target: Path,
        max_source_bytes: int,
        source_timeout_seconds: float,
        cancellation: ScanCancellation,
        *,
        staged: bool = False
    ) -> None:
        if staged:
            target = Path(os.path.abspath(target))
            for cwd in (target, *target.parents):
                if not cwd.is_symlink() and cwd.is_dir():
                    break
            else:
                raise OperationalScanError(f"Cannot locate Git repository for {target}")
            self.target = cwd.resolve() / target.relative_to(cwd)
        else:
            self.target = Path(target).resolve()
            cwd = self._git_cwd()

        self.max_source_bytes = max_source_bytes
        self.process_runner = GitProcessRunner(
            source_timeout_seconds,
            cancellation
        )
        self._repo_root = self._find_repo_root(cwd)

    @property
    def repo_root(self) -> Path:
        return self._repo_root

    def list_commits(self, revset: str, max_count: int | None = None) -> list[str]:
        args = ["rev-list", "--reverse"]

        if max_count is not None:
            args.extend(["--max-count", str(max_count)])

        args.append("--end-of-options")
        args.append(revset)
        output = self._run_git_text(args)

        if not output:
            return []

        return [line for line in output.splitlines() if line]

    def list_changed_files(self, commit_sha: str) -> list[str]:
        self._validate_commit_sha(commit_sha)

        output = self._run_git_bytes([
            "diff-tree",
            "--root",
            "--no-commit-id",
            "--name-only",
            "-r",
            "-z",
            "--diff-filter=AM",
            "--end-of-options",
            commit_sha
        ])

        if not output:
            return []

        return [
            path.decode("utf-8", errors="replace")
            for path in output.split(b"\0")
            if path
        ]

    def list_staged_changes(self) -> list[StagedChange]:
        raw = self._run_git_bytes([
            "diff", "--cached", "--raw", "-z", "--no-abbrev",
            "--find-renames", "--ita-invisible-in-index",
            "--no-color", "--no-ext-diff", "--no-textconv", "--"
        ])
        if not raw:
            return []
        if not raw.endswith(b"\0"):
            raise OperationalScanError("Truncated staged Git diff")

        fields = iter(raw[:-1].split(b"\0"))
        changes = []
        for header in fields:
            match = GIT_RAW_DIFF_HEADER_RE.fullmatch(
                header.decode("ascii", errors="replace")
            )
            if match is None:
                raise OperationalScanError("Invalid staged Git diff header")

            old_mode, new_mode, old_oid, new_oid, status = match.groups()
            path = next(fields, None)
            if path and status in {"R", "C"}:
                path = next(fields, None)
            if not path:
                raise OperationalScanError("Missing path in staged Git diff")

            if status == "U":
                raise OperationalScanError(f"Unmerged path: {os.fsdecode(path)}")
            if status == "D" or new_mode not in REGULAR_FILE_MODES:
                continue

            old_blob = None
            if old_mode in REGULAR_FILE_MODES and status not in {"A", "C"}:
                old_blob = old_oid
            if old_blob != new_oid:
                changes.append(StagedChange(os.fsdecode(path), old_blob, new_oid))

        return changes

    def read_blob(
        self,
        commit_sha: str,
        repo_rel_path: str
    ) -> SourceBytes | SourceCancelled | SourceReadFailure:
        self._validate_commit_sha(commit_sha)
        return self._read_blob(
            f"{commit_sha}:{repo_rel_path}",
            ["show", "--end-of-options"]
        )

    def read_blob_by_oid(
        self,
        oid: str
    ) -> SourceBytes | SourceCancelled | SourceReadFailure:
        if not GIT_OBJECT_ID_RE.fullmatch(oid):
            raise ValueError(f"Invalid Git blob ID: {oid!r}")
        return self._read_blob(oid, ["cat-file", "blob"])

    def _read_blob(
        self,
        object_spec: str,
        command: list[str]
    ) -> SourceBytes | SourceCancelled | SourceReadFailure:
        try:
            blob_size = int(self._run_git_text([
                "cat-file",
                "-s",
                object_spec
            ], max_output_bytes=self.CONTROL_OUTPUT_BYTES))
        except ScanCancelledError:
            return SourceCancelled()
        except (OperationalScanError, ValueError) as error:
            return SourceReadFailure(f"Failed to inspect git blob: {error}")

        if blob_size > self.max_source_bytes:
            return SourceReadFailure(
                f"Git blob is {blob_size} bytes; maximum is "
                f"{self.max_source_bytes} bytes"
            )

        try:
            body = self._run_git_bytes([*command, object_spec])
        except ScanCancelledError:
            return SourceCancelled()
        except OperationalScanError as error:
            return SourceReadFailure(f"Failed to read git blob: {error}")

        if len(body) > self.max_source_bytes:
            return SourceReadFailure(
                f"Git blob is {len(body)} bytes; maximum is "
                f"{self.max_source_bytes} bytes"
            )

        return SourceBytes(body)

    def list_added_lines(self, commit_sha: str, repo_rel_path: str) -> set[int]:
        self._validate_commit_sha(commit_sha)

        diff = self._run_git_text([
            "diff-tree",
            "--root",
            "--no-renames",
            *ADDED_LINE_DIFF_OPTIONS,
            "--end-of-options",
            commit_sha,
            "--",
            repo_rel_path
        ])

        return self._parse_added_lines(diff)

    def staged_added_lines(self, change: StagedChange) -> set[int] | None:
        """None selects the whole file. An empty set selects no lines."""
        if change.old_blob is None:
            return None

        diff = self._run_git_text([
            "diff",
            *ADDED_LINE_DIFF_OPTIONS,
            "--end-of-options", change.old_blob, change.new_blob, "--"
        ])
        return self._parse_added_lines(diff)

    @staticmethod
    def _parse_added_lines(diff: str) -> set[int]:
        added_lines: set[int] = set()

        for line in diff.split("\n"):
            match = GIT_DIFF_HUNK_RE.match(line)

            if not match:
                continue

            start_line = int(match.group(1))
            line_count = int(match.group(2) or "1")

            for line_number in range(start_line, start_line + line_count):
                added_lines.add(line_number)

        return added_lines

    def target_matches(self, target_path: Path, repo_rel_path: str) -> bool:
        resolved_target = target_path.resolve()

        try:
            target_rel = resolved_target.relative_to(self.repo_root)
        except ValueError:
            return False

        if target_rel == Path("."):
            return True

        normalized_repo_rel_path = Path(repo_rel_path).as_posix()
        normalized_target = target_rel.as_posix()

        if resolved_target.is_dir():
            return (
                normalized_repo_rel_path == normalized_target
                or normalized_repo_rel_path.startswith(f"{normalized_target}/")
            )

        return normalized_repo_rel_path == normalized_target

    def _git_cwd(self) -> Path:
        return self.target if self.target.is_dir() else self.target.parent

    def _find_repo_root(self, cwd: Path) -> Path:
        output = self._run_git_bytes(
            ["rev-parse", "--show-toplevel"],
            cwd=cwd,
            max_output_bytes=self.CONTROL_OUTPUT_BYTES
        )
        return Path(os.fsdecode(output.removesuffix(b"\n"))).resolve()

    def _run_git_text(
        self,
        args: list[str],
        cwd: Path | None = None,
        max_output_bytes: int | None = None
    ) -> str:
        return self._run_git_bytes(
            args,
            cwd=cwd,
            max_output_bytes=max_output_bytes
        ).decode("utf-8", errors="replace").strip()

    def _run_git_bytes(
        self,
        args: list[str],
        cwd: Path | None = None,
        max_output_bytes: int | None = None
    ) -> bytes:
        return self.process_runner.run(
            args,
            cwd or self.repo_root,
            max_output_bytes or self.max_source_bytes
        )

    @staticmethod
    def _validate_commit_sha(commit_sha: str) -> None:
        if not GIT_OBJECT_ID_RE.fullmatch(commit_sha):
            raise ValueError(f"invalid git commit sha: {commit_sha!r}")
