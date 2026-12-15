import logging

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import partial
from io import StringIO
from pathlib import Path
from typing import assert_never, override

from secrets_hunter.models import (
    ScanFailure,
    ScanResult
)
from secrets_hunter.scanning.cancellation import ScanCancelledError
from secrets_hunter.scanning.content_validator import TextContentValidator
from secrets_hunter.scanning.path_filter import PathFilter
from secrets_hunter.scanning.read_result import (
    SourceBytes,
    SourceCancelled,
    SourceReadFailure
)
from secrets_hunter.scanning.scanner import BaseScanner
from secrets_hunter.scanning.session import ScanSession
from secrets_hunter.scanning.source_identity import SourceIdentity, SourcePathResolver
from secrets_hunter.scanning.text_reader import SourceTextReader
from secrets_hunter.scanning.work import (
    ScanWorkEvent,
    ScanWorkItem,
    ScanWorkPlan
)
from secrets_hunter.scanning.modes.git_history.reader import (
    GitHistoryReader,
    StagedChange
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GitBlobRef:
    commit_sha: str
    repo_rel_path: str


class GitHistoryScanner(BaseScanner):
    def __init__(
        self,
        session: ScanSession,
        path_filter: PathFilter,
        content_validator: TextContentValidator,
        source_text_reader: SourceTextReader,
        target: str,
        revset: str | None,
        max_count: int | None = None
    ) -> None:
        super().__init__(session)
        self.path_filter = path_filter
        self.content_validator = content_validator
        self.source_text_reader = source_text_reader
        self.target = target
        self.target_path = Path(target)
        self.revset = revset
        self.max_count = max_count

    @override
    def create_work_plan(self) -> ScanWorkPlan:
        git_reader = GitHistoryReader(
            self.target_path,
            self.session.options.max_source_bytes,
            self.session.options.source_timeout_seconds,
            self.session.control.cancellation,
            staged=self.revset is None
        )
        source_path_resolver = SourcePathResolver.for_target(
            git_reader.repo_root
        )

        events = tuple(
            self._work_events(git_reader, source_path_resolver)
        )

        return ScanWorkPlan(
            label=str(self.target_path),
            events=events,
            total_items=len(events)
        )

    def _work_events(
        self,
        git_reader: GitHistoryReader,
        source_path_resolver: SourcePathResolver
    ) -> Iterator[ScanWorkEvent]:
        for blob in self.iter_git_blobs(git_reader):
            if self.session.control.cancellation.cancelled:
                raise ScanCancelledError()

            if isinstance(blob, StagedChange):
                source = SourceIdentity.for_staged_blob(blob.repo_rel_path)
                yield ScanWorkItem(
                    label=source.display_label,
                    run=partial(self._scan_staged_blob, git_reader, source, blob)
                )
                continue

            yield ScanWorkItem(
                label=f"{blob.commit_sha[:12]}:{blob.repo_rel_path}",
                run=partial(
                    self.scan_git_blob,
                    git_reader,
                    source_path_resolver,
                    blob.commit_sha,
                    blob.repo_rel_path
                )
            )

    def iter_git_blobs(
        self,
        git_reader: GitHistoryReader
    ) -> Iterator[GitBlobRef | StagedChange]:
        if self.revset is None:
            logger.info("Collecting staged Git changes...")
            for change in git_reader.list_staged_changes():
                path = Path(change.repo_rel_path)
                if not (git_reader.repo_root / path).is_relative_to(git_reader.target):
                    continue
                if self.path_filter.is_ignored_path(path):
                    continue
                yield change
            return

        logger.info(f"Collecting commits from git revset {self.revset!r}...")
        commits = git_reader.list_commits(self.revset, max_count=self.max_count)

        if not commits:
            return

        for commit_sha in commits:
            for repo_rel_path in git_reader.list_changed_files(commit_sha):
                if not git_reader.target_matches(self.target_path, repo_rel_path):
                    continue

                if self.path_filter.is_ignored_path(Path(repo_rel_path)):
                    continue

                yield GitBlobRef(commit_sha, repo_rel_path)

    def _read_text_blob(
        self,
        read: Callable[[], SourceBytes | SourceCancelled | SourceReadFailure],
        label: str
    ) -> bytes | ScanResult:
        if self.session.control.cancellation.cancelled:
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        read_result = read()

        if self.session.control.cancellation.cancelled or isinstance(
            read_result, SourceCancelled
        ):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        if isinstance(read_result, SourceReadFailure):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                failures=(
                    ScanFailure(label=label, message=read_result.message),
                )
            )

        if not isinstance(read_result, SourceBytes):
            assert_never(read_result)

        blob = read_result.content
        if not self.content_validator.is_text_content(blob):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                successful_items=1
            )

        return blob

    def _git_lines(self, blob: bytes) -> Iterator[str]:
        # Git counts only LF as a line break when numbering hunks.
        lines = StringIO(blob.decode("utf-8", errors="replace"), newline="\n")
        return self.source_text_reader.safe_lines(lines)

    def _scan_staged_blob(
        self,
        git_reader: GitHistoryReader,
        source: SourceIdentity,
        change: StagedChange
    ) -> ScanResult:
        blob = self._read_text_blob(
            partial(git_reader.read_blob_by_oid, change.new_blob),
            source.display_label
        )
        if isinstance(blob, ScanResult):
            return blob

        added_lines = git_reader.staged_added_lines(change)
        if self.session.control.cancellation.cancelled:
            raise ScanCancelledError()
        if added_lines is not None and not added_lines:
            return ScanResult(total_items=1, attempted_items=1, successful_items=1)

        return self.session.source_scanner.scan(
            self._git_lines(blob),
            source,
            selected_lines=added_lines
        )

    def scan_git_blob(
        self,
        git_reader: GitHistoryReader,
        source_path_resolver: SourcePathResolver,
        commit_sha: str,
        repo_rel_path: str
    ) -> ScanResult:
        blob = self._read_text_blob(
            partial(git_reader.read_blob, commit_sha, repo_rel_path),
            f"{commit_sha[:12]}:{repo_rel_path}"
        )
        if isinstance(blob, ScanResult):
            return blob

        display_path = git_reader.repo_root / repo_rel_path
        result = self.session.source_scanner.scan(
            self._git_lines(blob),
            source_path_resolver.identify_git_blob(
                display_path,
                commit_sha
            )
        )

        if not result.complete:
            return result

        try:
            added_lines = git_reader.list_added_lines(
                commit_sha,
                repo_rel_path
            )
        except ScanCancelledError:
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        if self.session.control.cancellation.cancelled:
            result = ScanResult(
                findings=result.findings,
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        if not added_lines:
            return result.with_findings(())

        introduced_findings = [
            finding
            for finding in result.findings
            if finding.location.line in added_lines
        ]

        return result.with_findings(introduced_findings)
