import errno
import os
import stat

from collections import deque
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from enum import StrEnum
from itertools import batched
from pathlib import Path

from secrets_hunter.models import ScanFailure
from secrets_hunter.scanning.cancellation import ScanCancellation, ScanCancelledError
from secrets_hunter.scanning.content_validator import TextContentValidator
from secrets_hunter.scanning.failures import source_scan_failure
from secrets_hunter.scanning.path_filter import PathFilter


class _FileRejection(StrEnum):
    NOT_REGULAR = "Scan target is not a regular file"
    NOT_TEXT = "Scan target is not a text file"


type _FileValidation = Path | _FileRejection
type _FileCandidate = tuple[Path, Path] | ScanFailure
type FilesystemEntry = Path | ScanFailure


class FilesystemCollector:
    VALIDATION_BATCH_SIZE = 32
    PENDING_BATCH_MULTIPLIER = 2

    def __init__(
        self,
        path_filter: PathFilter,
        content_validator: TextContentValidator,
        *,
        max_workers: int,
        cancellation: ScanCancellation
    ) -> None:
        self.path_filter = path_filter
        self.content_validator = content_validator
        self.max_workers = max_workers
        self.cancellation = cancellation

    def iter_entries(self, target: Path) -> Iterator[FilesystemEntry]:
        try:
            resolved_root = target.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            yield source_scan_failure(str(target), str(error))
            return

        if resolved_root.is_file():
            try:
                validation = self._validate_file(resolved_root)
            except (OSError, RuntimeError) as error:
                yield source_scan_failure(str(target), str(error))
                return

            if isinstance(validation, _FileRejection):
                yield source_scan_failure(str(target), validation.value)
            else:
                yield validation
            return

        candidates = self._iter_candidates(resolved_root)
        yield from self._validate_candidates(candidates)

    def _iter_candidates(self, resolved_root: Path) -> Iterator[_FileCandidate]:
        visited_paths: set[Path] = set()
        visited_directories: set[tuple[int, int]] = set()
        pending_failures: list[ScanFailure] = []

        def record_walk_error(error: OSError) -> None:
            label = str(error.filename or resolved_root)
            pending_failures.append(source_scan_failure(label, str(error)))

        for directory, directory_names, file_names in resolved_root.walk(
            top_down=True,
            on_error=record_walk_error,
            follow_symlinks=False
        ):
            if self.cancellation.cancelled:
                raise ScanCancelledError()

            yield from pending_failures
            pending_failures.clear()

            directory_failures: list[ScanFailure] = []
            if not self._enter_directory(
                directory,
                resolved_root,
                visited_paths,
                visited_directories,
                directory_failures
            ):
                yield from directory_failures
                directory_names.clear()
                continue

            directory_names[:] = self._safe_directory_names(
                directory,
                directory_names,
                resolved_root,
                directory_failures
            )
            yield from directory_failures

            for file_name in sorted(file_names):
                if self.cancellation.cancelled:
                    raise ScanCancelledError()

                file_path = directory / file_name
                file_failures: list[ScanFailure] = []
                resolved_file = self._safe_file(
                    file_path,
                    resolved_root,
                    file_failures
                )
                yield from file_failures
                if resolved_file is not None:
                    yield file_path, resolved_file

        yield from pending_failures

    def _enter_directory(
        self,
        directory: Path,
        resolved_root: Path,
        visited_paths: set[Path],
        visited_directories: set[tuple[int, int]],
        failures: list[ScanFailure]
    ) -> bool:
        try:
            resolved_directory = directory.resolve(strict=True)
            if not resolved_directory.is_relative_to(resolved_root):
                return False

            stat_result = resolved_directory.stat()
        except (OSError, RuntimeError) as error:
            failures.append(source_scan_failure(str(directory), str(error)))
            return False

        if resolved_directory in visited_paths:
            return False

        identity = (
            (stat_result.st_dev, stat_result.st_ino)
            if stat_result.st_ino
            else None
        )
        if identity is not None and identity in visited_directories:
            return False

        visited_paths.add(resolved_directory)
        if identity is not None:
            visited_directories.add(identity)

        return True

    def _safe_directory_names(
        self,
        directory: Path,
        directory_names: list[str],
        resolved_root: Path,
        failures: list[ScanFailure]
    ) -> list[str]:
        safe_names: list[str] = []

        for directory_name in sorted(directory_names):
            if directory_name in self.path_filter.ignore_dirs:
                continue

            directory_path = directory / directory_name

            try:
                if directory_path.is_symlink() or directory_path.is_junction():
                    continue

                resolved_directory = directory_path.resolve(strict=True)
                if not resolved_directory.is_relative_to(resolved_root):
                    continue

                relative_path = resolved_directory.relative_to(resolved_root)
                if self.path_filter.is_ignored_directory(relative_path):
                    continue
            except (OSError, RuntimeError) as error:
                failures.append(
                    source_scan_failure(str(directory_path), str(error))
                )
                continue

            safe_names.append(directory_name)

        return safe_names

    def _safe_file(
        self,
        file_path: Path,
        resolved_root: Path,
        failures: list[ScanFailure]
    ) -> Path | None:
        try:
            if (
                file_path.name in self.path_filter.ignore_files
                or file_path.suffix.lower()
                in self.path_filter.ignore_extensions
            ):
                return None

            if file_path.is_symlink() or file_path.is_junction():
                return None

            resolved_file = file_path.resolve(strict=True)

            try:
                relative_path = resolved_file.relative_to(resolved_root)
            except ValueError:
                return None

            if self.path_filter.is_ignored_path(relative_path):
                return None

            return resolved_file
        except (OSError, RuntimeError) as error:
            failures.append(source_scan_failure(str(file_path), str(error)))
            return None

    def _validate_batch(
        self,
        batch: tuple[_FileCandidate, ...]
    ) -> list[FilesystemEntry]:
        entries: list[FilesystemEntry] = []

        for candidate in batch:
            if self.cancellation.cancelled:
                raise ScanCancelledError()

            if isinstance(candidate, ScanFailure):
                entries.append(candidate)
                continue

            file_path, resolved_file = candidate

            try:
                validation = self._validate_file(resolved_file)
            except (OSError, RuntimeError) as error:
                entries.append(source_scan_failure(str(file_path), str(error)))
                continue

            if isinstance(validation, Path):
                entries.append(validation)

        return entries

    def _validate_candidates(
        self,
        candidates: Iterator[_FileCandidate]
    ) -> Iterator[FilesystemEntry]:
        batches = batched(candidates, self.VALIDATION_BATCH_SIZE)
        first = next(batches, ())

        if not first:
            return

        if self.max_workers == 1 or len(first) < self.VALIDATION_BATCH_SIZE:
            yield from self._validate_batch(first)

            for batch in batches:
                yield from self._validate_batch(batch)

            return

        pending: deque[Future[list[FilesystemEntry]]] = deque()
        pending_limit = self.max_workers * self.PENDING_BATCH_MULTIPLIER
        executor = ThreadPoolExecutor(max_workers=self.max_workers)

        try:
            pending.append(executor.submit(self._validate_batch, first))

            for batch in batches:
                if self.cancellation.cancelled:
                    raise ScanCancelledError()

                pending.append(executor.submit(self._validate_batch, batch))

                if len(pending) >= pending_limit:
                    yield from pending.popleft().result()

            while pending:
                yield from pending.popleft().result()
        except (KeyboardInterrupt, GeneratorExit):
            self.cancellation.cancel()
            raise
        finally:
            executor.shutdown(wait=True, cancel_futures=True)

    def _validate_file(
        self,
        resolved_file: Path
    ) -> _FileValidation:
        mode = resolved_file.stat().st_mode
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(
                errno.EISDIR, os.strerror(errno.EISDIR), str(resolved_file)
            )

        if not stat.S_ISREG(mode):
            return _FileRejection.NOT_REGULAR

        if not self.content_validator.is_text_file(resolved_file):
            return _FileRejection.NOT_TEXT

        return resolved_file
