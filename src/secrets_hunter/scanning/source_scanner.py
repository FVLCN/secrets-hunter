from collections import deque
from collections.abc import Callable, Iterable, Iterator

from secrets_hunter.detection.engine import DetectionEngine
from secrets_hunter.detection.fragmenter.lines_reader import PEMAwareLinesReader
from secrets_hunter.detection.fragmenter.models import SourceContext, SourceFragment
from secrets_hunter.detection.value_context import MAX_CONTEXT_BYTES, MAX_CONTEXT_LINES
from secrets_hunter.models import Finding, ScanFailure, ScanResult, ScanSkip
from secrets_hunter.scanning.cancellation import ScanCancelledError
from secrets_hunter.scanning.control import ScanControl
from secrets_hunter.scanning.failures import source_scan_failure
from secrets_hunter.scanning.source_identity import SourceIdentity
from secrets_hunter.scanning.text_reader import SourceReadLimitError


class SourceScanner:
    def __init__(
        self,
        detection_engine: DetectionEngine,
        lines_reader: PEMAwareLinesReader,
        control: ScanControl
    ) -> None:
        self.detection_engine = detection_engine
        self.lines_reader = lines_reader
        self.control = control

    def _fragments_with_context(
        self,
        lines: Iterable[str]
    ) -> Iterator[tuple[SourceFragment, Callable[[], SourceContext | None]]]:
        fragments = iter(self.lines_reader.read(lines))
        history: deque[tuple[SourceFragment, int]] = deque()
        pending: deque[tuple[SourceFragment, int]] = deque()
        history_bytes = 0
        error: SourceReadLimitError | OSError | None = None
        exhausted = False
        previous_limit = (MAX_CONTEXT_LINES - 1) // 2
        following_limit = MAX_CONTEXT_LINES - previous_limit - 1

        def eligible(fragment: SourceFragment, size: int) -> bool:
            return fragment.start_line == fragment.end_line and size <= MAX_CONTEXT_BYTES

        def pull() -> tuple[SourceFragment, int] | None:
            nonlocal error, exhausted

            try:
                fragment = next(fragments)
            except StopIteration:
                exhausted = True
                return None
            except (SourceReadLimitError, OSError) as exc:
                error = exc
                exhausted = True
                return None

            content = fragment.content
            size = len(content) if content.isascii() else len(content.encode("utf-8"))

            if not content.endswith(("\n", "\r")):
                size += 1

            return fragment, size

        def get_context() -> SourceContext | None:
            if not eligible(current, size):
                return current.source_context

            before = list(history)
            after: list[tuple[SourceFragment, int]] = []
            total = size

            for index in range(following_limit):
                if total >= MAX_CONTEXT_BYTES:
                    break

                if index < len(pending):
                    item = pending[index]
                else:
                    if exhausted or self.control.cancellation.cancelled:
                        break

                    item = pull()

                    if item is None:
                        break

                    pending.append(item)

                if not eligible(*item):
                    break

                after.append(item)
                total += item[1]

            if self.control.cancellation.cancelled:
                raise ScanCancelledError()

            total += history_bytes

            while total > MAX_CONTEXT_BYTES:
                removed = before.pop(0) if len(before) > len(after) else after.pop()
                total -= removed[1]

            window = (
                [fragment for fragment, _ in before]
                + [current]
                + [fragment for fragment, _ in after]
            )

            return SourceContext(
                content="".join(
                    fragment.content if fragment.content.endswith(("\n", "\r"))
                    else fragment.content + "\n"
                    for fragment in window
                ),
                start_line=window[0].start_line
            )

        while pending or not exhausted:
            if self.control.cancellation.cancelled:
                return

            item = pending.popleft() if pending else pull()

            if item is None:
                break

            current, size = item

            yield current, get_context

            if eligible(current, size):
                history.append((current, size))
                history_bytes += size

                while len(history) > previous_limit or history_bytes > MAX_CONTEXT_BYTES:
                    history_bytes -= history.popleft()[1]
            else:
                history.clear()
                history_bytes = 0

        if error is not None:
            raise error

    def scan(
        self,
        lines: Iterable[str] | None,
        source: SourceIdentity,
        *,
        selected_lines: set[int] | None = None
    ) -> ScanResult:
        findings: list[Finding] = []
        display_label = source.display_label
        self.control.progress.source_started(display_label)

        if lines is None:
            return ScanResult(
                total_items=1,
                attempted_items=1,
                failures=(
                    ScanFailure(
                        label=display_label,
                        message="Failed to read source"
                    ),
                )
            )

        try:
            for source_fragment, context_provider in self._fragments_with_context(lines):
                if self.control.cancellation.cancelled:
                    raise ScanCancelledError()

                if selected_lines is None or not selected_lines.isdisjoint(
                    range(source_fragment.start_line, source_fragment.end_line + 1)
                ):
                    findings.extend(
                        self.detection_engine.scan_fragment(
                            source_fragment,
                            source.location,
                            context_provider=context_provider
                        )
                    )
                self.control.progress.source_progress(
                    display_label,
                    source_fragment.end_line
                )
        except ScanCancelledError:
            return ScanResult(
                findings=tuple(findings),
                total_items=1,
                attempted_items=1,
                aborted=True
            )
        except SourceReadLimitError as error:
            return ScanResult(
                findings=tuple(findings),
                total_items=1,
                attempted_items=1,
                skips=(ScanSkip(label=display_label, message=str(error)),),
            )
        except OSError as error:
            return ScanResult(
                findings=tuple(findings),
                total_items=1,
                attempted_items=1,
                failures=(
                    source_scan_failure(display_label, str(error)),
                )
            )

        if self.control.cancellation.cancelled:
            return ScanResult(
                findings=tuple(findings),
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        return ScanResult(
            findings=tuple(findings),
            total_items=1,
            attempted_items=1,
            successful_items=1
        )
