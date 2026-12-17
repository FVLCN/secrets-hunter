from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Self

from .finding import Finding


class ScanStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    ABORTED = "aborted"

    @property
    def description(self) -> str:
        return _SCAN_STATUS_DESCRIPTIONS[self]


_SCAN_STATUS_DESCRIPTIONS = {
    ScanStatus.COMPLETE: "Every item succeeded or was skipped. There were no failures.",
    ScanStatus.PARTIAL: "The scan was incomplete, but at least one item succeeded or was skipped.",
    ScanStatus.FAILED: "The scan was incomplete and no item succeeded or was skipped.",
    ScanStatus.ABORTED: "The scan stopped early after cancellation or interruption. Some findings may be available.",
}


class ScanFailureKind(StrEnum):
    SOURCE = "source"
    INTERNAL = "internal"


@dataclass(frozen=True)
class ScanFailure:
    label: str
    message: str
    kind: ScanFailureKind = ScanFailureKind.SOURCE
    exception_type: str | None = None
    diagnostic: str | None = None


@dataclass(frozen=True)
class ScanSkip:
    label: str
    message: str


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...] = ()
    total_items: int | None = 0
    attempted_items: int = 0
    successful_items: int = 0
    failures: tuple[ScanFailure, ...] = ()
    aborted: bool = False
    skips: tuple[ScanSkip, ...] = ()

    def __post_init__(self) -> None:
        if not 0 <= self.successful_items <= self.attempted_items:
            raise ValueError(
                "Scan item counts must satisfy "
                "0 <= successful_items <= attempted_items"
            )

        if self.successful_items + self.skipped_items > self.attempted_items:
            raise ValueError(
                "successful_items + skipped_items must not exceed attempted_items"
            )

        if (
            self.total_items is not None
            and self.attempted_items > self.total_items
        ):
            raise ValueError(
                "attempted_items must not exceed total_items"
            )

    @property
    def skipped_items(self) -> int:
        return len(self.skips)

    @property
    def status(self) -> ScanStatus:
        if self.aborted:
            return ScanStatus.ABORTED

        if (
            self.total_items is not None
            and not self.failures
            and self.successful_items + self.skipped_items == self.total_items
        ):
            return ScanStatus.COMPLETE

        if self.successful_items or self.skips:
            return ScanStatus.PARTIAL

        return ScanStatus.FAILED

    @property
    def complete(self) -> bool:
        return self.status is ScanStatus.COMPLETE

    def with_findings(self, findings: Iterable[Finding]) -> Self:
        return replace(self, findings=tuple(findings))
