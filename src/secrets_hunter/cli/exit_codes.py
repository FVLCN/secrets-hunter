from enum import IntEnum, unique


@unique
class ScanExitCode(IntEnum):
    SUCCESS = 0
    ERROR = 1
    FINDINGS = 2

    @property
    def description(self) -> str:
        return _SCAN_EXIT_CODE_DESCRIPTIONS[self]


_SCAN_EXIT_CODE_DESCRIPTIONS = {
    ScanExitCode.SUCCESS: "The scan completed successfully and no enabled failure condition was met.",
    ScanExitCode.ERROR: "Configuration loading, scanning or report generation failed.",
    ScanExitCode.FINDINGS: "A completed scan met the {fail_on_findings} condition.",
}
