from dataclasses import dataclass, field
from pathlib import Path


class ScanSource:
    pass


@dataclass(frozen=True)
class TextSource(ScanSource):
    """Pass a string and an optional nonblank label. The label appears in finding locations."""

    content: str
    name: str = "<memory>"


@dataclass(frozen=True)
class FilesystemSource(ScanSource):
    """Pass a file or directory path. An explicit file bypasses ignore settings."""

    target: str | Path


@dataclass(frozen=True)
class GitHistorySource(ScanSource):
    """Pass a local repository or a path inside it. Choose a revision expression or staged changes."""

    target: str | Path
    revset: str | None = None
    max_count: int | None = None
    staged: bool = field(default=False, kw_only=True)


@dataclass(frozen=True)
class DomainSource(ScanSource):
    """Pass an HTTP(S) URL or hostname. A bare hostname uses HTTPS.

    Set `skip_tls_verify=True` to disable certificate verification.
    """

    domain: str
    skip_tls_verify: bool = False
