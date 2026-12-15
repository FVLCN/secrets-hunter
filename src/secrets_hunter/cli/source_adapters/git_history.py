import argparse

from secrets_hunter.application import GitHistorySource
from secrets_hunter.scanning.modes.git_history.mode import GIT_HISTORY_MODE


GIT_SOURCE = "git"
NAMES = (GIT_SOURCE,)
SCAN_MODE = GIT_HISTORY_MODE


def create_source(args: argparse.Namespace) -> GitHistorySource:
    if args.git_revset is None and not args.git_staged:
        raise ValueError(
            f"--revset is required for --source {GIT_SOURCE} unless --staged is used"
        )

    return GitHistorySource(
        "." if args.target is None else args.target,
        revset=args.git_revset,
        max_count=args.git_max_count,
        staged=args.git_staged
    )
