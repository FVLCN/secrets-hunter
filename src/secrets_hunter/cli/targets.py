import argparse
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class SourceTarget:
    description: str
    default: str | None = None


def resolve_target(args: argparse.Namespace, targets: Mapping[str, SourceTarget]) -> str:
    if args.target is not None:
        return args.target

    default = targets[args.source].default
    if default is None:
        raise ValueError(f"--target is required for --source {args.source}")

    return default
