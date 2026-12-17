import argparse
import sys

from secrets_hunter.detection.semantics.concept_model import DEFAULT_CONCEPT_SMOOTHING
from secrets_hunter.detection.semantics.concept_model.training import (
    ConceptModelTrainingResult,
    train_model,
)
from secrets_hunter.detection.semantics.concept_model.validation import validate_smoothing

from ..protocols import SubparserRegistry


NAME = "train-model"
DESCRIPTION = "Train the semantic concept model from the packaged catalogs."
OPTION_DESCRIPTIONS = {
    "output": "Destination for the trained JSON model.",
    "smoothing": "Classifier smoothing parameter. Must be a positive, finite number.",
}


def register(subparsers: SubparserRegistry) -> None:
    parser = subparsers.add_parser(
        NAME,
        help=DESCRIPTION,
        description=DESCRIPTION,
    )
    parser.add_argument(
        "--output",
        required=True,
        metavar="FILE",
        help=OPTION_DESCRIPTIONS["output"],
    )
    parser.add_argument(
        "--smoothing",
        type=float,
        default=DEFAULT_CONCEPT_SMOOTHING,
        metavar="VALUE",
        help=f"{OPTION_DESCRIPTIONS['smoothing']} (default: %(default)s)",
    )
    parser.set_defaults(command_handler=run, command_validator=validate)


def validate(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    try:
        validate_smoothing(args.smoothing, name="--smoothing")
    except ValueError as error:
        parser.error(str(error))


def _print_summary(summary: ConceptModelTrainingResult) -> None:
    print(f"Concepts: {summary.concept_count}")
    print(f"Training examples: {summary.training_example_count}")
    print(f"Concept label assignments: {summary.label_assignment_count}")
    print(f"Wrote model to {summary.output_path}")
    print(f"Model SHA-256: {summary.model_sha256}")


def run(args: argparse.Namespace) -> int:
    try:
        summary = train_model(output=args.output, smoothing=args.smoothing)
    except (OSError, ValueError) as exc:
        print(f"Could not train semantic concept model: {exc}", file=sys.stderr)
        return 1

    _print_summary(summary)
    return 0
