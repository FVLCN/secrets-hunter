from pathlib import Path

from secrets_hunter.models import RejectionKind

from .settings import (
    MIN_CONFIDENCE_BOUNDS,
    SCAN_OPTION_FIELDS,
    FindingPresentationOptions,
    FindingSelectionOptions,
    ScanOptions
)
from .specs import RejectionPatternSpec


class RejectionPatternSpecValidator:
    REQUIRED_FIELDS = ("name", "pattern", "category")

    @classmethod
    def parse(
        cls,
        value: object,
        source: str | Path
    ) -> RejectionPatternSpec:
        if not isinstance(value, dict):
            raise ValueError(
                f"'rejection_patterns' items must be tables in {source}: {value!r}"
            )

        fields: dict[str, object] = {}
        for key, field_value in value.items():
            if not isinstance(key, str):
                raise ValueError(
                    f"'rejection_patterns' keys must be strings in {source}"
                )
            fields[key] = field_value

        missing = [name for name in cls.REQUIRED_FIELDS if name not in fields]
        if missing:
            raise ValueError(
                f"'rejection_patterns' item in {source} missing fields "
                f"{', '.join(missing)}: {value!r}"
            )

        name = cls._require_string(fields["name"], "name", source)
        pattern = cls._require_string(fields["pattern"], "pattern", source)
        category = cls._require_string(fields["category"], "category", source)
        flags = cls._require_flags(fields.get("flags"), source)
        kind = cls._require_kind(fields.get("kind"), source)

        return RejectionPatternSpec(
            name=name,
            pattern=pattern,
            category=category,
            flags=flags,
            kind=kind
        )

    @staticmethod
    def _require_string(
        value: object,
        field: str,
        source: str | Path
    ) -> str:
        if not isinstance(value, str) or not value:
            raise ValueError(
                f"'rejection_patterns.{field}' must be a non-empty string in {source}"
            )
        return value

    @staticmethod
    def _require_flags(
        value: object,
        source: str | Path
    ) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, list):
            raise ValueError(
                f"'rejection_patterns.flags' must be a list of strings in {source}"
            )

        flags: list[str] = []
        for flag in value:
            if not isinstance(flag, str):
                raise ValueError(
                    f"'rejection_patterns.flags' must be a list of strings in {source}"
                )
            flags.append(flag)

        return tuple(flags)

    @staticmethod
    def _require_kind(value: object, source: str | Path) -> RejectionKind:
        if value is None:
            return RejectionKind.GENERIC
        if not isinstance(value, str):
            raise ValueError(
                f"'rejection_patterns.kind' must be a string in {source}"
            )
        try:
            return RejectionKind(value.strip().lower().replace("-", "_"))
        except ValueError as error:
            expected = ", ".join(kind.value for kind in RejectionKind)
            raise ValueError(
                f"Unknown rejection kind {value!r} in {source}; "
                f"expected one of: {expected}"
            ) from error


class ScanOptionsValidator:
    @staticmethod
    def validate(options: ScanOptions) -> None:
        if not isinstance(options, ScanOptions):
            raise TypeError("scan_options must be a ScanOptions instance")

        for field, spec in SCAN_OPTION_FIELDS:
            spec.validate(field.name, getattr(options, field.name))


class FindingSelectionOptionsValidator:
    @staticmethod
    def validate(options: FindingSelectionOptions) -> None:
        if not isinstance(options, FindingSelectionOptions):
            raise TypeError(
                "selection_options must be a FindingSelectionOptions instance"
            )

        if isinstance(options.min_confidence, bool) or not isinstance(
            options.min_confidence,
            int
        ):
            raise TypeError("min_confidence must be an integer")

        low, high = MIN_CONFIDENCE_BOUNDS
        if not low <= options.min_confidence <= high:
            raise ValueError(f"min_confidence must be between {low} and {high}")


class FindingPresentationOptionsValidator:
    @staticmethod
    def validate(options: FindingPresentationOptions) -> None:
        if not isinstance(options, FindingPresentationOptions):
            raise TypeError(
                "presentation_options must be a "
                "FindingPresentationOptions instance"
            )

        if not isinstance(options.reveal_findings, bool):
            raise TypeError("reveal_findings must be a boolean")

        if not isinstance(options.truncate_long_matches, bool):
            raise TypeError("truncate_long_matches must be a boolean")
