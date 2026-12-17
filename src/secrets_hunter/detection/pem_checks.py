"""Ordered PEM rejection checks."""

from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property

from secrets_hunter.detection.fragmenter import PEMKeyFragment
from secrets_hunter.detection.patterns.values import MIN_CHARACTER_RUN, REPEATED_CHARACTER_RE
from secrets_hunter.detection.pem import (
    MIN_PEM_BODY_BYTES,
    PemDisposition,
    normalize_pem_body
)
from secrets_hunter.models import RejectionKind, RejectionReason


MISSING_PEM_BODY = RejectionReason(
    kind=RejectionKind.STRUCTURAL_PEM,
    name="Missing",
    category="PEM body"
)
TOO_SHORT_PEM_BODY = RejectionReason(
    kind=RejectionKind.STRUCTURAL_PEM,
    name="Too short",
    category="PEM body"
)
INVALID_PEM_BODY = RejectionReason(
    kind=RejectionKind.STRUCTURAL_PEM,
    name="Invalid",
    category="PEM base64 body"
)
MISSING_PEM_FOOTER = RejectionReason(
    kind=RejectionKind.STRUCTURAL_PEM,
    name="Missing",
    category="PEM footer"
)
REPEATED_CHARACTER_PLACEHOLDER = RejectionReason(
    kind=RejectionKind.PLACEHOLDER,
    name="repeated character",
    category="placeholder",
    detail=f"{MIN_CHARACTER_RUN}+ in a row",
)


@dataclass(frozen=True)
class PemInput:
    fragment: PEMKeyFragment
    decode: Callable[[str], bytes | None]

    @cached_property
    def normalized_body(self) -> str:
        return normalize_pem_body(self.fragment.body or "")

    @cached_property
    def decoded_body(self) -> bytes | None:
        return self.decode(self.normalized_body)


@dataclass(frozen=True)
class PemCheck:
    description: str
    evaluate: Callable[[PemInput], RejectionReason | None]


def missing_footer(value: PemInput) -> RejectionReason | None:
    return MISSING_PEM_FOOTER if not value.fragment.footer else None


def missing_body(value: PemInput) -> RejectionReason | None:
    return MISSING_PEM_BODY if not value.fragment.body else None


def public_artifact(value: PemInput) -> RejectionReason | None:
    analysis = value.fragment.pem_analysis
    if analysis.disposition is PemDisposition.PUBLIC_ARTIFACT:
        return RejectionReason(
            kind=RejectionKind.PUBLIC_CRYPTO,
            name="Public",
            category=analysis.display_category
        )
    return None


def invalid_base64(value: PemInput) -> RejectionReason | None:
    return INVALID_PEM_BODY if value.decoded_body is None else None


def undersized_body(value: PemInput) -> RejectionReason | None:
    body = value.decoded_body
    if body is not None and len(body) < MIN_PEM_BODY_BYTES:
        return TOO_SHORT_PEM_BODY
    return None


def repeated_characters(value: PemInput) -> RejectionReason | None:
    if REPEATED_CHARACTER_RE.search(value.normalized_body):
        return REPEATED_CHARACTER_PLACEHOLDER
    return None


DEFAULT_PEM_CHECKS = (
    PemCheck("Missing footer", missing_footer),
    PemCheck("Empty body", missing_body),
    PemCheck("Public key block", public_artifact),
    PemCheck("Invalid Base64", invalid_base64),
    PemCheck(
        f"Decoded body shorter than {MIN_PEM_BODY_BYTES} bytes",
        undersized_body,
    ),
    PemCheck(
        f"{MIN_CHARACTER_RUN} or more consecutive identical Base64 characters",
        repeated_characters,
    ),
)
