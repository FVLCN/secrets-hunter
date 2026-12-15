import json
import logging
import os
import re

from http import HTTPStatus
from urllib.parse import quote_from_bytes, urlsplit

from secrets_hunter import __version__
from secrets_hunter.models import (
    GitIndexLocation,
    ScanFailure,
    ScanFailureKind,
    ScanResult
)
from secrets_hunter.reporters.finding_view import FindingView
from secrets_hunter.reporters.source_location import (
    source_location_kind,
    source_location_to_dict
)

logger = logging.getLogger(__name__)


def _safe_failure_label(label: str) -> str:
    if not label.lower().startswith(("http://", "https://")):
        return label

    try:
        url = urlsplit(label)
    except ValueError:
        return "HTTP source"

    return url._replace(
        netloc=url.netloc.rsplit("@", 1)[-1],
        query="",
        fragment=""
    ).geturl()


def _safe_failure_message(failure: ScanFailure) -> str:
    """Keep untrusted server responses, Git output and exception text out of SARIF."""
    if failure.kind is ScanFailureKind.INTERNAL:
        return "Internal scanner error"

    if match := re.match(r"HTTP ([0-9]{3})\b", failure.message):
        code = int(match[1])
        if code in HTTPStatus:
            return f"HTTP {code} {HTTPStatus(code).phrase}"
        return f"HTTP {code}"

    if failure.message in {
        "HTTP redirect loop detected",
        "HTTP request timed out",
        "Scan target is not a regular file",
        "Scan target is not a text file",
        "Failed to read source"
    }:
        return failure.message

    return "Failed to scan source"


def _failure_notification(failure: ScanFailure) -> dict[str, object]:
    return {
        "descriptor": {"id": failure.kind.value},
        "level": "error",
        "message": {"text": _safe_failure_message(failure)},
        "properties": {
            "label": _safe_failure_label(failure.label)
        }
    }


def _invocation(result: ScanResult, exit_code: int) -> dict[str, object]:
    return {
        "executionSuccessful": result.complete,
        "exitCode": exit_code,
        "properties": {"scanStatus": result.status.value},
        "toolExecutionNotifications": [
            _failure_notification(failure)
            for failure in result.failures
        ]
    }


class SARIFReporter:
    @staticmethod
    def export(
        scan_result: ScanResult,
        findings: list[FindingView],
        output_file: str,
        *,
        exit_code: int
    ) -> None:
        logger.info(f"Exporting results to {output_file}...")

        results = []
        for finding in findings:
            location = finding.location
            if isinstance(location, GitIndexLocation):
                display_path = location.display_path
                artifact_uri = quote_from_bytes(os.fsencode(location.path))
            else:
                display_path = artifact_uri = location.locator

            serialized_location = source_location_to_dict(location)
            semantic_analysis = (
                finding.semantic_analysis.to_dict()
                if finding.semantic_analysis is not None
                else {"facts": [], "matched_signals": [], "model_signals": []}
            )
            result = {
                "ruleId": finding.kind.id,
                "message": {
                    "text": f"{finding.kind.display_name} found in {display_path}"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri
                        },
                        "region": {
                            "startLine": location.line,
                            "snippet": {
                                "text": finding.context
                            }
                        }
                    }
                }],
                "properties": {
                    "title": finding.title,
                    **semantic_analysis,
                    "finding_kind": {
                        "id": finding.kind.id,
                        "display_name": finding.kind.display_name
                    },
                    "match": finding.match,
                    "detection_method": finding.detection_method,
                    "confidence": finding.confidence,
                    "disposition": finding.disposition.value,
                    "associated_name": finding.associated_name,
                    "location": {
                        "kind": source_location_kind(location),
                        **serialized_location
                    },
                    "severity": finding.severity,
                    "confidence_reasoning": finding.confidence_reasoning,
                }
            }
            results.append(result)

        sarif_output = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "fvlcn_secrets_hunter",
                        "informationUri": "https://github.com/FVLCN/secrets-hunter",
                        "version": __version__
                    }
                },
                "invocations": [_invocation(scan_result, exit_code)],
                "results": results
            }]
        }

        with open(output_file, 'w') as f:
            json.dump(sarif_output, f, indent=4)

        logger.info(f"Results exported to {output_file}")
