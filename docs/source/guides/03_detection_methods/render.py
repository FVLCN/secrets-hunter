import base64
import string
from collections import Counter
from itertools import cycle, islice
from pathlib import Path

from docs.shared.markdown import decision_cells
from docs.shared.page import Context, PageData
from docs.shared.detection_examples import (
    STRIPE_PREFIXES, DetectionExamples, evidence, excerpts, scan_views,
)
from docs.shared.providers import CLASSIFICATIONS
from docs.shared.samples import VALUES, assignments
from docs.shared.scan_output import evidence_excerpt
from secrets_hunter import SecretsHunter, TextSource
from secrets_hunter.config import DEFAULT_SCAN_OPTIONS
from secrets_hunter.detection import pem_checks as checks
from secrets_hunter.detection.default_value_classification import DEFAULT_VALUE_KIND_SPECS
from secrets_hunter.detection.entropy_families import BASE64_ENTROPY, ENTROPY_FAMILIES_BY_ID, HEX_ENTROPY
from secrets_hunter.detection.finding_kinds import DB_CONNECTION_KIND, PEM_KEY_KIND
from secrets_hunter.detection.fragmenter import PEMKeyFragment, SourceFragment
from secrets_hunter.detection.fragmenter.fragmenter import SourceFragmenter
from secrets_hunter.detection.patterns.fragments import QUOTED_MIN_LENGTH
from secrets_hunter.detection.patterns.values import (
    BASE64, BASE64URL, DB_PASSWORD_IN_URI_RE, DB_SCHEMES, HEX,
    JDBC_DRIVER_CHARACTERS, JDBC_PREFIX, JWT_JSON_PREFIX, MIN_CHARACTER_RUN,
)
from secrets_hunter.detection.pem import MIN_PEM_BODY_BYTES, PemType
from secrets_hunter.detection.pem_checks import DEFAULT_PEM_CHECKS, PemCheck
from secrets_hunter.detection.rejection_analyzer import CandidateRejectionAnalyzer
from secrets_hunter.detection.semantics.catalog import ConceptId, EvidenceStrength
from secrets_hunter.models import DetectionMethod, Disposition
from secrets_hunter.reporters.console_reporter import EvidenceSection


def extraction_example(length: int) -> str:
    return "".join(islice(cycle(string.digits), length))


def entropy_format_rows() -> str:
    rows = []
    specs = [spec for spec in DEFAULT_VALUE_KIND_SPECS if spec.entropy_family is not None]
    if not specs or specs[0].alphabet != HEX or HEX.case_sensitive:
        raise ValueError("Expected case-insensitive hexadecimal detection first")
    if not {BASE64, BASE64URL}.issubset(BASE64_ENTROPY.alphabets):
        raise ValueError("Base64 and Base64URL no longer share the same entropy threshold")
    if not BASE64.case_sensitive or not BASE64.max_padding:
        raise ValueError("The documented Base64 normalization rules have changed")
    for spec in specs:
        definition = ENTROPY_FAMILIES_BY_ID[spec.entropy_family]
        alphabet = spec.alphabet
        if alphabet is None:
            # An intersection such as BASE64_LIKE uses already documented alphabets.
            patterns = {item.pattern for item in definition.alphabets}
            if len(spec.required_patterns) < 2 or not patterns.issuperset(spec.required_patterns):
                raise ValueError(f"Missing alphabet for {spec.kind}")
            continue
        rows.append(
            f"| {alphabet.name} | `{alphabet.characters}` | `{spec.entropy_family.value}` "
            f"| {definition.default:.2f} |"
        )
    return "\n".join(rows)


def entropy_rows(items, examples: DetectionExamples):
    if [(view.detection_method, view.disposition) if view else None for _, _, view in items] != [
        (DetectionMethod.ENTROPY, Disposition.REPORT), None,
        None, (DetectionMethod.ENTROPY, Disposition.REJECT), (DetectionMethod.PATTERN, Disposition.REPORT)
    ]:
        raise ValueError("Unexpected detection methods or decisions in values.py")
    analyses = [examples.value_analyzer.analyze(value) for _, value, _ in items]
    if len({name for name, _, _ in items}) != 1:
        raise ValueError("All entropy examples must use the same name")

    if analyses[0].entropy != analyses[1].entropy:
        raise ValueError("The first two values must have identical entropy")
    if analyses[1].classification.entropy_family is not None:
        raise ValueError("The second value must contain an unsupported character")

    if analyses[2].entropy != 0:
        raise ValueError("The third value must have zero entropy")

    fourth = items[3][2]
    if (
        analyses[3].classification.entropy_family != HEX_ENTROPY.family
        or analyses[3].entropy <= HEX_ENTROPY.default
        or evidence(fourth).get(ConceptId.PLACEHOLDER_VALUE) != EvidenceStrength.STRONG
    ):
        raise ValueError("Expected a high-entropy hexadecimal placeholder")

    fifth = items[4][2]
    if not any(
        provider.matched_pattern_id == "gcp_api_key"
        for provider in fifth.semantic_analysis.providers
    ):
        raise ValueError("Expected a Google Cloud API key pattern")
    last_family = analyses[-1].classification.entropy_family
    if last_family is None or analyses[-1].entropy >= ENTROPY_FAMILIES_BY_ID[last_family].default:
        raise ValueError("The last value must fall below the entropy threshold")

    rows = []
    for (_, value, view), analysis in zip(items, analyses, strict=True):
        method = view.detection_method.value.capitalize() if view else "—"
        outcome = f"{view.disposition.value.capitalize()} · {view.confidence}%" if view else "No finding"
        rows.append(f"| `{value}` | {analysis.entropy:.2f} | {method} | {outcome} |")
    return "\n".join(rows)


def stripe_rows(catalog, findings):
    patterns = {pattern.id: pattern for pattern in catalog.provider_patterns}
    rows = []
    for prefix, (view, _) in zip(STRIPE_PREFIXES, findings, strict=True):
        provider = next((p for p in view.semantic_analysis.providers if p.matched_pattern_id), None)
        if provider is None or provider.id != "stripe":
            raise ValueError(f"Expected a Stripe pattern for {prefix}")
        pattern = patterns[provider.matched_pattern_id]
        classification = CLASSIFICATIONS[pattern.classification].singular
        rows.append(f"| `{prefix}` | {pattern.name} | {classification} | {decision_cells(view)} |")
    return "\n".join(rows)


def provider_pattern_values(examples: DetectionExamples):
    conflict, conflict_block = examples.conflict
    _, name_block = examples.github_api_key
    (public_view, public_block), = (
        (view, block) for view, block in examples.stripe if any(p.public for p in view.semantic_analysis.providers)
    )
    if public_view.detection_method != DetectionMethod.ENTROPY or public_view.disposition != Disposition.REJECT:
        raise ValueError("The Stripe publishable key should pass the entropy check and be rejected")

    conflict_strengths = evidence(conflict)
    if (not any(p.id == "gcp" and p.matched_pattern_id for p in conflict.semantic_analysis.providers)
            or conflict_strengths.get(ConceptId.CLOUD_PROVIDER_TARGET) != EvidenceStrength.STRONG
            or conflict_strengths.get(ConceptId.PRODUCT_SERVICE_TARGET) != EvidenceStrength.WEAK):
        raise ValueError("Expected the Google Cloud pattern to weaken the GitHub name match")
    return {
        "conflict_finding": evidence_excerpt(conflict_block, EvidenceSection.FACTS, EvidenceSection.MATCHED),
        "name_finding": evidence_excerpt(name_block, EvidenceSection.FACTS, EvidenceSection.MATCHED),
        "stripe_rows": stripe_rows(examples.catalog, examples.stripe),
        "public_finding": evidence_excerpt(public_block, EvidenceSection.FACTS),
    }


def pem_block(
    body: str,
    pem_type: PemType = PemType.PRIVATE_KEY,
    *,
    footer: bool = True,
) -> str:
    lines = [f"-----BEGIN {pem_type.value}-----", body]
    if footer:
        lines.append(pem_type.footer_marker)
    return "\n".join(lines)


def extract_pem_fragment(content: str) -> PEMKeyFragment:
    source = SourceFragment(content, start_line=1, end_line=len(content.splitlines()))
    _, fragments = SourceFragmenter._extract_pem_and_blank(source)
    fragment, = fragments
    return fragment


def pem_row(
    scanner: SecretsHunter,
    filename: str,
    label: str,
    content: str,
    expected_check: PemCheck | None,
) -> str:
    match = CandidateRejectionAnalyzer.match_pem_check(extract_pem_fragment(content))
    actual_check = match[0] if match else None
    if actual_check is not expected_check:
        actual = actual_check.description if actual_check else "no rejection"
        raise ValueError(f"Unexpected PEM check for {label}: {actual}")

    # A missing footer can leave the body available to the entropy detector.
    views = scan_views(scanner, TextSource(content + "\n", name=filename))
    view, = (item for item in views if item.kind == PEM_KEY_KIND)
    expected = Disposition.REJECT if expected_check else Disposition.REPORT
    if view.disposition != expected:
        raise ValueError(f"Unexpected PEM decision for {label}: {view.decision_text}")
    return f"| {label} | {view.decision_text} |"


def pem_values(scanner: SecretsHunter, filename: str, short_block: str):
    body = base64.b64encode(bytes(range(MIN_PEM_BODY_BYTES))).decode("ascii")
    repeated_body = base64.b64encode(bytes(max(MIN_PEM_BODY_BYTES, MIN_CHARACTER_RUN))).decode("ascii")
    examples = {
        checks.missing_footer: pem_block(body, footer=False),
        checks.missing_body: pem_block(""),
        checks.public_artifact: pem_block(body, PemType.PUBLIC_KEY),
        checks.invalid_base64: pem_block("!!!!"),
        checks.undersized_body: short_block,
        checks.repeated_characters: pem_block(repeated_body),
    }
    if examples.keys() != {check.evaluate for check in DEFAULT_PEM_CHECKS}:
        raise ValueError("PEM examples and registered checks differ")

    complete = pem_block(body)
    rows = [pem_row(scanner, filename, "Complete private key block", complete, None)]
    rows.extend(
        pem_row(scanner, filename, check.description, examples[check.evaluate], check)
        for check in DEFAULT_PEM_CHECKS
    )
    short_body = checks.PemInput(
        extract_pem_fragment(short_block),
        CandidateRejectionAnalyzer.decode_base64_body,
    ).decoded_body
    if not short_body:
        raise ValueError("Expected an undersized PEM body in the benchmark example")

    return f"{complete}\n\n{short_block}\n", {
        "pem_rows": "\n".join(rows),
        "pem_bytes": str(MIN_PEM_BODY_BYTES),
        "pem_short_bytes": str(len(short_body)),
    }


def database_scheme_values(scanner: SecretsHunter) -> dict[str, str]:
    if JDBC_DRIVER_CHARACTERS != string.ascii_lowercase:
        raise ValueError("The documented JDBC driver alphabet has changed")

    schemes = (*DB_SCHEMES, f"{JDBC_PREFIX}example")
    uris = [f"{scheme}://username:password@host" for scheme in schemes]
    source = "\n".join(f'DATABASE_URL = "{uri}"' for uri in uris)
    result = scanner.scan(TextSource(source + "\n", name="database.py"))
    if not result.complete:
        raise ValueError("Incomplete scan of the documented database schemes")
    matches = sorted(
        (finding.location.line, finding.match)
        for finding in result.findings if finding.kind == DB_CONNECTION_KIND
    )
    if matches != list(enumerate(uris, 1)):
        raise ValueError("Expected a complete database connection match for each documented scheme")
    for uri in uris:
        password = DB_PASSWORD_IN_URI_RE.search(uri)
        if not password or password.group(1) != "password":
            raise ValueError(f"Failed to extract the password from {uri}")

    return {
        "db_schemes": ", ".join(f"`{scheme}`" for scheme in DB_SCHEMES),
        "jdbc_prefix": JDBC_PREFIX,
    }


def render(context: Context) -> PageData:
    examples = context.shared.examples
    name, _, _ = examples.context_items[0]
    changed = examples.opaque.replace("m", "!", 1)
    comparisons = f'{name} = "{examples.opaque}"\n{name} = "{changed}"\n'
    strings = examples.scan_file(VALUES.name, comparisons + examples.values_source)
    candidates = list(assignments(strings.source, strings.views))

    short, _ = examples.benchmark_entry(
        "pem-keys-negative", "short-private-key"
    )
    pem_filename = "keys.pem"
    pem_source, pem_fields = pem_values(examples.scanner, pem_filename, short.value)
    pem = examples.scan_file(pem_filename, pem_source)
    db = examples.scan_fixture(Path(__file__).parent / "fixtures" / "database.py")
    for sample, kind in ((pem, PEM_KEY_KIND), (db, DB_CONNECTION_KIND)):
        ordered = sorted(sample.views, key=lambda view: view.location.line)
        if [(view.kind, view.disposition) for view in ordered] != [
            (kind, Disposition.REPORT), (kind, Disposition.REJECT)
        ]:
            raise ValueError(f"Expected a report for the first {kind.display_name} and rejection for the second")

    jwt_block, = examples.jwt.blocks
    min_length = DEFAULT_SCAN_OPTIONS.min_string_length
    values = {
        "context_findings": excerpts(examples.context.blocks),
        "min_length": str(min_length),
        "quoted_min_length": str(QUOTED_MIN_LENGTH),
        "unquoted_example": extraction_example(min_length),
        "quoted_example": extraction_example(QUOTED_MIN_LENGTH),
        "entropy_formats": entropy_format_rows(),
        "base64_padding": "two" if BASE64.max_padding == 2 else str(BASE64.max_padding),
        **strings.fields("values"),
        "values_findings": excerpts(strings.blocks),
        "entropy_rows": entropy_rows(candidates, examples),
        **provider_pattern_values(examples),
        **pem.fields("pem"),
        **pem_fields,
        "pem_findings": excerpts(pem.blocks),
        **database_scheme_values(examples.scanner),
        **db.fields("db"),
        "db_findings": excerpts(db.blocks),
        "jwt_json_prefix": JWT_JSON_PREFIX,
        "jwt_finding": evidence_excerpt(jwt_block, EvidenceSection.FACTS, EvidenceSection.MATCHED),
    }
    result = {f"methods_{key}": value for key, value in values.items()}
    counts = Counter(pattern.classification for pattern in examples.catalog.provider_patterns)
    result["coverage_classification_rows"] = "\n".join(
        f"| {item.singular} | {counts[kind]} | Recognize {item.purpose}. |"
        for kind, item in CLASSIFICATIONS.items()
    )
    return PageData(examples.shared_values() | context.shared.counts | result)
