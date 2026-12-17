from dataclasses import fields
from itertools import pairwise

from docs.shared.markdown import decision_cells, phase_label, prose_cell
from docs.shared.page import Context, PageData
from docs.shared.detection_examples import DetectionExamples, FileExample, evidence, excerpts
from docs.shared.samples import SAME_VALUE, assignments, common_value
from docs.shared.scan_output import evidence_excerpt, excerpt, finding_section, matched_concept
from secrets_hunter.cli.source_adapters import filesystem
from secrets_hunter.detection.rejection_catalog import EVIDENCE_PRESENTATIONS
from secrets_hunter.detection.semantics.catalog import ConceptId, EvidenceStrength
from secrets_hunter.detection.semantics.observation import FactId
from secrets_hunter.detection.semantics.observation.builder import VALUE_LENGTH_BOUNDARIES
from secrets_hunter.detection.semantics.observation.facts import USAGE_FACT_IDS
from secrets_hunter.detection.semantics.policy.gates import PolicyGates
from secrets_hunter.detection.semantics.policy.indexes import PolicyIndexes
from secrets_hunter.detection.semantics.policy.rules import DEFAULT_REGISTRY, DecisionPhase
from secrets_hunter.detection.source_languages import JS_TS_EXTENSIONS_BY_LANGUAGE
from secrets_hunter.detection.value_context import HASH_CONTEXT_ANALYZERS
from secrets_hunter.models import DetectionMethod, Disposition, RejectionEvidenceId, RejectionEvidenceKind
from secrets_hunter.reporters.console_reporter import EvidenceSection


ASSIGNMENT_NAMES = ("api_key", "apiKey", "api_key_id", "x", None)
CONCEPT_EXAMPLES = (
    ConceptId.KEY_CREDENTIAL,
    ConceptId.TOKEN_CREDENTIAL,
    ConceptId.PASSWORD_CREDENTIAL,
    ConceptId.PRODUCT_SERVICE_TARGET,
    ConceptId.CLOUD_PROVIDER_TARGET,
    ConceptId.HASH_ARTIFACT,
    ConceptId.PLACEHOLDER_VALUE,
    ConceptId.TEST_FIXTURE,
    ConceptId.IDENTIFIER_CONTEXT,
)
THRESHOLD_EXAMPLES = (
    ("Credential", ConceptId.KEY_CREDENTIAL),
    ("Secret target", ConceptId.CLOUD_PROVIDER_TARGET),
    ("Artifact or value rejection", ConceptId.HASH_ARTIFACT),
    ("Test fixture", ConceptId.TEST_FIXTURE),
    ("Identifier", ConceptId.IDENTIFIER_CONTEXT),
    ("Ordinary identifier", ConceptId.ORDINARY_IDENTIFIER_WORDS),
)


def disposition_rows() -> str:
    return "\n".join(
        f"| {decision.value.capitalize()} | {prose_cell(decision.description)} |"
        for decision in Disposition
    )


def semantic_catalog_values(catalog):
    policy = catalog.policy
    descriptions = {concept: prose_cell(concept.description) for concept in catalog.concept_ids}
    indexes = PolicyIndexes.from_catalog(catalog)
    gates = PolicyGates.from_thresholds(policy.decision_thresholds)
    remaining = {getattr(gates, field.name) for field in fields(gates)}
    rows = []
    for label, concept in THRESHOLD_EXAMPLES:
        gate = gates.for_concept(concept, indexes)
        if gate is None:
            raise ValueError(f"Missing decision gate for {concept}")
        if gate not in remaining:
            raise ValueError(f"Duplicate threshold example for {gate.label}")
        remaining.remove(gate)
        rows.append(f"| {label} | `{concept}` | {gate.threshold:.0%} |")
    if remaining:
        labels = ", ".join(sorted(gate.label for gate in remaining))
        raise ValueError(f"Missing threshold examples for {labels}")

    return {
        "concept_count": str(len(catalog.concepts)),
        "concept_rows": "\n".join(
            f"| `{concept}` | {descriptions[concept]} |" for concept in CONCEPT_EXAMPLES
        ),
        "reporting_threshold": f"{policy.reporting.concept_probability_threshold:.0%}",
        "signal_limit": str(policy.reporting.concept_limit),
        "threshold_rows": "\n".join(rows),
        "threshold_credential": f"{gates.credential.threshold:.0%}",
        "fixture_cap": f"{policy.confidence.fixture_confidence_cap:.0%}",
        "short_assignment_cap": f"{policy.confidence.short_assignment_confidence_cap:.0%}",
    }


def value_length_example(value: str) -> str:
    length = len(value)

    for lower, upper in pairwise(VALUE_LENGTH_BOUNDARIES):
        if lower < length <= upper:
            return f"{lower + 1}–{upper} characters"

    raise ValueError("Expected an example within a bounded length range")


def context_values(examples: DetectionExamples):
    entropy = examples.value_analyzer.analyze(examples.opaque).entropy
    rows = []
    for name, _, view in examples.context_items:
        matched = ", ".join(f"`{concept}`" for concept in evidence(view))
        rows.append(f"| `{name}` | {entropy:.2f} | {matched} | {decision_cells(view)} |")

    return {
        "matched": "\n\n".join(
            f"{block.splitlines()[0]}\n{finding_section(block, EvidenceSection.MATCHED.header)}"
            for block in examples.context.blocks
        ),
        "context_rows": "\n".join(rows),
    }


def assignment_values(catalog, sample: FileExample):
    ordered = sample.in_source_order()
    if tuple(view.associated_name for view, _ in ordered) != ASSIGNMENT_NAMES:
        raise ValueError("Expected one finding per line in names.py, including the unassigned string")

    rows = []
    by_name = {}
    for view, block in ordered:
        name = view.associated_name
        if name == "x" and (
            view.selected_rule_id != "high_entropy_short_assignment"
            or view.disposition != Disposition.REVIEW
            or view.decision.confidence != catalog.policy.confidence.short_assignment_confidence_cap
        ):
            raise ValueError("Expected x to receive Review at the short-assignment confidence cap")

        if name is None and view.disposition != Disposition.REJECT:
            raise ValueError("Expected the unassigned high-entropy value to be rejected")

        by_name[name] = block
        tokens = ", ".join(f"`{token}`" for token in catalog.tokens_for_name(name)) if name else "—"
        label = f"`{name}`" if name else "—"
        rows.append(f"| {label} | {tokens} | {decision_cells(view)} |")
    return {
        "names_rows": "\n".join(rows),
        "identifier_finding": evidence_excerpt(by_name["api_key_id"], EvidenceSection.FACTS, EvidenceSection.MATCHED),
        "short_name_finding": evidence_excerpt(by_name["x"], EvidenceSection.FACTS, EvidenceSection.MATCHED),
    }


def evidence_rows() -> str:
    descriptions = {
        EvidenceSection.FACTS: (
            "Observed facts",
            "Value properties, assignment context and usage",
        ),
        EvidenceSection.MATCHED: (
            "Direct matches",
            "Recognized terms, phrases and patterns associated with semantic concepts",
        ),
        EvidenceSection.MODEL_SIGNALS: (
            "Model inference",
            "Estimated likelihood of a semantic concept",
        ),
    }

    rows = []
    for section in EvidenceSection:
        if section not in descriptions:
            raise ValueError(f"Missing description for {section.name}")

        evidence, source = descriptions[section]
        rows.append(f"| {evidence} | {source} | `{section.value}` |")

    return "\n".join(rows)


def signal_cells(concept):
    gate = concept.decision_gate
    threshold = f"{gate.threshold:.0%}" if gate else "N/A"
    met = {True: "Yes", False: "No", None: "N/A"}[concept.threshold_hit]
    return f"{concept.presentation['percent']}%", threshold, met


def credential_evidence_values(examples: DetectionExamples):
    strong, strong_block = examples.github_api_key
    weak, weak_block = examples.github_key
    name_rows = []
    for view, expected in ((strong, EvidenceStrength.STRONG), (weak, EvidenceStrength.WEAK)):
        github, = view.semantic_analysis.providers
        if github.id != "github" or github.matched_pattern_id or view.detection_method != DetectionMethod.ENTROPY:
            raise ValueError(f"Expected GitHub to be identified by name alone for {view.associated_name}")
        strengths = evidence(view)
        credential = strengths.get(ConceptId.KEY_CREDENTIAL)
        provider = strengths.get(github.target_concept_id)
        if credential != expected or provider != EvidenceStrength.STRONG:
            raise ValueError(f"Unexpected GitHub or credential evidence for {view.associated_name}")
        name_rows.append(f"| `{view.associated_name}` | {credential.capitalize()} | {provider.capitalize()} "
                         f"| {decision_cells(view)} |")

    signals = [c for c in weak.semantic_analysis.concepts if c.origin == "model"]
    if not signals or any(signal.threshold_hit for signal in signals):
        raise ValueError("Expected model signals below their decision thresholds for github_key")
    if weak.selected_rule_id != "weak_name_credential_with_target" or weak.disposition != Disposition.REVIEW:
        raise ValueError("Expected Review for github_key based on weak credential and strong target evidence")
    return {
        "strong_match": matched_concept(strong_block, ConceptId.KEY_CREDENTIAL),
        "weak_match": matched_concept(weak_block, ConceptId.KEY_CREDENTIAL),
        "name_rows": "\n".join(name_rows),
        "weak_finding": evidence_excerpt(weak_block),
        "signal_rows": "\n".join(f"| {c.display_name} | {' | '.join(signal_cells(c))} |" for c in signals),
        "weak_confidence": f"{weak.confidence}%",
    }


def phase_rows():
    descriptions = {
        DecisionPhase.STRUCTURAL: "Check for invalid structures, placeholders and known public values.",
        DecisionPhase.KNOWN_PATTERN: "Evaluate known pattern matches in their surrounding context.",
        DecisionPhase.SEMANTIC: "Weigh evidence about credentials, artifacts, identifiers and usage.",
        DecisionPhase.FALLBACK: "Supply a decision if no other rule matches.",
    }
    phases = dict.fromkeys(rule.phase for rule in DEFAULT_REGISTRY.rules)
    return "\n".join(
        f"| {phase_label(phase.name)} | {descriptions[phase]} |" for phase in phases
    )


def decision_rows(view, *, include_phase=False):
    rows = []
    for rule in view.decision.trace:
        phase = f" {phase_label(rule.phase)} |" if include_phase else ""
        rows.append(f"|{phase} `{rule.rule_id}` | {rule.priority} | {rule.disposition.value.capitalize()} "
                    f"| {rule.confidence:.0%} | {'Yes' if rule.selected else 'No'} |")
    return "\n".join(rows)


def hash_values(sample: FileExample):
    ordered = sample.in_source_order()
    (session, session_block), (commit, commit_block), (assertion, assertion_block) = ordered
    assertion_fact = next((fact for fact in assertion.semantic_analysis.facts
                           if fact.name == FactId.ASSERTED_HASH_VALUE), None)
    if (session.associated_name != "SESSION_TOKEN" or commit.associated_name != "BUILD_COMMIT_SHA"
            or assertion.associated_name is not None or assertion_fact is None):
        raise ValueError("Expected two assignments and a recognized hash assertion in hashes.py")
    if assertion.selected_rule_id != "value_rejection" or assertion.disposition != Disposition.REJECT:
        raise ValueError("Expected the value rejection rule to reject the asserted hash in hashes.py")
    selected = session.decision.selected_rule
    if selected.rule_id != "credential_with_hash_shape" or not any(
        rule.rule_id == "strong_secret_context"
        and rule.phase == selected.phase
        and rule.priority < selected.priority
        and rule.confidence > selected.confidence
        for rule in session.decision.trace
    ):
        raise ValueError(
            "Expected credential_with_hash_shape to outrank "
            "strong_secret_context despite lower confidence"
        )

    rows = []
    for view, _ in ordered:
        usage = (f"Assigned to `{view.associated_name}`" if view.associated_name
                 else "Compared with a calculated SHA1 digest")
        rows.append(f"| {usage} | {decision_cells(view)} |")
    return {
        "hash_findings": excerpts([session_block, commit_block]),
        "decision_rows": decision_rows(session),
        "assertion_fact": assertion_fact.display_name,
        "assertion_finding": evidence_excerpt(assertion_block, EvidenceSection.FACTS),
        "usage_rows": "\n".join(rows),
    }


def surrounding_context_rows() -> str:
    hash_languages = ", ".join(
        language
        for languages, _, _ in HASH_CONTEXT_ANALYZERS
        for language in languages
    )
    js_languages = " and ".join(JS_TS_EXTENSIONS_BY_LANGUAGE)
    contexts = (
        (
            "Hashing operations",
            f"Values passed to hashing functions ({hash_languages})",
            (FactId.HASH_CALL_ARGUMENT,),
        ),
        (
            "Hash assertions",
            f"Expected hash values in assertions ({hash_languages})",
            (FactId.ASSERTED_HASH_VALUE,),
        ),
        (
            "GitHub Actions",
            "Commit hashes in action pins and related comments",
            (
                FactId.ACTION_REFERENCE_LITERAL,
                RejectionEvidenceId.ACTION_COMMIT_PIN_CONTEXT,
                RejectionEvidenceId.ACTION_COMMIT_COMMENT_CONTEXT,
            ),
        ),
        (
            "Git references",
            "Commit hashes in recognized repository URLs",
            (RejectionEvidenceId.GIT_COMMIT_URL_CONTEXT,),
        ),
        (
            js_languages,
            "Identifiers used as code references",
            (RejectionEvidenceId.JS_TS_IDENTIFIER_USE,),
        ),
        (
            "SAML",
            "Recognized authentication request structures",
            (FactId.SAML_AUTHN_REQUEST_VALUE,),
        ),
        (
            "Darktable",
            "Image-processing parameters in XMP files",
            (RejectionEvidenceId.DARKTABLE_PARAMETER_NAME,),
        ),
        (
            "Abbreviated JWTs",
            "JWT headers followed by an ellipsis",
            (RejectionEvidenceId.ABBREVIATED_JWT_CONTEXT,),
        ),
    )
    rejection_ids = {
        key
        for key, presentation in EVIDENCE_PRESENTATIONS.items()
        if presentation.kind is RejectionEvidenceKind.SOURCE_CONTEXT
    }
    remaining = USAGE_FACT_IDS | rejection_ids
    rows = []
    for name, description, identifiers in contexts:
        for identifier in identifiers:
            if identifier not in remaining:
                raise ValueError(f"Unknown or duplicate context: {identifier}")
            remaining = remaining - {identifier}
        rows.append(f"| {name} | {description} |")

    if remaining:
        raise ValueError(f"Undocumented surrounding context: {sorted(remaining)}")
    return "\n".join(rows)


def jwt_decision_values(view):
    selected = view.decision.selected_rule
    if (selected.phase != DecisionPhase.STRUCTURAL.name.lower()
            or not any(rule.phase == DecisionPhase.KNOWN_PATTERN.name.lower()
                       and rule.disposition == Disposition.REPORT and rule.confidence > selected.confidence
                       for rule in view.decision.trace)):
        raise ValueError("Expected the JWT placeholder to override a matching report rule")
    if not any(
        rule.phase == DecisionPhase.SEMANTIC.name.lower()
        and rule.priority > selected.priority
        for rule in view.decision.trace
    ):
        raise ValueError(
            "Expected the JWT placeholder to override "
            "a higher-priority semantic rule"
        )
    return {"jwt_rows": decision_rows(view, include_phase=True)}


def model_values(examples: DetectionExamples):
    js, content = examples.benchmark_entry(
        "weak-secrets", "obfuscated-value-base64"
    )
    project = "project"
    directory = f"{project}/demo"
    path = f"{directory}/{js.file}"
    examples.sample(path, content)

    rows = []
    commands = []
    findings = []
    values = {}
    for label, source, target, expected_hit in (
        ("file", filesystem.FILE_SOURCE, path, False),
        ("directory", filesystem.DIRECTORY_SOURCE, directory, True),
        ("fixture", filesystem.DIRECTORY_SOURCE, project, True),
    ):
        command, views, blocks = examples.capture(source, target)
        commands.append(command)
        if len(views) != 1:
            raise ValueError(f"Expected one finding for {command}")
        view, = views
        concept = next((item for item in view.semantic_analysis.concepts
                        if item.concept_id == ConceptId.KEY_CREDENTIAL and item.origin == "model"), None)
        if concept is None or concept.threshold_hit is not expected_hit or view.disposition != Disposition.REVIEW:
            raise ValueError(f"Unexpected credential threshold or decision for {command}")
        probability, _, met = signal_cells(concept)
        rows.append(f"| `{view.location.locator}` | {probability} | {met} | {decision_cells(view)} |")
        block, = blocks
        values[f"{label}_probability"] = probability
        if label != "fixture":
            findings.append((view, excerpt(block)))
            continue

        if probability != values["directory_probability"]:
            raise ValueError("The fixture example must preserve the displayed key credential probability")
        # The constraint is prepended to the trace, ahead of the winning rule.
        cap, winner = view.decision.trace[:2]
        if (cap.rule_id != "strong_fixture_confidence_cap" or not cap.selected
                or winner.rule_id != "fixture_with_credential"):
            raise ValueError("The project scan must demonstrate the fixture confidence cap")
        values["fixture_finding"] = evidence_excerpt(block, EvidenceSection.MATCHED, EvidenceSection.MODEL_SIGNALS)
        values["fixture_rows"] = "\n".join(
            f"| {step} | {rule.disposition.value.capitalize()} | {rule.confidence:.0%} |"
            for step, rule in (("Fixture with credential evidence", winner), ("Strong fixture confidence cap", cap))
        )

    (first, _), (second, _) = findings
    if (
        first.confidence != second.confidence
        or first.selected_rule_id == second.selected_rule_id
        or first.decision_text == second.decision_text
    ):
        raise ValueError(
            "Expected the scan path to change the winning rule "
            "and reasoning while preserving confidence"
        )

    return {
        **values,
        "model_filename": path,
        "model_source": content.rstrip("\n"),
        "model_commands": "\n".join(commands),
        "model_rows": "\n".join(rows),
        "model_findings": "\n\n".join(block for _, block in findings),
    }


def render(context: Context) -> PageData:
    examples = context.shared.examples
    opaque = examples.opaque
    names = "".join(f'{name} = "{opaque}"\n' if name else f'"{opaque}"\n' for name in ASSIGNMENT_NAMES)
    assignments_sample = examples.scan_file("names.py", names)

    hashes = SAME_VALUE.read_text(encoding="utf-8").rstrip("\n")
    digest = common_value(assignments(hashes))
    assertion = f'self.assertEqual(\n    hashlib.sha1(data).hexdigest(),\n    "{digest}"\n)'
    hash_sample = examples.scan_file("hashes.py", f"{hashes}\n\n{assertion}\n")
    jwt, = examples.jwt.views
    values = {
        "disposition_rows": disposition_rows(),
        **context_values(examples),
        **assignments_sample.fields("names"),
        **assignment_values(examples.catalog, assignments_sample),
        **semantic_catalog_values(examples.catalog),
        "evidence_rows": evidence_rows(),
        "value_length": value_length_example(opaque),
        **credential_evidence_values(examples),
        **model_values(examples),
        "phase_rows": phase_rows(),
        **jwt_decision_values(jwt),
        **hash_sample.fields("hash"),
        **hash_values(hash_sample),
        "assertion_source": assertion,
        "surrounding_context_rows": surrounding_context_rows(),
    }
    result = {f"decisions_{key}": value for key, value in values.items()}
    return PageData(examples.shared_values() | result)
