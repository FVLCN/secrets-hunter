# Decision Rules

Secrets Hunter uses **31 decision rules**. In the JSON report, find the finding’s `decision.rule_id`, then search this page for that ID.

The tables list rules in order of precedence. The first phase with a match wins. Within that phase, the matching rule with the highest priority wins. The fallback applies only when no other rule matches.

The confidence column shows the score each rule assigns before the fixture confidence cap applies. Confidence does not determine which rule wins.

A value is considered assigned when Secrets Hunter associates it with a name. See [Assignment Patterns](https://docs.fvlcn.dev/secrets-hunter/assignment-patterns/) for supported forms.

> **Direct evidence** comes from explicit matches. Most contexts are established through strong direct evidence or a model prediction meeting the applicable threshold.
>
> Three exceptions apply.
>
> - A terminal `id` token, as in `api_key_id`, prevents credential context even when strong credential evidence is present.
> - Weak direct evidence is sufficient for ordinary identifier context.
> - Public cryptographic artifacts require strong direct evidence.
>
> See [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/) for examples.

## Structural

| Priority | Rule | Decision | Confidence | Condition |
|---:|---|---|---:|---|
| 200 | `exact_value_rejection` | Reject | 2% | Strong direct evidence in the name or value identifies a placeholder. The rule also matches malformed PEM blocks, public cryptographic material and recognized non-secret structures such as Git commit references. |
| 175 | `known_provider_identifier` | Reject | 2% | The value matches a provider pattern for a non-secret identifier. |
| 150 | `known_public_secret` | Reject | 10% | The value matches a provider pattern for a public credential. |

## Known pattern

| Priority | Rule | Decision | Confidence | Condition |
|---:|---|---|---:|---|
| 300 | `known_pattern_with_fixture` | Report | 75% | A known pattern matches in fixture context. |
| 200 | `known_pattern_strong_context` | Report | 99% | A known pattern matches with strong direct credential evidence, target context and no conflicting artifact or identifier context. |
| 100 | `known_pattern_match` | Report | 95% | A known pattern matches without strong secret context. |

## Semantic

| Priority | Rule | Decision | Confidence | Condition |
|---:|---|---|---:|---|
| 2520 | `weak_name_credential_with_target` | Review | 75% | A high-entropy value is assigned to a name with strong direct target evidence but only weak credential evidence. The name contains no ordinary words or `public` token and does not end with an `id` token. There is no strong direct evidence of an artifact, identifier or placeholder. |
| 2515 | `weak_name_credential_with_hash_shape` | Review | 45% | A high-entropy value looks like a hash and is assigned to a name with only weak credential evidence. The name contains no ordinary words or `public` token and does not end with an `id` token. There is no strong direct evidence of an artifact, identifier or placeholder. |
| 2510 | `value_rejection_classification` | Reject | 5% | Placeholder context is active without strong direct credential evidence. |
| 2505 | `public_credential_name` | Reject | 10% | The name contains a `public` token and does not end with an `id` token. Strong direct credential evidence is present. |
| 2490 | `fixture_with_credential` | Review | 30% | Fixture and credential contexts are present. |
| 2470 | `fixture_context` | Reject | 5% | Fixture context is present without credential or target context. The value has no recorded rejection reason. |
| 2450 | `context_reject_with_credential` | Review | 30% | Credential context conflicts with artifact or identifier context. |
| 2400 | `credential_with_hash_shape` | Report | 85% | The value looks like a hash or is a high-entropy hexadecimal string. Strong direct credential evidence is present without fixture, artifact or identifier context. |
| 2300 | `artifact_classification` | Reject | 5% | Artifact context is present without credential context. |
| 2200 | `value_rejection` | Reject | 2% | The value has a recorded rejection reason and lacks strong secret context. This excludes placeholders, malformed PEM blocks, recognized non-secret structures and public cryptographic material. |
| 2100 | `english_text_value` | Reject | 5% | The scanner classifies the value as English text and finds no strong direct credential evidence. |
| 2000 | `unassigned_high_entropy_with_secret_classification` | Review | 30% | An unassigned high-entropy value has credential or target context. |
| 1990 | `unassigned_high_entropy` | Reject | 5% | An unassigned high-entropy value has neither credential nor target context. |
| 1900 | `strong_secret_context` | Report | 95% | Strong direct credential evidence and target context are present without conflicting artifact or identifier context. |
| 1790 | `context_reject_with_target` | Review | 20% | The model infers identifier context without strong direct identifier evidence. Target context is present without credential context. |
| 1780 | `context_reject` | Reject | 5% | Identifier context is present without credential context. Either strong direct identifier evidence is present or target context is absent. |
| 1750 | `fixture_with_target` | Review | 20% | Fixture and target contexts are present without credential context. |
| 1600 | `neutral_high_entropy_identifier` | Review | 25% | A high-entropy value has ordinary identifier context without strong direct credential evidence. |
| 1500 | `unknown_high_entropy_identifier` | Review | 55% | A high-entropy value has the `Unrecognized tokens in name` fact and no credential or target context. |
| 1450 | `high_entropy_short_assignment` | Review | 40% | A high-entropy value is assigned to a name with one or two characters. There is no strong direct identifier evidence and no credential or target context. |
| 1400 | `high_entropy_assigned` | Review | 45% | An assigned high-entropy value has neither credential nor target context. |
| 1300 | `inferred_credential` | Review | 55% | Credential context is inferred without strong direct credential evidence. |
| 1200 | `credential_with_entropy` | Report | 75% | A high-entropy value has strong direct credential evidence. |
| 1100 | `target_only` | Review | 30% | Target context is present without credential context. |

## Fallback

| Priority | Rule | Decision | Confidence | Condition |
|---:|---|---|---:|---|
| 0 | `default` | Reject | 10% | No other decision rule matched. |

## Fixture confidence cap

After selecting a rule, Secrets Hunter checks a separate constraint. When it applies, the JSON report shows `strong_fixture_confidence_cap` as the selected rule ID.

| Condition | Decision | Maximum confidence |
|---|---|---:|
| Strong direct fixture evidence is present. The original decision is either Report at any confidence or Review above the cap. | Review | 25% |

The cap never raises confidence. Rejected findings keep their original decision and confidence.
