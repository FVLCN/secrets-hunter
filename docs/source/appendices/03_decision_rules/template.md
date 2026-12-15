# Decision Rules

Secrets Hunter uses **${rules_count} decision rules**. In the JSON report, find the finding’s `decision.rule_id`, then search this page for that ID.

The tables list rules in order of precedence. The first phase with a match wins. Within that phase, the matching rule with the highest priority wins. The fallback applies only when no other rule matches.

The confidence column shows the score each rule assigns before the fixture confidence cap applies. Confidence does not determine which rule wins.

A value is considered assigned when Secrets Hunter associates it with a name. See [Assignment Patterns](${page_assignment_patterns_url}) for supported forms.

> **Direct evidence** comes from explicit matches. Most contexts are established through strong direct evidence or a model prediction meeting the applicable threshold.
>
> Three exceptions apply.
>
> - A terminal `id` token, as in `api_key_id`, prevents credential context even when strong credential evidence is present.
> - Weak direct evidence is sufficient for ordinary identifier context.
> - Public cryptographic artifacts require strong direct evidence.
>
> See [Decisions and Confidence](${page_decisions_and_confidence_url}) for examples.

${rules_sections}

## Fixture confidence cap

After selecting a rule, Secrets Hunter checks a separate constraint. When it applies, the JSON report shows `${rules_constraint}` as the selected rule ID.

| Condition | Decision | Maximum confidence |
|---|---|---:|
| ${rules_condition} | ${rules_cap_decision} | ${rules_cap} |

The cap never raises confidence. Rejected findings keep their original decision and confidence.
