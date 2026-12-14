# Assignment Patterns

Secrets Hunter uses **${assignments_count} assignment patterns**
to associate detected values with names in the same source fragment.

Each table shows what an individual pattern captures. Multiple
patterns can match the same source fragment and suggest different
names for the same value.
Secrets Hunter applies the [Decision Rules](${page_decision_rules_url})
separately to each associated name, then keeps the assessment with
the highest confidence.

The examples use short synthetic values to illustrate assignment
matching. Recognizing an assignment alone does not establish that
its value is a secret.

See [Decisions and Confidence](${page_decisions_and_confidence_url})
for how associated names influence assessment.

${assignments_names}

These naming rules apply to quoted assignments, colon-separated
key-value pairs and unquoted assignments. All three allow optional
whitespace around the operator.

${assignments_sections}
