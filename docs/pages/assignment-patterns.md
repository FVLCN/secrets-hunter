# Assignment Patterns

Secrets Hunter uses **7 assignment patterns**
to associate detected values with names in the same source fragment.

Each table shows what an individual pattern captures. Multiple
patterns can match the same source fragment and suggest different
names for the same value.
Secrets Hunter applies the [Decision Rules](https://docs.fvlcn.dev/secrets-hunter/decision-rules/)
separately to each associated name, then keeps the assessment with
the highest confidence.

The examples use short synthetic values to illustrate assignment
matching. Recognizing an assignment alone does not establish that
its value is a secret.

See [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/)
for how associated names influence assessment.

## Assignment names

Names begin with an ASCII letter or underscore and may contain
ASCII letters, digits and underscores. Single and double quotes
around names are optional.

These naming rules apply to quoted assignments, colon-separated
key-value pairs and unquoted assignments. All three allow optional
whitespace around the operator.

## Quoted assignments

Recognizes `=`, `==`, `:=`, `=>` and `=:` operators and
simple type annotations such as `str`, `string` and `&str`.

Values must be non-empty and enclosed in single quotes,
double quotes or backticks. Any of these characters
terminates the captured value, including escaped quotes.

| Source | Captured name | Captured value |
|---|---|---|
| ` token = "abc" ` | ` token ` | ` abc ` |
| ` "token" = "abc" ` | ` token ` | ` abc ` |
| ` token := 'abc' ` | ` token ` | ` abc ` |
| ` token: str = "abc" ` | ` token ` | ` abc ` |
| ` const TOKEN: &str = "abc"; ` | ` TOKEN ` | ` abc ` |

## Colon-separated key-value pairs

Recognizes a colon followed by a non-empty value enclosed
in single or double quotes.

Either quote character terminates the captured value,
including escaped quotes.

| Source | Captured name | Captured value |
|---|---|---|
| ` {"token": "abc"} ` | ` token ` | ` abc ` |
| ` {'token': 'abc'} ` | ` token ` | ` abc ` |
| ` token: "abc" ` | ` token ` | ` abc ` |
| ` token: 'abc' ` | ` token ` | ` abc ` |
| ` authorization: "Bearer abc" ` | ` authorization ` | ` Bearer abc ` |

## Unquoted assignments

Recognizes `=` and `:` operators. Values extend until
whitespace, a comma, a closing curly brace or the end
of the source fragment.

Quotes have no special meaning within values.

| Source | Captured name | Captured value |
|---|---|---|
| ` TOKEN=abc ` | ` TOKEN ` | ` abc ` |
| ` token = abc ` | ` token ` | ` abc ` |
| ` token: abc ` | ` token ` | ` abc ` |
| ` "token": 123 ` | ` token ` | ` 123 ` |
| ` user=alice,token=abc ` | ` user ` | ` alice ` |
| ` user=alice,token=abc ` | ` token ` | ` abc ` |

## Tuples and function calls

Recognizes a comma-separated name and non-empty quoted
value following an opening parenthesis.

Names may contain punctuation but cannot contain whitespace,
commas, quotes or parentheses. Surrounding single and double
quotes are optional.

Values must be enclosed in single or double quotes.
The closing parenthesis is optional.

| Source | Captured name | Captured value |
|---|---|---|
| ` (token, "abc") ` | ` token ` | ` abc ` |
| ` ('api-key', 'abc') ` | ` api-key ` | ` abc ` |
| ` set_value(token, "abc") ` | ` token ` | ` abc ` |
| ` config.get("db.password", "abc") ` | ` db.password ` | ` abc ` |
| ` headers.set("Authorization", "Bearer abc") ` | ` Authorization ` | ` Bearer abc ` |

## Docker ENV statements

Recognizes `ENV` in any letter case followed by a
whitespace-separated variable name and value.

Names begin with an ASCII letter or underscore and may contain
ASCII letters, digits and underscores. The original case is
preserved.

Values may contain spaces and may be enclosed in single
or double quotes.

| Source | Captured name | Captured value |
|---|---|---|
| ` ENV TOKEN abc ` | ` TOKEN ` | ` abc ` |
| ` env api_key "abc" ` | ` api_key ` | ` abc ` |
| ` ENV password 'abc' ` | ` password ` | ` abc ` |
| ` ENV LABEL hello world ` | ` LABEL ` | ` hello world ` |
| ` ENV Authorization "Bearer abc" ` | ` Authorization ` | ` Bearer abc ` |

## C/C++ preprocessor definitions

Recognizes a #define directive followed by a macro name
and a non-empty, single- or double-quoted value.

Whitespace between # and define is optional.
Macro names may contain ASCII letters, digits and
underscores and cannot begin with a digit.

| Source | Captured name | Captured value |
|---|---|---|
| ` #define API_KEY "abc" ` | ` API_KEY ` | ` abc ` |
| ` #define api_key "abc" ` | ` api_key ` | ` abc ` |
| ` #define apiKey "abc" ` | ` apiKey ` | ` abc ` |
| ` #define TOKEN_2 "Bearer abc" ` | ` TOKEN_2 ` | ` Bearer abc ` |
| ` # define PASSWORD "abc" ` | ` PASSWORD ` | ` abc ` |

## Typed assignments

Recognizes a name followed by a colon, a type annotation,
an equals sign and a non-empty quoted value.

The pattern treats the text between the colon and the first
equals sign as a type annotation without checking its syntax.

Values must be enclosed in single or double quotes.

| Source | Captured name | Captured value |
|---|---|---|
| ` token: str = "abc" ` | ` token ` | ` abc ` |
| ` token: str \| None = "abc" ` | ` token ` | ` abc ` |
| ` token: Optional[str] = "abc" ` | ` token ` | ` abc ` |
| ` token: typing.Text = "abc" ` | ` token ` | ` abc ` |
| ` const TOKEN: &str = "abc"; ` | ` TOKEN ` | ` abc ` |
