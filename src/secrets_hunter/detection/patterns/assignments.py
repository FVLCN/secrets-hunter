from dataclasses import dataclass


_IDENTIFIER = r"[a-zA-Z_][a-zA-Z0-9_]*"
_NAME = rf"({_IDENTIFIER})"
_SEARCH_NAME = rf"(?<![a-zA-Z0-9_])[0-9]*+{_NAME}"
_QUOTED_VALUE = r'''["']([^"']+)["']'''


@dataclass(frozen=True)
class AssignmentPattern:
    source: str
    examples: tuple[str, ...]


def assignment_name() -> str:
    """
    Assignment names

    Names begin with an ASCII letter or underscore and may contain
    ASCII letters, digits and underscores. Single and double quotes
    around names are optional.
    """
    return rf'''["']?{_SEARCH_NAME}["']?'''


def _assignment_source(operator: str, value: str) -> str:
    return rf"{assignment_name()}\s*{operator}\s*{value}"


def quoted_assignment() -> AssignmentPattern:
    """
    Quoted assignments

    Recognizes `=`, `==`, `:=`, `=>` and `=:` operators and
    simple type annotations such as `str`, `string` and `&str`.

    Values must be non-empty and enclosed in single quotes,
    double quotes or backticks. Any of these characters
    terminates the captured value, including escaped quotes.
    """
    operator = r'''(?:==|=|:=|=>|=:|:[ \t]*&?[A-Za-z_]\w*[ \t]*=)'''
    value = r'''["'`]([^"'`]+)["'`]'''

    return AssignmentPattern(
        source=_assignment_source(operator, value),
        examples=(
            'token = "abc"',
            '"token" = "abc"',
            "token := 'abc'",
            'token: str = "abc"',
            'const TOKEN: &str = "abc";',
        ),
    )


def colon_assignment() -> AssignmentPattern:
    """
    Colon-separated key-value pairs

    Recognizes a colon followed by a non-empty value enclosed
    in single or double quotes.

    Either quote character terminates the captured value,
    including escaped quotes.
    """
    return AssignmentPattern(
        source=_assignment_source(":", _QUOTED_VALUE),
        examples=(
            '{"token": "abc"}',
            "{'token': 'abc'}",
            'token: "abc"',
            "token: 'abc'",
            'authorization: "Bearer abc"',
        ),
    )


def unquoted_assignment() -> AssignmentPattern:
    """
    Unquoted assignments

    Recognizes `=` and `:` operators. Values extend until
    whitespace, a comma, a closing curly brace or the end
    of the source fragment.

    Quotes have no special meaning within values.
    """
    return AssignmentPattern(
        source=_assignment_source(r"[:=]", r"([^\s,}]+)"),
        examples=(
            'TOKEN=abc',
            'token = abc',
            'token: abc',
            '"token": 123',
            'user=alice,token=abc',
        ),
    )


def tuple_assignment() -> AssignmentPattern:
    """
    Tuples and function calls

    Recognizes a comma-separated name and non-empty quoted
    value following an opening parenthesis.

    Names may contain punctuation but cannot contain whitespace,
    commas, quotes or parentheses. Surrounding single and double
    quotes are optional.

    Values must be enclosed in single or double quotes.
    The closing parenthesis is optional.
    """
    name = r'''["']?([^"',\s()]+)["']?'''

    return AssignmentPattern(
        source=rf"\(\s*{name}\s*,\s*{_QUOTED_VALUE}\s*\)?",
        examples=(
            '(token, "abc")',
            "('api-key', 'abc')",
            'set_value(token, "abc")',
            'config.get("db.password", "abc")',
            'headers.set("Authorization", "Bearer abc")',
        ),
    )


def docker_env_assignment() -> AssignmentPattern:
    """
    Docker ENV statements

    Recognizes `ENV` in any letter case followed by a
    whitespace-separated variable name and value.

    Names begin with an ASCII letter or underscore and may contain
    ASCII letters, digits and underscores. The original case is
    preserved.

    Values may contain spaces and may be enclosed in single
    or double quotes.
    """
    value = r'''["']?([^"'\n]+)["']?'''

    return AssignmentPattern(
        source=rf"(?i:ENV)\s+{_NAME}\s+{value}",
        examples=(
            'ENV TOKEN abc',
            'env api_key "abc"',
            "ENV password 'abc'",
            'ENV LABEL hello world',
            'ENV Authorization "Bearer abc"',
        ),
    )


def preprocessor_assignment() -> AssignmentPattern:
    """
    C/C++ preprocessor definitions

    Recognizes a #define directive followed by a macro name
    and a non-empty, single- or double-quoted value.

    Whitespace between # and define is optional.
    Macro names may contain ASCII letters, digits and
    underscores and cannot begin with a digit.
    """
    return AssignmentPattern(
        source=rf"#[ \t]*define\s+{_NAME}\s+{_QUOTED_VALUE}",
        examples=(
            '#define API_KEY "abc"',
            '#define api_key "abc"',
            '#define apiKey "abc"',
            '#define TOKEN_2 "Bearer abc"',
            '# define PASSWORD "abc"',
        ),
    )


def typed_assignment() -> AssignmentPattern:
    """
    Typed assignments

    Recognizes a name followed by a colon, a type annotation,
    an equals sign and a non-empty quoted value.

    The pattern treats the text between the colon and the first
    equals sign as a type annotation without checking its syntax.

    Values must be enclosed in single or double quotes.
    """
    return AssignmentPattern(
        source=rf"{_SEARCH_NAME}\s*:\s*[^=\n]+\s*=\s*{_QUOTED_VALUE}",
        examples=(
            'token: str = "abc"',
            'token: str | None = "abc"',
            'token: Optional[str] = "abc"',
            'token: typing.Text = "abc"',
            'const TOKEN: &str = "abc";',
        ),
    )


DEFAULT_ASSIGNMENT_PATTERNS = (
    quoted_assignment,
    colon_assignment,
    unquoted_assignment,
    tuple_assignment,
    docker_env_assignment,
    preprocessor_assignment,
    typed_assignment,
)

DEFAULT_ASSIGNMENT_PATTERN_SOURCES = tuple(
    pattern().source
    for pattern in DEFAULT_ASSIGNMENT_PATTERNS
)
