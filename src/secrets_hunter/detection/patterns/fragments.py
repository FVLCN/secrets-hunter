import re


IDENTIFIER_RE = re.compile(
    r"^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)*|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*|[a-z][a-zA-Z0-9]*)$"
)
QUOTED_MIN_LENGTH = 5
QUOTED_STRING_RE = re.compile(
    "|".join(
        rf"{quote}((?:\\.|[^{quote}\\]){{{QUOTED_MIN_LENGTH},}}){quote}"
        for quote in ('"', "'", "`")
    )
)


def compile_chunk_regex(min_token_length: int) -> re.Pattern[str]:
    return re.compile(rf"\S{{{min_token_length},}}")
