import re
import string

from dataclasses import dataclass
from functools import cached_property

from secrets_hunter.detection.entropy_metrics import max_possible_entropy


@dataclass(frozen=True)
class Alphabet:
    name: str
    characters: str
    case_sensitive: bool = True
    max_padding: int = 0

    @cached_property
    def pattern(self) -> re.Pattern[str]:
        characters = self.characters
        if not self.case_sensitive:
            characters = "".join(dict.fromkeys(characters + characters.upper()))
        padding = rf"={{0,{self.max_padding}}}" if self.max_padding else ""
        return re.compile(rf"^[{re.escape(characters)}]+{padding}$")

    @cached_property
    def max_entropy(self) -> float:
        return max_possible_entropy(self.characters)

    def normalize(self, value: str) -> str:
        if not self.case_sensitive:
            value = value.lower()
        if self.max_padding:
            value = value.rstrip("=")
        return value


HEX = Alphabet("Hexadecimal", "0123456789abcdef", case_sensitive=False)
BASE64_CHARACTERS = string.ascii_uppercase + string.ascii_lowercase + string.digits
BASE64 = Alphabet("Base64", BASE64_CHARACTERS + "+/", max_padding=2)
BASE64URL = Alphabet("Base64URL", BASE64_CHARACTERS + "-_", max_padding=2)


VALUE_BOUNDARY_CHARS = '.,;:()[]{}<>"\'`'

MIN_CHARACTER_RUN = 10
REPEATED_CHARACTER_RE = re.compile(
    rf"(.)\1{{{MIN_CHARACTER_RUN - 1}}}",
    re.DOTALL,
)

JWT_JSON_PREFIX = "eyJ"
JWT_SEGMENT_PATTERN = rf"[{re.escape(BASE64URL.characters)}]*"
JWT_TOKEN_BODY_PATTERN = (
    rf"{re.escape(JWT_JSON_PREFIX)}{JWT_SEGMENT_PATTERN}\."
    rf"{re.escape(JWT_JSON_PREFIX)}{JWT_SEGMENT_PATTERN}\."
    rf"{JWT_SEGMENT_PATTERN}"
)
JWT_TOKEN_PATTERN = rf"\b{JWT_TOKEN_BODY_PATTERN}\b"
JWT_TOKEN_RE = re.compile(JWT_TOKEN_PATTERN)
JWT_TOKEN_VALUE_RE = re.compile(rf"^{JWT_TOKEN_BODY_PATTERN}$")

UUID_VALUE_RE = re.compile(
    r"^[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)

DB_SCHEMES = (
    "postgresql",
    "postgres",
    "mysql",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
    "amqp",
    "amqps",
)
JDBC_PREFIX = "jdbc:"
JDBC_DRIVER_CHARACTERS = string.ascii_lowercase
DB_SCHEME_PATTERN = "|".join((
    *map(re.escape, DB_SCHEMES),
    rf"{re.escape(JDBC_PREFIX)}[{re.escape(JDBC_DRIVER_CHARACTERS)}]+",
))
DB_USER_PATTERN = r"[^:/@]+"
DB_PASSWORD_PATTERN = r"[^@/\s]+"
DB_HOST_PATTERN = r"""[^\s'"`]+"""

CREDENTIAL_URI_RE = re.compile(
    rf"(?:{DB_SCHEME_PATTERN})://"
    rf"{DB_USER_PATTERN}:{DB_PASSWORD_PATTERN}@"
    rf"{DB_HOST_PATTERN}"
)
DB_PASSWORD_IN_URI_RE = re.compile(rf"://{DB_USER_PATTERN}:({DB_PASSWORD_PATTERN})@")
DB_PLACEHOLDER_RE = re.compile(
    r"%[A-Za-z]|\$\{[^}]+}|\$\([A-Za-z_][A-Za-z0-9_]*\)|\{[^}]+}|<[^<>]+>"
)
DB_EXAMPLE_URI_RE = re.compile(
    r"[a-z][a-z0-9+.-]*(?::[a-z][a-z0-9+.-]*)?://"
    r"(?:user|username):(?:pass|password)@"
    r"[^/@\s'\"`?#]+(?:[/?#][^\s'\"`]*)?",
    re.IGNORECASE,
)
POSTGRES_LOCAL_DEFAULT_URI_RE = re.compile(
    r"(?i:postgres(?:ql)?)://postgres:(?:postgres|dev)@"
    r"(?:(?i:localhost|postgres)|"
    r"127(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|\[::1\])"
    r"(?::[0-9]+)?(?:[/?#][^\s]*)?"
)
HEX_VALUE_RE = HEX.pattern
BASE64_STANDARD_VALUE_RE = BASE64.pattern
BASE64URL_VALUE_RE = BASE64URL.pattern
BASE64URL_UNPADDED_RE = re.compile(r"[A-Za-z0-9_-]+")
BASE64_WITH_WHITESPACE_BYTES_RE = re.compile(rb"[A-Za-z0-9+/=\s]+")
WHITESPACE_BYTES_RE = re.compile(rb"\s+")
ABBREVIATED_JWT_REFERENCE_PATTERN = (
    r"(?<![A-Za-z0-9_.-]){value}"
    r"\.\.\.(?![A-Za-z0-9_.-])"
)
