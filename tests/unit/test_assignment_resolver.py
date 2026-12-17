import re
import unittest
from typing import NamedTuple

from secrets_hunter.detection.assignment_resolver import AssignmentResolver
from secrets_hunter.detection.patterns.assignments import DEFAULT_ASSIGNMENT_PATTERN_SOURCES


HEX_VALUE = "391581e7341a653184e82926cdf6de61"
POSTHOG_TOKEN = "phc_raG2H9V246hkNZk6K89DZGG98qQyPrKKlicifGlpOXA"


class Case(NamedTuple):
    name: str
    source: str
    expected_names: tuple[str, ...]
    candidate: str = HEX_VALUE
    known_failure: bool = False


CASES = (
    Case("python_plain", f'revision = "{HEX_VALUE}"', ("revision",)),
    Case("python_simple_type", f'revision: str = "{HEX_VALUE}"', ("revision",)),
    Case(
        "python_union_type", f'revision: str | None = "{HEX_VALUE}"',
        ("revision",), known_failure=True,
    ),
    Case("python_variable_named_str", f'str = "{HEX_VALUE}"', ("str",)),
    Case(
        "python_single_arg_call", f'set_password("{HEX_VALUE}")',
        ("set_password",), known_failure=True,
    ),
    Case("python_key_value_call", f'set_value(password, "{HEX_VALUE}")', ("password",)),
    Case(
        "python_call_after_assignment", f'label = "ready"; print("{HEX_VALUE}")',
        ("print",), known_failure=True,
    ),
    Case(
        "python_list_after_assignment", f'label = "ready"; ["{HEX_VALUE}"]',
        (), known_failure=True,
    ),

    Case(
        "rust_posthog", f'const POSTHOG_API_TOKEN: &str = "{POSTHOG_TOKEN}";',
        ("POSTHOG_API_TOKEN",), candidate=POSTHOG_TOKEN,
    ),
    Case(
        "rust_static_lifetime", f'''const REVISION: &'static str = "{HEX_VALUE}";''',
        ("REVISION",), known_failure=True,
    ),
    Case(
        "rust_qualified_call", f'auth::set_password("{HEX_VALUE}");',
        ("set_password",), known_failure=True,
    ),
    Case("rust_log_macro", f'tracing::info!("{HEX_VALUE}");', (), known_failure=True),

    Case("go_short_declaration", f'revision := "{HEX_VALUE}"', ("revision",)),
    Case("go_typed_var", f'var revision string = "{HEX_VALUE}"', ("revision",), known_failure=True),
    Case("go_qualified_call", f'fmt.Println("{HEX_VALUE}")', ("Println",), known_failure=True),
    Case("go_slice_literal", f'return []string{{"{HEX_VALUE}"}}', ()),

    Case("js_const", f'const revision = "{HEX_VALUE}";', ("revision",)),
    Case(
        "js_call_after_assignment", f'const label = "ready"; console.log("{HEX_VALUE}");',
        ("log",), known_failure=True,
    ),
    Case("js_key_value_call", f'store.set("revision", "{HEX_VALUE}");', ("revision",)),
    Case("js_array_literal", f'["{HEX_VALUE}"];', ()),

    Case("ts_typed_const", f'const revision: string = "{HEX_VALUE}";', ("revision",)),
    Case("ts_method_call", f'client.setToken("{HEX_VALUE}");', ("setToken",), known_failure=True),
    Case("ts_type_alias", f'type Revision = "{HEX_VALUE}";', (), known_failure=True),

    Case("php_variable", f'$revision = "{HEX_VALUE}";', ("revision",)),
    Case("php_define_value", f'define("AUTH_TOKEN", "{HEX_VALUE}");', ("AUTH_TOKEN",)),
    Case(
        "php_single_arg_call", f'set_password("{HEX_VALUE}");',
        ("set_password",), known_failure=True,
    ),
    Case("php_define_key", f'define("{HEX_VALUE}", "other");', ()),
    Case("php_echo", f'echo "{HEX_VALUE}";', ()),
)


class TestAssignmentResolver(unittest.TestCase):
    def setUp(self):
        self.resolver = AssignmentResolver(map(re.compile, DEFAULT_ASSIGNMENT_PATTERN_SOURCES))


def _make_test(case):
    def test(self):
        context = self.resolver.build(case.source)
        actual = context.associated_names_for(
            match=case.candidate,
            candidate_context=case.source,
        )
        self.assertEqual(actual, case.expected_names, msg=case.source)

    if case.known_failure:
        return unittest.expectedFailure(test)
    return test


for case in CASES:
    setattr(TestAssignmentResolver, f"test_{case.name}", _make_test(case))
