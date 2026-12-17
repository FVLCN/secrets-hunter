import re

from collections.abc import Callable

from secrets_hunter.detection.pem import PEM_BEGIN_RE, analyze_pem_header
from secrets_hunter.detection.patterns.fragments import (
    IDENTIFIER_RE,
    QUOTED_STRING_RE,
    compile_chunk_regex,
)
from secrets_hunter.detection.patterns.values import (
    CREDENTIAL_URI_RE,
    VALUE_BOUNDARY_CHARS
)
from secrets_hunter.detection.fragmenter.models import (
    LineFragment, GenericStringFragment, DBConnectionFragment, PEMKeyFragment, SourceFragment
)


class SourceFragmenter:
    """
    Splits source text into candidate values for secret detection.
    """

    def __init__(
        self,
        min_token_length: int,
        is_high_entropy: Callable[[str], bool]
    ) -> None:
        self.min_token_length = min_token_length
        self.max_identifier_len = 40
        self.is_high_entropy = is_high_entropy
        self._chunk_re = compile_chunk_regex(min_token_length)

    @staticmethod
    def _extract_and_blank[_FragmentT: LineFragment](
        line: str,
        pattern: re.Pattern[str],
        fragment_factory: Callable[[str], _FragmentT]
    ) -> tuple[str, list[_FragmentT]]:
        """Match all occurrences of pattern, collect as LineFragments, blank them out."""
        fragments: list[_FragmentT] = []

        for m in pattern.finditer(line):
            fragments.append(fragment_factory(m.group(0)))
            start, end = m.span()
            line = line[:start] + " " * (end - start) + line[end:]

        return line, fragments

    @staticmethod
    def _extract_pem_and_blank(source_fragment: SourceFragment) -> tuple[str, list[PEMKeyFragment]]:
        content = source_fragment.content
        fragments: list[PEMKeyFragment] = []
        header_match = PEM_BEGIN_RE.search(content)

        while header_match is not None:
            pem_analysis = analyze_pem_header(header_match.group(0))

            if pem_analysis is None:
                raise ValueError(f"Unsupported PEM header: {header_match.group(0)!r}")

            expected_footer = pem_analysis.pem_type.footer_marker
            footer_start = content.find(expected_footer, header_match.end())

            if footer_start != -1:
                fragment_end = footer_start + len(expected_footer)
                fragment_content = content[header_match.start():fragment_end]
                body = content[header_match.end():footer_start].strip() or None
                footer = expected_footer
                blank_end = fragment_end
            else:
                fragment_content = header_match.group(0)
                body = None
                footer = None
                blank_end = len(content)

            fragments.append(PEMKeyFragment(
                content=fragment_content,
                body=body,
                footer=footer,
                pem_analysis=pem_analysis
            ))

            content = (
                content[:header_match.start()]
                + " " * (blank_end - header_match.start())
                + content[blank_end:]
            )

            header_match = PEM_BEGIN_RE.search(content)

        return content, fragments

    def _looks_like_identifier(self, s: str) -> bool:
        if not IDENTIFIER_RE.match(s):
            return False

        if len(s) > self.max_identifier_len:
            return False

        return not self.is_high_entropy(s)

    def _split_assignment(self, s: str) -> str | None:
        """If it's key=value or key:value, keep only RHS (value) when it's long enough"""
        for sep in ("=", ":"):
            if sep in s:
                lhs, rhs = s.split(sep, 1)
                lhs = lhs.strip(VALUE_BOUNDARY_CHARS).lstrip("-")
                rhs = rhs.strip(VALUE_BOUNDARY_CHARS).lstrip("=")

                if self._looks_like_identifier(lhs):
                    return rhs if len(rhs) >= self.min_token_length else ""

        return None

    def extract(self, source_fragment: SourceFragment) -> list[LineFragment]:
        fragments: list[LineFragment] = []
        line = source_fragment.content

        if "-----BEGIN " in line:
            line, pem = self._extract_pem_and_blank(source_fragment)
            fragments.extend(pem)

        if "://" in line:
            line, db_conn = self._extract_and_blank(
                line,
                CREDENTIAL_URI_RE,
                DBConnectionFragment
            )
            fragments.extend(db_conn)

        # 1) collect quoted strings and find unquoted chunks between them
        if '"' in line or "'" in line or "`" in line:
            chunks: list[str] = []
            previous_end = 0

            for match in QUOTED_STRING_RE.finditer(line):
                s = match.group(1) or match.group(2) or match.group(3)
                result = self._split_assignment(s)

                if result:
                    fragments.append(GenericStringFragment(result))
                elif result is None:
                    fragments.append(GenericStringFragment(s))

                start, end = match.span()

                if start - previous_end >= self.min_token_length:
                    chunks.extend(
                        self._chunk_re.findall(line, previous_end, start)
                    )

                previous_end = end

            if len(line) - previous_end >= self.min_token_length:
                chunks.extend(self._chunk_re.findall(line, previous_end))
        else:
            chunks = self._chunk_re.findall(line)

        # 2) process unquoted chunks
        for chunk in chunks:
            cleaned = chunk.strip(VALUE_BOUNDARY_CHARS)

            result = self._split_assignment(cleaned)

            if result:
                fragments.append(GenericStringFragment(result))
            elif result is None and len(cleaned) >= self.min_token_length:
                fragments.append(GenericStringFragment(cleaned))

        if len(fragments) < 2:
            return fragments

        seen: set[str] = set()
        unique_strings: list[LineFragment] = []

        for f in fragments:
            if f.content not in seen:
                seen.add(f.content)
                unique_strings.append(f)

        return unique_strings
