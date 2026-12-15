"""Generate the project README and documentation from this checkout."""

import argparse
import re
import sys
import tomllib
from functools import partial
from pathlib import Path
from string import Template
from tempfile import TemporaryDirectory


DOCS = Path(__file__).resolve().parents[1]
ROOT = DOCS.parent
TEMPLATES = DOCS / "templates"
PAGES = DOCS / "pages"
REPORTS = DOCS / "examples" / "reports"
GROUPS = ("guides", "reference", "appendices")
FIXTURE = DOCS / "scripts" / "fixtures" / "same-value" / "config.py"

# Use the scanner and the publisher's image naming from this checkout.
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / ".github" / "scripts")]
from docs.scripts.assignment_patterns import assignment_patterns_values
from docs.scripts.cli_reference import cli_reference_values
from docs.scripts.configuration_reference import configuration_reference_values
from docs.scripts.decision_rules import decision_rules_values
from docs.scripts.decisions_and_confidence import decisions_and_confidence_values
from docs.scripts.detection_examples import detection_examples
from docs.scripts.detection_methods import detection_methods_values
from docs.scripts.installation import installation_values
from docs.scripts.provider_coverage import provider_coverage_values
from docs.scripts.python_api_reference import python_api_reference_values
from docs.scripts.readme_examples import readme_values
from docs.scripts.run_a_scan import walkthrough_values
from docs.scripts.scan_examples import build_scan_args, format_command, option_flag
from docs.scripts.working_with_reports import working_with_reports_values
from secrets_hunter import cli, load_application_runtime
from secrets_hunter.cli.commands import scan
from secrets_hunter.cli.source_adapters import filesystem
from secrets_hunter.detection.semantics.catalog import load_semantic_catalog
from secrets_hunter.reporters.console_reporter import EvidenceSection


def article_templates() -> list[tuple[str, int, str, Path]]:
    articles = []
    positions = set()
    slugs = set()

    for path in TEMPLATES.glob("*.md"):
        if path.name == "README.md":
            continue

        match = re.fullmatch(
            r"([a-z]+)-(\d+)-([a-z0-9]+(?:-[a-z0-9]+)*)",
            path.stem,
        )
        if not match or match[1] not in GROUPS:
            raise ValueError(
                f"Expected <group>-<number>-<slug>.md: {path.name}"
            )

        group, order, slug = match[1], int(match[2]), match[3]

        if (group, order) in positions:
            raise ValueError(
                f"Duplicate position {order} in {group}: {path.name}"
            )
        if slug in slugs or slug == "contents":
            raise ValueError(f"Conflicting output filename: {slug}.md")

        positions.add((group, order))
        slugs.add(slug)
        articles.append((group, order, slug, path))

    return sorted(articles)


def template_values(
    required: set[str], cli_keys: set[str] | None
) -> tuple[dict[str, str], dict[str, str]]:
    with (ROOT / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)["project"]
    entry_point = f"{cli.__name__}:{cli.main.__name__}"
    executable, = (name for name, target in project["scripts"].items() if target == entry_point)
    root_parser = cli.CLI().parser
    version_action, = (action for action in root_parser._actions if isinstance(action, argparse._VersionAction))
    subcommands, = (
        action for action in root_parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    parser = subcommands.choices[scan.NAME]
    actions = {action.dest: action for action in parser._actions}
    source_action = actions["source"]

    command = partial(format_command, executable)
    scan_args = partial(build_scan_args, actions)
    current_args = [scan.NAME]
    documents_default = bool(required & {"command_rows", "walkthrough_current_command", "cli_default_commands"})
    if documents_default and source_action.default != filesystem.DIRECTORY_SOURCE:
        raise ValueError(
            f"The docs describe a directory scan by default. The CLI defaults to {source_action.default!r}."
        )
    values = dict(
        package_name=project["name"],
        docs_url=project["urls"]["Documentation"],
        benchmark=project["urls"]["Benchmark"],
    )
    values.update({
        f"console_{section.name.lower()}": section.value
        for section in EvidenceSection
    })
    values.update(installation_values(project, executable, option_flag(version_action), scan_args))
    values.update(readme_values(required, FIXTURE, actions, current_args, scan_args, command))
    if cli_keys is not None or any(key.startswith("cli_") for key in required):
        values.update(cli_reference_values(
            root_parser, subcommands, actions, command, scan_args,
            required=required, cli_keys=cli_keys,
        ))
    walkthrough = any(key.startswith("walkthrough_") for key in required)
    methods = any(key.startswith("methods_") for key in required)
    decisions = any(key.startswith("decisions_") for key in required)
    if walkthrough or methods or decisions:
        from benchmark.fixtures import load_cases_by_id

        cases = load_cases_by_id()
    else:
        cases = {}

    if walkthrough:
        values.update(walkthrough_values(scan_args, command, current_args, cases))
    if any(key.startswith("configuration_") for key in required):
        values.update(configuration_reference_values(actions, scan_args, command))
    if any(key.startswith("api_") for key in required):
        values.update(python_api_reference_values())
    downloads = {}
    if any(key.startswith("reports_") for key in required):
        report_values, downloads = working_with_reports_values(actions, scan_args, command)
        values.update(report_values)
        values["reports_url"] = f"{values['raw_repository_url']}/{REPORTS.relative_to(ROOT).as_posix()}"
    if any(key.startswith("assignments_") for key in required):
        values.update(assignment_patterns_values())
    coverage = any(key.startswith("coverage_") for key in required)
    rules = any(key.startswith("rules_") for key in required)
    examples_needed = methods or decisions or any(key.startswith("detection_") for key in required)
    if not (coverage or rules or examples_needed):
        return values, downloads

    runtime = load_application_runtime() if examples_needed else None
    catalog = runtime.semantics.catalog if runtime is not None else load_semantic_catalog()
    if coverage:
        values.update(provider_coverage_values(catalog))
    if rules:
        values.update(decision_rules_values(catalog))
    if runtime is not None:
        with detection_examples(scan_args, command, runtime, cases) as examples:
            values.update(examples.shared_values())
            if methods:
                values.update(detection_methods_values(examples))
            if decisions:
                values.update(decisions_and_confidence_values(examples, FIXTURE))
    return values, downloads


class UnknownPreviewPage(ValueError):
    """A requested page is missing from the documentation index."""


def render_outputs(preview: str | None = None) -> dict[Path, str]:
    articles = article_templates()
    if preview is not None:
        choices = ["README", *(slug for _, _, slug, _ in articles), "CONTENTS"]
        if preview not in choices:
            raise UnknownPreviewPage(f"unknown page {preview!r}; choose from {', '.join(choices)}")

    templates = {}
    if preview in (None, "README"):
        templates[ROOT / "README.md"] = Template((TEMPLATES / "README.md").read_text(encoding="utf-8"))

    include_contents = preview in (None, "CONTENTS")
    contents = {group: [] for group in GROUPS}
    for group, order, slug, path in articles:
        if not include_contents and preview != slug:
            continue
        markdown = path.read_text(encoding="utf-8")
        heading = markdown.lstrip().partition("\n")[0]

        if not heading.startswith("# ") or not heading[2:].strip():
            raise ValueError(
                f"{path.name} must begin with a level-one Markdown heading"
            )

        filename = f"{slug}.md"
        if preview != "CONTENTS":
            templates[PAGES / filename] = Template(markdown)
        if include_contents:
            contents[group].append(f"{order}. [{heading[2:].strip()}]({filename})\n")

    if include_contents:
        sections = [
            f"## {group.capitalize()}\n\n" + "".join(links)
            for group, links in contents.items()
            if links
        ]
        templates[PAGES / "CONTENTS.md"] = Template("\n".join(sections))

    keys_by_page = {
        path: set(template.get_identifiers())
        for path, template in templates.items()
    }
    required = set().union(*keys_by_page.values())
    cli_page = PAGES / "cli-reference.md"
    cli_keys = keys_by_page.get(cli_page)
    if preview is None and cli_keys is None:
        raise ValueError(f"Missing CLI Reference template for {cli_page.name}")
    values = {}
    outputs = {}
    if required or cli_keys is not None:
        values, downloads = template_values(required, cli_keys)
        if preview is None:
            outputs.update({REPORTS / name: text for name, text in downloads.items()})
        for _, _, slug, _ in articles:
            values[f"page_{slug.replace('-', '_')}_url"] = f"{values['docs_url'].rstrip('/')}/{slug}/"
    for path, template in templates.items():
        try:
            outputs[path] = template.substitute(values)
        except (KeyError, ValueError) as error:
            raise ValueError(f"{path.name}: {error}") from error
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preview", nargs="?", const="README", metavar="PAGE",
                      help="print the root README, an article slug, or CONTENTS")
    mode.add_argument("--check", action="store_true", help="check generated files without writing")
    args = parser.parse_args()
    try:
        outputs = render_outputs(args.preview)
        if args.preview is not None:
            sys.stdout.write(next(iter(outputs.values())))
            return 0

        changed = {path: text for path, text in outputs.items()
                   if not path.exists() or path.read_bytes() != text.encode("utf-8")}
        obsolete = sorted(set(PAGES.glob("*.md")) - outputs.keys())
        if args.check:
            for path in [*changed, *obsolete]:
                print(f"Out of date: {path.relative_to(ROOT)}", file=sys.stderr)
            return int(bool(changed or obsolete))

        with TemporaryDirectory(dir=DOCS) as workdir:
            for path, text in changed.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                staged = Path(workdir) / path.name
                staged.write_bytes(text.encode("utf-8"))
                staged.replace(path)
        for path in obsolete:
            path.unlink()
    except UnknownPreviewPage as error:
        parser.error(str(error))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not generate documentation: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
