"""Generate the project README and documentation from this checkout."""

import argparse
import re
import shlex
import sys
import tomllib
from pathlib import Path
from string import Template
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


DOCS = Path(__file__).resolve().parents[1]
ROOT = DOCS.parent
TEMPLATES = DOCS / "templates"
PAGES = DOCS / "pages"
FIXTURE = DOCS / "scripts" / "fixtures" / "same-value" / "config.py"

# Use the scanner and the publisher's image naming from this checkout.
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / ".github" / "scripts")]
from docker_tags import image_reference
from docs.scripts.readme_examples import verify_ci_exit, verify_export, verify_reveal
from docs.scripts.run_a_scan import walkthrough_values
from docs.scripts.scan_examples import readme_source_examples
from docs.scripts.scan_output import run_scan
from secrets_hunter import cli
from secrets_hunter.cli.commands import scan
from secrets_hunter.cli.options import REPORT_FILE_EXTENSIONS
from secrets_hunter.cli.source_adapters import filesystem


def option_flag(action: argparse.Action) -> str:
    return next((flag for flag in action.option_strings if flag.startswith("--")), action.option_strings[0])


def article_templates() -> list[tuple[int, str, Path]]:
    articles = []
    orders = set()
    slugs = set()
    for path in TEMPLATES.glob("*.md"):
        if path.name == "README.md":
            continue
        match = re.fullmatch(r"(\d+)-([a-z0-9]+(?:-[a-z0-9]+)*)", path.stem)
        if not match:
            raise ValueError(f"Expected a numbered article such as 01-installation.md: {path.name}")
        order, slug = int(match[1]), match[2]
        if order in orders:
            raise ValueError(f"Duplicate article number {order}: {path.name}")
        if slug in slugs or slug == "contents":
            raise ValueError(f"Conflicting output filename: {slug}.md")
        orders.add(order)
        slugs.add(slug)
        articles.append((order, slug, path))
    return sorted(articles)


def installation_values(project, executable: str, version_flag: str, scan_args) -> dict[str, str]:
    requirement = project["requires-python"]
    minimum = re.fullmatch(r">=\s*(\d+(?:\.\d+)*)", requirement)
    repository = project["urls"]["Repository"].rstrip("/").removesuffix(".git")
    repository_path = urlsplit(repository).path.strip("/")
    python = "python"
    venv_dir = ".venv"
    image = image_reference(repository_path)
    docker_run = ["docker", "run", "--rm"]
    docker_scan_target = "/scan"
    docker_scan = shlex.join([image, *scan_args(filesystem.DIRECTORY_SOURCE, target=docker_scan_target)])
    return dict(
        python_requirement=f"{minimum[1]} or newer" if minimum else requirement,
        install_command=shlex.join(["pip", "install", project["name"]]),
        upgrade_command=shlex.join(["pip", "install", "--upgrade", project["name"]]),
        clone_command=shlex.join(["git", "clone", f"{repository}.git"]),
        checkout_command=shlex.join(["cd", Path(repository_path).name]),
        create_venv_command=shlex.join([python, "-m", "venv", venv_dir]),
        activate_venv_command=shlex.join(["source", f"{venv_dir}/bin/activate"]),
        activate_venv_powershell_command=rf".\{venv_dir}\Scripts\Activate.ps1",
        editable_install_command=shlex.join([python, "-m", "pip", "install", "-e", "."]),
        version_command=shlex.join([executable, version_flag]),
        docker_pull_command=shlex.join(["docker", "pull", image]),
        docker_version_command=shlex.join([*docker_run, image, version_flag]),
        docker_scan_target=docker_scan_target,
        docker_scan_command=f'{shlex.join(docker_run)} -v "$PWD:{docker_scan_target}:ro" {docker_scan}',
    )


def command_rows(sample, masked_findings, actions, current_args, scan_args, command) -> str:
    examples = [("Scan the current directory", current_args)]
    source_examples = readme_source_examples(sample.name)
    for source in actions["source"].choices:
        if source not in source_examples:
            raise ValueError(f"Missing README example for scan source {source!r}")
        task, options = source_examples[source]
        examples.append((task, scan_args(source, **options)))

    reveal_args = [*current_args, option_flag(actions["reveal_findings"])]
    matches = verify_reveal(sample, reveal_args, masked_findings)
    examples.append(("Reveal matched values", reveal_args))

    for dest, extension in REPORT_FILE_EXTENSIONS.items():
        filename = f"results.{extension}"
        args = [*current_args, option_flag(actions[dest]), filename]
        verify_export(sample, args, filename, matches)
        examples.append((f"Save a {extension.upper()} report", args))

    threshold = 75
    ci_args = [*current_args, option_flag(actions["min_confidence"]), str(threshold),
               option_flag(actions["fail_on_findings"])]
    verify_ci_exit(sample, ci_args, threshold)
    examples.append((f"Fail CI on non-rejected findings with confidence of {threshold} or higher", ci_args))
    return "\n".join(f"| {task} | `{command(args)}` |" for task, args in examples)


def template_values(required: set[str]) -> dict[str, str]:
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

    def command(args: list[str]) -> str:
        return shlex.join([executable, *args])

    def scan_args(source: str, **options: str) -> list[str]:
        args = [scan.NAME, option_flag(source_action), source]
        for dest, value in options.items():
            args.extend([option_flag(actions[dest]), value])
        return args

    current_args = [scan.NAME]
    documents_default = bool(required & {"command_rows", "walkthrough_current_command"})
    if documents_default and source_action.default != filesystem.DIRECTORY_SOURCE:
        raise ValueError(
            f"The docs describe a directory scan by default. The CLI defaults to {source_action.default!r}."
        )
    demo_args = scan_args(filesystem.FILE_SOURCE, target=FIXTURE.name)
    values = dict(
        package_name=project["name"],
        filename=FIXTURE.name,
        demo_command=command(demo_args),
        docs_url=project["urls"]["Documentation"],
        benchmark=project["urls"]["Benchmark"],
    )
    values.update(installation_values(project, executable, option_flag(version_action), scan_args))
    if required.intersection({"demo_source", "demo_findings", "command_rows"}):
        source = FIXTURE.read_text(encoding="utf-8")
        values["demo_source"] = source.rstrip("\n")
        if required.intersection({"demo_findings", "command_rows"}):
            with TemporaryDirectory() as workdir:
                sample = Path(workdir) / FIXTURE.name
                sample.write_text(source, encoding="utf-8")
                masked = run_scan(sample.parent, demo_args)
                values["demo_findings"] = "".join(masked)
                if "command_rows" in required:
                    values["command_rows"] = command_rows(sample, masked, actions,
                                                          current_args, scan_args, command)
    if any(key.startswith("walkthrough_") for key in required):
        values.update(walkthrough_values(scan_args, command, current_args))
    return values


class UnknownPreviewPage(ValueError):
    """A requested page is missing from the documentation index."""


def render_outputs(preview: str | None = None) -> dict[Path, str]:
    articles = article_templates()
    templates = {ROOT / "README.md": Template((TEMPLATES / "README.md").read_text(encoding="utf-8"))}
    contents = []
    for order, slug, path in articles:
        markdown = path.read_text(encoding="utf-8")
        heading = markdown.lstrip().partition("\n")[0]
        if not heading.startswith("# ") or not heading[2:].strip():
            raise ValueError(f"{path.name} must begin with a level-one Markdown heading")
        filename = f"{slug}.md"
        templates[PAGES / filename] = Template(markdown)
        contents.append(f"{order}. [{heading[2:].strip()}]({filename})\n")
    templates[PAGES / "CONTENTS.md"] = Template("".join(contents))
    if preview is not None:
        choices = [path.stem for path in templates]
        if preview not in choices:
            raise UnknownPreviewPage(f"unknown page {preview!r}; choose from {', '.join(choices)}")
        templates = {p: t for p, t in templates.items() if p.stem == preview}

    required = {
        key
        for template in templates.values()
        for key in template.get_identifiers()
    }
    values = {}
    if required:
        values = template_values(required)
        for _, slug, _ in articles:
            values[f"page_{slug.replace('-', '_')}_url"] = f"{values['docs_url'].rstrip('/')}/{slug}/"
    outputs = {}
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

        PAGES.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=DOCS) as workdir:
            for path, text in changed.items():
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
