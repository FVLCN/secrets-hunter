import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

from docs.shared.cli import Cli
from docs.shared.page import Context, PageData
from docs.shared.samples import DETECTION_CONFIG, LOCAL, TEAM, VENDOR_FILE
from docs.shared.scan_examples import EXAMPLE_DIRECTORY, option_flag
from docs.shared.scan_output import run_export, run_scan, run_scan_command
from secrets_hunter.cli.commands import scan, showconfig
from secrets_hunter.cli.options import CONFIG_SUFFIX
from secrets_hunter.cli.source_adapters import filesystem
from secrets_hunter.config import load_runtime_config
from secrets_hunter.config.loader import SUPPORTED_USER_CONFIG_KEYS
from secrets_hunter.models import ScanStatus
from secrets_hunter.scanning.path_filter import PathFilter


OVERLAYS = ((), (TEAM,), (TEAM, LOCAL))
SAMPLE_FILES = (
    "config.env", "CHANGELOG.md", "dependencies.lock", "build/config.env",
    "generated.json", "bundle.js.MAP", VENDOR_FILE.as_posix(), "build/generated.json",
)


def settings_rows() -> str:
    descriptions = {"files": "filenames", "extensions": "file extensions", "dirs": "directory names"}
    sections = showconfig.SECTIONS
    supported = {"ignore"} | {f"remove_{section}" for section in sections}
    if supported != SUPPORTED_USER_CONFIG_KEYS or set(sections) != {f"ignore_{key}" for key in descriptions}:
        raise ValueError("Update Configuration Reference for the supported ignore settings")
    keys = [section.removeprefix("ignore_") for section in sections]
    rows = [f"| `ignore.{key}` | Add {descriptions[key]} to the ignore list. |" for key in keys]
    rows.extend(f"| `remove_ignore_{key}` | Remove {descriptions[key]} from the ignore list. |" for key in keys)
    return "\n".join(rows)


def matching_rows(team_source: str) -> str:
    ignore = tomllib.loads(team_source)["ignore"]
    examples = (
        ("files", "src/generated.json", "src/Generated.json"),
        ("extensions", "src/bundle.js.MAP", "src/bundle.map.js"),
        ("dirs", "src/vendor/config.js", "src/vendor-old/config.js"),
    )
    rows = []
    for key, match, other in examples:
        entry, = ignore[key]
        # Isolate the setting so another rule cannot account for a match.
        settings = {section: set() for section in showconfig.SECTIONS}
        settings[f"ignore_{key}"].add(entry)
        rules = PathFilter(**settings)
        if not rules.is_ignored_path(Path(match)) or rules.is_ignored_path(Path(other)):
            raise ValueError(f"Update the matching example for ignore.{key}")
        rows.append(f"| `{key}` | `{entry}` | `{match}` | `{other}` |")
    return "\n".join(rows)


def extension_rows() -> str:
    rows = []
    for name in ("config.json", "bundle.min.js", "archive.tar.gz", ".env.local", ".env"):
        suffix = Path(name).suffix
        extension = f"`{suffix}`" if suffix else "None"
        rows.append(f"| `{name}` | {extension} |")
    return "\n".join(rows)


def error_rows(directory: Path, flag: str, defaults: str) -> str:
    rows = []
    examples = (
        ("Missing configuration file", "missing.toml", None),
        ("Incorrect file extension", "settings.json", "{}"),
        ("Invalid TOML", "invalid.toml", "[ignore]\nfiles = ["),
        ("Unsupported top-level setting", "patterns.toml", "secret_patterns = []"),
        ("Non-string list entry under `[ignore]`", "entry.toml", "[ignore]\ndirs = [123]"),
        ("Unknown setting under `[ignore]`", "unknown.toml", '[ignore]\ndirectories = ["vendor"]'),
        ("Misplaced removal under `[ignore]`", "misplaced.toml", '[ignore]\nremove_ignore_dirs = ["build"]'),
    )
    for problem, filename, source in examples:
        if source is not None:
            (directory / filename).write_text(source, encoding="utf-8")
        if source is not None and Path(filename).suffix.lower() == CONFIG_SUFFIX:
            example = "<br>".join(f"`{line}`" for line in source.splitlines())
        else:
            example = f"`{flag} {filename}`"
        result = run_scan_command(directory, [showconfig.NAME, flag, filename], expected_exit=(0, 1, 2))
        if result.returncode == 0 and not result.stdout.rstrip().endswith(defaults):
            raise ValueError(f"{filename} unexpectedly changed the effective settings")
        outcome = {0: "Setting has no effect", 1: "Configuration loading fails", 2: "CLI error"}[result.returncode]
        rows.append(f"| {problem} | {example} | {outcome} |")
    return "\n".join(rows)


def selection_values(directory: Path, flag: str, cli: Cli) -> dict[str, str]:
    source = DETECTION_CONFIG.read_text(encoding="utf-8").splitlines()[0]
    root = directory / EXAMPLE_DIRECTORY
    for name in SAMPLE_FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source + "\n", encoding="utf-8")

    values = {"assignment": source, "directory": EXAMPLE_DIRECTORY}
    order_rows = []
    configs = {}
    for overlays in (*OVERLAYS, (LOCAL, TEAM)):
        config = load_runtime_config(list(overlays))
        configs[overlays] = config
        label = " → ".join(f"`{path.name}`" for path in overlays) or "Packaged defaults"
        states = ["Ignored" if name in config.ignore_dirs else "Included" for name in ("build", "vendor")]
        order_rows.append(f"| {label} | {states[0]} | {states[1]} |")

    # Run the current-directory examples before saving any reports there.
    def options(overlays):
        return [arg for path in overlays for arg in (flag, path.name)]

    for overlays in OVERLAYS[1:]:
        args = [scan.NAME, *options(overlays)]
        values[f"{overlays[-1].stem}_command"] = cli.command(args)
        run_scan(directory, args)

    commands = []
    selections = []
    json_export = cli.exports["json_output"]
    target = cli.scan_args(filesystem.DIRECTORY_SOURCE, target=EXAMPLE_DIRECTORY)
    for overlays in OVERLAYS:
        config = configs[overlays]
        stem = overlays[-1].stem if overlays else "default"
        output = Path(json_export.filename(stem))
        exported = run_export(directory, json_export, [*target, *options(overlays)], output)
        commands.append(cli.command(exported.args))
        report = exported.data
        # Every included file contains the same single finding. Scan order can vary.
        paths = {finding["location"]["path"] for finding in report["findings"]}
        rules = PathFilter(**{section: set(getattr(config, section)) for section in showconfig.SECTIONS})
        expected = {name for name in SAMPLE_FILES if not rules.is_ignored_path(Path(name))}
        status = report["scan"]
        if (status["status"] != ScanStatus.COMPLETE or status["skips"] or paths != expected
                or status["items"]["total"] != len(paths) or len(report["findings"]) != len(paths)):
            raise ValueError(f"Unexpected file selection in {output}")
        selections.append(paths)

    defaults, team, local = selections
    if len(defaults) != len(team) or defaults == team or local != team | {VENDOR_FILE.as_posix()}:
        raise ValueError("The example must swap ignored files and then include the vendor file")
    rows = []
    for name in SAMPLE_FILES:
        cells = ["Scanned" if name in paths else "Ignored" for paths in selections]
        rows.append(f"| `{EXAMPLE_DIRECTORY}/{name}` | " + " | ".join(cells) + " |")
    rows.append("| **Files scanned** | " + " | ".join(f"**{len(paths)}**" for paths in selections) + " |")
    values["order_rows"] = "\n".join(order_rows)
    values["scan_commands"] = "\n".join(commands)
    values["scan_rows"] = "\n".join(rows)

    for label, mode, path in (
        ("file", filesystem.FILE_SOURCE, VENDOR_FILE),
        ("root", filesystem.DIRECTORY_SOURCE, VENDOR_FILE.parent),
    ):
        args = cli.scan_args(mode, target=f"{EXAMPLE_DIRECTORY}/{path}", config=TEAM.name)
        block, = run_scan(directory, args)
        values[f"{label}_command"] = cli.command(args)
        values[f"{label}_finding"] = block.splitlines()[0]
    return values


def render(context: Context) -> PageData:
    cli = context.shared.cli
    flag = option_flag(cli.actions["config"])
    values = {"settings": settings_rows(), "extensions": extension_rows()}
    with TemporaryDirectory() as workdir:
        directory = Path(workdir)
        for overlay in (TEAM, LOCAL):
            source = overlay.read_text(encoding="utf-8")
            (directory / overlay.name).write_text(source, encoding="utf-8")
            values[f"{overlay.stem}_filename"] = overlay.name
            values[f"{overlay.stem}_source"] = source.rstrip("\n")
        values["matches"] = matching_rows(values["team_source"])
        values.update(selection_values(directory, flag, cli))
        for label, args, header in (
            ("default", [showconfig.NAME], "Scanner Runtime Configuration"),
            ("dirs", [showconfig.NAME, flag, TEAM.name, flag, LOCAL.name, "ignore_dirs"], "ignore_dirs ("),
        ):
            output = run_scan_command(directory, args).stdout
            values[f"{label}_command"] = cli.command(args)
            values[f"{label}_output"] = output[output.index(header):].rstrip()
        values["errors"] = error_rows(directory, flag, values["default_output"])
    return PageData({f"configuration_{key}": value for key, value in values.items()})
