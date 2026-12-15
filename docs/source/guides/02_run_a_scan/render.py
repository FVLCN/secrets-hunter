import shlex
import subprocess
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from docs.shared.page import Context, PageData
from docs.shared.scan_examples import BASE_BRANCH, BRANCH_REVSET, EXAMPLE_DIRECTORY, PYTHON_COMMAND
from docs.shared.scan_output import example_environment, excerpt, run_scan
from secrets_hunter.cli.source_adapters import domain, filesystem, git_history


def git_history_example(repo, relative_path, current_args, capture):
    env = example_environment()
    # Commit IDs are part of the published output.
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Docs"
        env[f"GIT_{role}_EMAIL"] = "docs@example.test"
        env[f"GIT_{role}_DATE"] = "2025-01-01T12:00:00+00:00"

    def git(*args):
        result = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True)
        if result.returncode:
            raise ValueError(f"git {shlex.join(args)}: {result.stderr.strip()}")
        return result.stdout.strip()

    def git_block(*commands: tuple[str, ...]) -> str:
        lines = []
        for args in commands:
            git(*args)
            lines.append(shlex.join(["git", *args]))
        return "\n".join(lines)

    stage_sample = ("add", "--", relative_path)
    setup_commands = git_block(
        ("init", "--template=", "--object-format=sha1", "-b", BASE_BRANCH),
        ("commit", "--allow-empty", "-m", "Start project"),
        ("switch", "-c", "feature"),
        stage_sample,
        ("commit", "-m", "Add site configuration"),
    )
    introduced = git("rev-parse", "HEAD")
    clean_source = "const config = {};\n"
    (repo / relative_path).write_bytes(clean_source.encode("utf-8"))
    removal_commands = git_block(stage_sample, ("commit", "-m", "Remove example key"))

    log_args = ["log", "--oneline", "--reverse", BRANCH_REVSET]
    run_scan(repo, current_args, expect_clean=True)
    block, = capture("branch", git_history.GIT_SOURCE, git_revset=BRANCH_REVSET)
    git_excerpt = excerpt(block, "Commit:")
    if not any(line.split() == ["Commit:", introduced] for line in git_excerpt.splitlines()):
        raise ValueError("Git scan did not identify the commit that introduced the sample key")
    capture("single_commit", git_history.GIT_SOURCE, git_revset="HEAD~1^!")
    limit = "20"
    capture("recent", git_history.GIT_SOURCE, git_revset="HEAD", git_max_count=limit)
    return {
        "base": BASE_BRANCH,
        "limit": limit,
        "git_setup_commands": setup_commands,
        "clean_source": clean_source.rstrip("\n"),
        "git_removal_commands": removal_commands,
        "git_log_command": shlex.join(["git", *log_args]),
        "git_log": git(*log_args),
        "git_excerpt": git_excerpt,
    }


class QuietFileHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def domain_example(repo, relative_path, capture):
    host = "127.0.0.1"
    port = 8765
    directory = Path(relative_path).parent
    serve_args = [
        PYTHON_COMMAND, "-m", "http.server", str(port),
        "--bind", host, "--directory", directory.as_posix(),
    ]
    handler = partial(QuietFileHandler, directory=str(repo / directory))
    with ThreadingHTTPServer((host, port), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            block, = capture("domain", domain.DOMAIN_SOURCE, target=f"http://{host}:{server.server_port}")
        finally:
            server.shutdown()
            thread.join()
    return {"serve_command": shlex.join(serve_args), "http_excerpt": excerpt(block, "URL:")}


def render(context: Context) -> PageData:
    from benchmark.fixtures import load_docs_theme_api_key

    cli = context.shared.cli
    scan_args, command, current_args = cli.scan_args, cli.command, cli.current_args
    entry, body = load_docs_theme_api_key(context.shared.cases)
    relative_path = f"{EXAMPLE_DIRECTORY}/{Path(entry.file).name}"
    values = {"path": relative_path, "source": body.rstrip("\n"), "current_command": command(current_args)}
    with TemporaryDirectory() as workdir:
        repo = Path(workdir)
        sample = repo / relative_path
        sample.parent.mkdir()
        sample.write_bytes(body.encode("utf-8"))

        def capture(label, source, **options):
            args = scan_args(source, **options)
            values[f"{label}_command"] = command(args)
            return run_scan(repo, args)

        values["finding"] = "".join(run_scan(repo, current_args))
        capture("file", filesystem.FILE_SOURCE, target=relative_path)
        capture("directory", filesystem.DIRECTORY_SOURCE, target=Path(relative_path).parent.as_posix())
        values.update(domain_example(repo, relative_path, capture))
        values.update(git_history_example(repo, relative_path, current_args, capture))
    return PageData({f"walkthrough_{key}": value for key, value in values.items()})
