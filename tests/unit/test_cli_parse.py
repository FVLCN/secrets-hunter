import io
import shlex
import sys
import unittest
import tempfile

from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from pathlib import Path

from secrets_hunter.application import DomainSource, FilesystemSource, GitHistorySource
from secrets_hunter.cli import CLI
from secrets_hunter.config import settings


class TestCLIParse(unittest.TestCase):
    def setUp(self):
        print(file=sys.stderr)

    @staticmethod
    def parse_ok(argv):
        print(f"  $ {shlex.join(argv)}", file=sys.stderr)
        with patch("sys.argv", argv):
            return CLI().parse()

    def parse_expect_exit(self, argv):
        print(f"  $ {shlex.join(argv)}", file=sys.stderr)
        out_buf = io.StringIO()
        err_buf = io.StringIO()

        with patch("sys.argv", argv), redirect_stdout(out_buf), redirect_stderr(err_buf):
            with self.assertRaises(SystemExit) as cm:
                CLI().parse()

        return cm.exception.code, out_buf.getvalue(), err_buf.getvalue()

    def assertParseError(self, argv, expected_stderr_fragment, expected_code=2):
        code, out, err = self.parse_expect_exit(argv)

        self.assertEqual(
            code, expected_code,
            msg=f"\nARGV: {argv}\nExpected exit code: {expected_code}\nGot: {code}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        )
        self.assertIn(
            expected_stderr_fragment, err.rstrip().rpartition("\n")[-1],
            msg=f"\nARGV: {argv}\nExpected STDERR to contain: {expected_stderr_fragment!r}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        )

    def assertHelpExit0(self, argv, expected_stdout_fragment=None):
        code, out, err = self.parse_expect_exit(argv)

        self.assertEqual(
            code, 0,
            msg=f"\nARGV: {argv}\nExpected exit code: 0\nGot: {code}\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        )

        self.assertEqual(
            err.strip(), "",
            msg=f"\nARGV: {argv}\nExpected empty STDERR for help.\nSTDOUT:\n{out}\nSTDERR:\n{err}\n"
        )

        if expected_stdout_fragment:
            self.assertIn(
                expected_stdout_fragment, out,
                msg=f"\nARGV: {argv}\nExpected STDOUT to contain: {expected_stdout_fragment!r}\nSTDOUT:\n{out}\n"
            )

    # ---------------- injection behavior ----------------
    def test_injects_scan_when_no_args(self):
        args = self.parse_ok(["secrets-hunter"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.scan_source, FilesystemSource("."))

    def test_injects_scan_when_first_arg_is_option(self):
        args = self.parse_ok(["secrets-hunter", "--workers", "2"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.scan_source, FilesystemSource("."))
        self.assertEqual(args.workers, 2)

    # ---------------- help behavior ----------------
    def test_help_top_level_exits_0(self):
        self.assertHelpExit0(["secrets-hunter", "--help"], expected_stdout_fragment="available commands")

    def test_help_top_level_short_exits_0(self):
        self.assertHelpExit0(["secrets-hunter", "-h"], expected_stdout_fragment="available commands")

    def test_help_scan_exits_0(self):
        self.assertHelpExit0(["secrets-hunter", "scan", "--help"], expected_stdout_fragment="--min-confidence")

    def test_help_showconfig_exits_0(self):
        self.assertHelpExit0(["secrets-hunter", "showconfig", "--help"], expected_stdout_fragment="sections")

    def test_help_with_injection_exits_0(self):
        self.assertHelpExit0(["secrets-hunter", "--workers", "2", "--help"], expected_stdout_fragment="--workers")

    # ---------------- argparse-level errors ----------------
    def test_unknown_flag_errors(self):
        self.assertParseError(
            ["secrets-hunter", "scan", "--nope"],
            "unrecognized arguments: --nope"
        )

    def test_invalid_choice_log_level_errors(self):
        code, out, err = self.parse_expect_exit(["secrets-hunter", "scan", "--log-level", "NOPE"])
        self.assertEqual(code, 2, msg=f"STDERR:\n{err}\nSTDOUT:\n{out}\n")
        self.assertIn("invalid choice", err)
        self.assertIn("--log-level", err)

    def test_invalid_type_workers_errors(self):
        self.assertParseError(
            ["secrets-hunter", "scan", "--workers", "abc"],
            "invalid int value"
        )

    def test_showconfig_invalid_section_choice_errors(self):
        code, out, err = self.parse_expect_exit(["secrets-hunter", "showconfig", "nope_section"])
        self.assertEqual(code, 2, msg=f"STDERR:\n{err}\nSTDOUT:\n{out}\n")
        self.assertIn("invalid choice", err)

    # ---------------- validator: workers ----------------
    def test_workers_invalid_values(self):
        cases = [
            (["secrets-hunter", "scan", "--workers", "0"], "max_workers"),
            (["secrets-hunter", "scan", "--workers", "-1"], "max_workers")
        ]
        for argv, msg in cases:
            with self.subTest(argv=argv):
                self.assertParseError(argv, msg)

    def test_workers_valid_values(self):
        for val in (1, 2):
            with self.subTest(val=val):
                args = self.parse_ok(["secrets-hunter", "scan", "--workers", str(val)])
                self.assertEqual(args.workers, val)

    # ---------------- validator: min-confidence ----------------
    def test_min_confidence_invalid_values(self):
        cases = [
            (["secrets-hunter", "scan", "--min-confidence", "-1"], "min_confidence"),
            (["secrets-hunter", "scan", "--min-confidence", "101"], "min_confidence")
        ]
        for argv, msg in cases:
            with self.subTest(argv=argv):
                self.assertParseError(argv, msg)

    def test_min_confidence_valid_values(self):
        for val in (0, 50, 100):
            with self.subTest(val=val):
                args = self.parse_ok(["secrets-hunter", "scan", "--min-confidence", str(val)])
                self.assertEqual(args.min_confidence, val)

    # ---------------- validator: min-length ----------------
    def test_min_length_invalid_values(self):
        cases = [
            (["secrets-hunter", "scan", "--min-length", "0"], "min_string_length"),
            (["secrets-hunter", "scan", "--min-length", "-5"], "min_string_length")
        ]
        for argv, msg in cases:
            with self.subTest(argv=argv):
                self.assertParseError(argv, msg)

    def test_min_length_valid_value(self):
        args = self.parse_ok(["secrets-hunter", "scan", "--min-length", "1"])
        self.assertEqual(args.min_length, 1)

    # ---------------- validator: entropy bounds ----------------
    def test_hex_entropy_invalid_values(self):
        too_high = settings.HEX_ENTROPY_MAX + 0.01
        cases = [
            (["secrets-hunter", "scan", "--hex-entropy", "-0.1"],
             "hex_entropy_threshold"),
            (["secrets-hunter", "scan", "--hex-entropy", str(too_high)],
             "hex_entropy_threshold")
        ]
        for argv, msg in cases:
            with self.subTest(argv=argv):
                self.assertParseError(argv, msg)

    def test_b64_entropy_invalid_values(self):
        too_high = settings.B64_ENTROPY_MAX + 0.01
        cases = [
            (["secrets-hunter", "scan", "--b64-entropy", "-0.1"],
             "b64_entropy_threshold"),
            (["secrets-hunter", "scan", "--b64-entropy", str(too_high)],
             "b64_entropy_threshold")
        ]
        for argv, msg in cases:
            with self.subTest(argv=argv):
                self.assertParseError(argv, msg)

    def test_entropy_valid_boundary_values(self):
        args = self.parse_ok(["secrets-hunter", "scan", "--hex-entropy", "0.0", "--b64-entropy", "0.0"])
        self.assertEqual(args.hex_entropy, 0.0)
        self.assertEqual(args.b64_entropy, 0.0)

        args = self.parse_ok([
            "secrets-hunter", "scan",
            "--hex-entropy", str(settings.HEX_ENTROPY_MAX),
            "--b64-entropy", str(settings.B64_ENTROPY_MAX)
        ])

        self.assertEqual(args.hex_entropy, settings.HEX_ENTROPY_MAX)
        self.assertEqual(args.b64_entropy, settings.B64_ENTROPY_MAX)

    # ---------------- validator: log level (valid) ----------------
    def test_log_level_valid_choice(self):
        args = self.parse_ok(["secrets-hunter", "scan", "--log-level", "DEBUG"])
        self.assertEqual(args.log_level, "DEBUG")

    # ---------------- validator: config files ----------------
    def test_config_must_exist(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "missing.toml"  # doesn't exist
            self.assertParseError(
                ["secrets-hunter", "scan", "--config", str(p)],
                "--config file does not exist:"
            )

    def test_config_must_be_toml(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cfg.txt"
            p.write_text("x", encoding="utf-8")
            self.assertParseError(
                ["secrets-hunter", "scan", "--config", str(p)],
                "--config must be a .toml file:"
            )

    def test_config_multiple_files_ok(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a.toml"
            p2 = Path(td) / "b.toml"
            p1.write_text("k = 1\n", encoding="utf-8")
            p2.write_text("k = 2\n", encoding="utf-8")
            args = self.parse_ok(["secrets-hunter", "scan", "--config", str(p1), "--config", str(p2)])
            self.assertEqual(args.config, [str(p1), str(p2)])

    # ---------------- validator: output file parent dir ----------------
    def test_json_parent_dir_missing_errors(self):
        with tempfile.TemporaryDirectory() as td:
            missing_dir = Path(td) / "no_such_dir"
            out = missing_dir / "out.json"
            self.assertParseError(
                ["secrets-hunter", "scan", "--json", str(out)],
                "--json parent dir does not exist:"
            )

    def test_sarif_parent_dir_missing_errors(self):
        with tempfile.TemporaryDirectory() as td:
            missing_dir = Path(td) / "no_such_dir"
            out = missing_dir / "out.sarif"
            self.assertParseError(
                ["secrets-hunter", "scan", "--sarif", str(out)],
                "--sarif parent dir does not exist:"
            )

    def test_output_parent_is_file_errors(self):
        with tempfile.TemporaryDirectory() as td:
            parent_file = Path(td) / "not_a_dir"
            parent_file.write_text("x", encoding="utf-8")
            out = parent_file / "out.json"  # parent is a file, not dir
            self.assertParseError(
                ["secrets-hunter", "scan", "--json", str(out)],
                "--json parent dir does not exist:"
            )

    def test_json_parent_dir_exists_ok(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            args = self.parse_ok(["secrets-hunter", "scan", "--json", str(out)])
            self.assertEqual(args.json_output, str(out))
            self.assertEqual(args.command, "scan")

    def test_sarif_parent_dir_exists_ok(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.sarif"
            args = self.parse_ok(["secrets-hunter", "scan", "--sarif", str(out)])
            self.assertEqual(args.sarif_output, str(out))
            self.assertEqual(args.command, "scan")

    def test_json_and_sarif_are_mutually_exclusive(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self.assertParseError(
                [
                    "secrets-hunter", "scan",
                    "--json", str(td / "out.json"),
                    "--sarif", str(td / "out.sarif")
                ],
                "--json and --sarif cannot be used together"
            )

    # ---------------- validator: git scan args ----------------
    def test_git_max_count_invalid_values(self):
        for value in ("0", "-1"):
            with self.subTest(value=value):
                self.assertParseError(
                    ["secrets-hunter", "--source", "git", "--revset", "HEAD", "--max-count", value],
                    "max_count",
                )

    def test_git_source_requires_revset_or_staged(self):
        for extra in ([], ["--max-count", "2"]):
            with self.subTest(extra=extra):
                self.assertParseError(
                    ["secrets-hunter", "--source", "git", *extra],
                    "--revset is required for --source git unless --staged is used",
                )

    def test_git_staged(self):
        argv = ["secrets-hunter", "--source", "git", "--staged"]
        self.assertEqual(self.parse_ok(argv).scan_source, GitHistorySource(".", staged=True))
        self.assertParseError(["secrets-hunter", "--staged"], "--staged requires --source git")
        self.assertParseError([*argv, "--revset", "HEAD"], "not allowed with argument")
        self.assertParseError([*argv, "--max-count", "1"], "max_count requires a revset")

    def test_git_revset_and_max_count_valid(self):
        args = self.parse_ok([
            "secrets-hunter", "--source", "git",
            "--revset", "HEAD~3..HEAD", "--max-count", "2",
        ])
        self.assertEqual(args.scan_source, GitHistorySource(".", "HEAD~3..HEAD", 2))

    # ---------------- validator: domain scan args ----------------
    def test_domain_valid_plain_host(self):
        args = self.parse_ok(["secrets-hunter", "--source", "domain", "--target", "example.test"])
        self.assertEqual(args.scan_source, DomainSource("example.test"))

    def test_domain_valid_https_url(self):
        target = "https://example.test"
        args = self.parse_ok(["secrets-hunter", "--source", "domain", "--target", target])
        self.assertEqual(args.scan_source, DomainSource(target))

    def test_domain_invalid_scheme_errors(self):
        self.assertParseError(
            ["secrets-hunter", "--source", "domain", "--target", "file:///sample"],
            "domain must be an HTTP(S) URL or domain",
        )

    def test_domain_requires_netloc(self):
        self.assertParseError(
            ["secrets-hunter", "--source", "domain", "--target", "https:///missing-host"],
            "domain must be an HTTP(S) URL or domain",
        )

    def test_git_options_require_git_source(self):
        for flag, value in (("--revset", "HEAD"), ("--max-count", "2")):
            with self.subTest(flag=flag):
                self.assertParseError(
                    ["secrets-hunter", "--source", "domain", "--target", "example.test", flag, value],
                    f"{flag} requires --source git",
                )

    def test_skip_tls_verify_requires_domain(self):
        self.assertParseError(
            ["secrets-hunter", "--skip-tls-verify"],
            "--skip-tls-verify requires --source domain",
        )

    def test_skip_tls_verify_valid_with_domain(self):
        args = self.parse_ok([
            "secrets-hunter", "--source", "domain", "--target", "example.test", "--skip-tls-verify",
        ])
        self.assertEqual(args.scan_source, DomainSource("example.test", skip_tls_verify=True))

    def test_filesystem_source_and_target(self):
        test_file = Path(__file__).resolve()
        cases = (
            ("file", test_file, test_file.parent),
            ("directory", test_file.parent, test_file),
        )
        for source, target, wrong_target in cases:
            with self.subTest(source=source):
                args = self.parse_ok(["secrets-hunter", "--source", source, "--target", str(target)])
                self.assertEqual(args.scan_source, FilesystemSource(str(target)))
                self.assertParseError(
                    ["secrets-hunter", "--source", source, "--target", str(wrong_target)],
                    f"--target must be an existing {source}",
                )

    def test_file_and_domain_require_target(self):
        for source in ("file", "domain"):
            with self.subTest(source=source):
                self.assertParseError(
                    ["secrets-hunter", "--source", source],
                    f"--target is required for --source {source}",
                )

    def test_source_read_limits(self):
        args = self.parse_ok([
            "secrets-hunter", "--max-source-bytes", "4096", "--source-timeout", "0.25",
        ])
        self.assertEqual(args.max_source_bytes, 4096)
        self.assertEqual(args.source_timeout, 0.25)

        for flag, value, field in (
            ("--max-source-bytes", "0", "max_source_bytes"),
            ("--source-timeout", "0", "source_timeout_seconds"),
            ("--source-timeout", "nan", "source_timeout_seconds"),
            ("--source-timeout", "inf", "source_timeout_seconds"),
        ):
            with self.subTest(flag=flag, value=value):
                self.assertParseError(["secrets-hunter", flag, value], field)

    def test_train_model_arguments(self):
        args = self.parse_ok([
            "secrets-hunter", "train-model", "--output", "model.json", "--smoothing", "0.5",
        ])
        self.assertEqual(args.command, "train-model")
        self.assertEqual(args.output, "model.json")
        self.assertEqual(args.smoothing, 0.5)
        self.assertParseError(["secrets-hunter", "train-model"], "--output")
        self.assertParseError(
            ["secrets-hunter", "train-model", "--output", "model.json", "--smoothing", "0"],
            "--smoothing",
        )
