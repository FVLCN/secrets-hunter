import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from secrets_hunter.config import load_runtime_config


def _write(td: Path, name: str, text: str) -> str:
    p = td / name
    p.write_text(text.strip() + "\n", encoding="utf-8")
    return str(p)


class TestConfigOverlays(unittest.TestCase):
    def test_rejects_unsupported_detection_keys(self):
        detection_keys = (
            "secret_patterns",
            "exclude_patterns",
            "assignment_patterns",
            "secret_keywords",
            "exclude_keywords",
        )
        with TemporaryDirectory() as td:
            for setting in detection_keys:
                for key in (setting, f"remove_{setting}"):
                    with self.subTest(key=key):
                        overlay = _write(Path(td), "overlay.toml", f"""
                        {key} = []
                        [ignore]
                        files = ["project.lock"]
                        """)

                        with self.assertRaises(ValueError) as caught:
                            load_runtime_config([overlay])

                        message = str(caught.exception)
                        self.assertIn("Unsupported config keys", message)
                        self.assertIn(key, message)
                        self.assertIn("overlay.toml", message)

    def test_ignore_rules_append_dedupe_first_wins(self):
        with TemporaryDirectory() as td:
            td = Path(td)

            a = _write(td, "a.toml", r"""
            [ignore]
            dirs = ["ut_vendor", "ut_dup"]
            extensions = [".utbin", ".utdup"]
            files = ["ut-lock.json", "utdup.lock"]
            """)
            b = _write(td, "b.toml", r"""
            [ignore]
            dirs = ["ut_dup", "ut_cache"]
            extensions = [".utdup", ".utmisc"]
            files = ["utdup.lock", "ut2.lock"]
            """)

            cfg = load_runtime_config([a, b])

            dirs = cfg.ignore_dirs
            exts = cfg.ignore_extensions
            files = cfg.ignore_files

            self.assertEqual(dirs.count("ut_dup"), 1)
            self.assertIn("ut_vendor", dirs)
            self.assertIn("ut_cache", dirs)
            self.assertLess(dirs.index("ut_dup"), dirs.index("ut_cache"))

            self.assertEqual(exts.count(".utdup"), 1)
            self.assertIn(".utbin", exts)
            self.assertIn(".utmisc", exts)

            self.assertEqual(files.count("utdup.lock"), 1)
            self.assertIn("ut-lock.json", files)
            self.assertIn("ut2.lock", files)

    def test_ignore_rules_remove(self):
        with TemporaryDirectory() as td:
            td = Path(td)

            a = _write(td, "a.toml", r"""
            [ignore]
            dirs = ["ut_rm_dir"]
            extensions = [".utrm"]
            files = ["utrm.lock"]
            """)
            b = _write(td, "b.toml", r"""
            remove_ignore_dirs = ["ut_rm_dir"]
            remove_ignore_extensions = [".utrm"]
            remove_ignore_files = ["utrm.lock"]
            """)

            cfg = load_runtime_config([a, b])

            self.assertNotIn("ut_rm_dir", cfg.ignore_dirs)
            self.assertNotIn(".utrm", cfg.ignore_extensions)
            self.assertNotIn("utrm.lock", cfg.ignore_files)

    def test_ignore_remove_before_add_order_matters(self):
        with TemporaryDirectory() as td:
            td = Path(td)

            rm_first = _write(td, "a.toml", r"""
            remove_ignore_dirs = ["ut_late_dir"]
            """)
            add_later = _write(td, "b.toml", r"""
            [ignore]
            dirs = ["ut_late_dir"]
            """)

            cfg = load_runtime_config([rm_first, add_later])
            self.assertIn("ut_late_dir", cfg.ignore_dirs)
