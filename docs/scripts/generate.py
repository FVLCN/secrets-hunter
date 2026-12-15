"""Generate the project README and documentation from this checkout."""

import argparse
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from docs.scripts.catalog import DOCS, PAGES, ROOT, UnknownPreviewPage

sys.path.insert(0, str(ROOT / "src"))
from docs.scripts.build import render_outputs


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
