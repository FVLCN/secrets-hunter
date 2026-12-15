# Editing the documentation

Edit Markdown in [templates/](templates/). The [README template](templates/README.md) produces the project README. Numbered templates produce articles in [pages/](pages/).

Run these commands from the repository root in a Python environment supported by [pyproject.toml](../pyproject.toml). Use Linux, macOS, or WSL with an LF checkout. The Run a Scan example requires Git and a free local port `8765` during preview, generation, and checking.

```bash
python -m pip install -e .                           # Once per environment
python docs/scripts/generate.py --preview run-a-scan # Preview one article
python docs/scripts/generate.py                      # Write all pages and the index
python docs/scripts/generate.py --check              # Verify saved output byte for byte
```

Use `--preview` alone for the project README or `--preview CONTENTS` for the index. Generation and `--check` also cover the [JSON](examples/reports/results.json) and [SARIF](examples/reports/results.sarif) downloads for Working with Reports. Commit template changes and generated files together.

## Adding a page

Name the template `<group>-<number>-<article-slug>.md`. Use two digits for consistency, as in `guides-05-example.md`. Choose an existing group from `GROUPS` in `scripts/generate.py`, an unused number within that group and a globally unique slug.

Start the template with `# <Article title>`. The title supplies the link text in [CONTENTS.md](pages/CONTENTS.md) and the generated filename is `<article-slug>.md`.

Use template values such as `${install_command}` for CLI examples. For article links, `article-slug` becomes `${page_article_slug_url}`. Replace hyphens with underscores. Write `$$` for a literal dollar sign.
