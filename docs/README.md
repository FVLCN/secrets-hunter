# Editing the documentation

Edit the `template.md` file in each page directory under [source/](source/). The [README template](source/readme/template.md) produces the project README. Numbered directories produce Markdown in [pages/](pages/).

Run these commands from the repository root in a Python environment supported by [pyproject.toml](../pyproject.toml). Use Linux, macOS, or WSL with an LF checkout. The Run a Scan example requires Git and a free local port `8765` during preview, generation, and checking.

```bash
python -m pip install -e .                           # Once per environment
python docs/scripts/generate.py --preview run-a-scan # Preview one page
python docs/scripts/generate.py                      # Write all outputs
python docs/scripts/generate.py --check              # Verify saved output byte for byte
```

Use `--preview` alone for the project README or `--preview CONTENTS` for the index. Generation and `--check` also cover the [JSON](examples/reports/results.json) and [SARIF](examples/reports/results.sarif) downloads for Working with Reports. Commit source changes and generated files together.

## Adding a page

Create `source/<group>/<number>_<topic_slug>/template.md`. Choose a group from `GROUPS` in [scripts/catalog.py](scripts/catalog.py) and an unused number within that group. Use two digits for consistency. Slugs must be unique across groups. Use lowercase letters and digits, separating words with underscores. `contents` is reserved.

Start with `# <Page title>`. The number sets the order and the title supplies the link text in [CONTENTS.md](pages/CONTENTS.md). The slug `topic_slug` produces `pages/topic-slug.md`. Preview it with `--preview topic-slug` and link to it with `${page_topic_slug_url}`.

Use shared values such as `${install_command}` directly in the template. Write `$$` for a literal dollar sign.

For page-specific values or downloads, add `render.py` beside the template and define `render(context: Context) -> PageData` with the types from [shared/page.py](shared/page.py). Keep page-specific fixtures in the same directory under `fixtures/`. Put reusable code and fixtures in [shared/](shared/).
