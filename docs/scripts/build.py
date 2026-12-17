"""Render the selected pages and collect their downloads."""

from contextlib import ExitStack
from importlib import import_module
from pathlib import Path

from docs.scripts.catalog import DOCS, PAGES, ROOT, article_templates, page_urls, select_templates
from docs.shared.page import Context, PageData, Shared
from secrets_hunter.reporters.console_reporter import EvidenceSection


def render_page(path: Path, context: Context) -> PageData:
    if not path.with_name("render.py").is_file():
        return PageData()
    directory = path.parent.relative_to(ROOT)
    module = import_module(".".join((*directory.parts, "render")))
    return module.render(context)


def render_outputs(preview: str | None = None) -> dict[Path, str]:
    articles = article_templates()
    templates, index = select_templates(articles, preview)
    outputs = {}
    if index is not None:
        outputs[PAGES / "CONTENTS.md"] = index
    if not templates:
        return outputs

    with ExitStack() as stack:
        shared = Shared(ROOT, stack)
        common = {
            **shared.project_values,
            **shared.cli_values,
            **page_urls(articles, shared.project_values["docs_url"]),
            **{f"console_{s.name.lower()}": s.value for s in EvidenceSection},
        }
        for output, (path, template) in templates.items():
            context = Context(shared, set(template.get_identifiers()))
            try:
                data = render_page(path, context)
                outputs[output] = template.substitute(common | data.values)
            except (KeyError, ValueError) as error:
                raise ValueError(f"{path.relative_to(DOCS)}: {error}") from error
            if preview is None:
                for relative, text in data.downloads.items():
                    outputs[ROOT / relative] = text
    return outputs
