"""Discover documentation pages, links and navigation."""

import re
from pathlib import Path
from string import Template


DOCS = Path(__file__).resolve().parents[1]
ROOT = DOCS.parent
SOURCE = DOCS / "source"
PAGES = DOCS / "pages"
GROUPS = ("guides", "reference", "appendices")


class UnknownPreviewPage(ValueError):
    """A requested page is missing from the documentation index."""


def article_templates() -> list[tuple[str, int, str, Path]]:
    articles = []
    positions = set()
    slugs = set()

    for directory in SOURCE.glob("*/*"):
        group = directory.parent.name
        if group == "readme" or not directory.is_dir() or directory.name == "__pycache__":
            continue

        match = re.fullmatch(r"([0-9]+)_([a-z0-9]+(?:_[a-z0-9]+)*)", directory.name)
        if group not in GROUPS or not match:
            raise ValueError(f"Expected <group>/<number>_<slug>: {directory.relative_to(SOURCE)}")

        path = directory / "template.md"
        if not path.is_file():
            # Git can leave ignored bytecode behind when switching branches.
            cache = directory / "__pycache__"
            if cache.is_dir() and list(directory.iterdir()) == [cache]:
                continue
            raise ValueError(f"Missing template: {path.relative_to(DOCS)}")
        order = int(match[1])
        slug = match[2].replace("_", "-")

        if (group, order) in positions:
            raise ValueError(
                f"Duplicate position {order} in {group}: {path.relative_to(DOCS)}"
            )
        if slug in slugs or slug == "contents":
            raise ValueError(f"Conflicting output filename: {slug}.md")

        positions.add((group, order))
        slugs.add(slug)
        articles.append((group, order, slug, path))

    return sorted(articles, key=lambda item: (GROUPS.index(item[0]), item[1]))


def page_urls(articles, base: str) -> dict[str, str]:
    return {
        f"page_{slug.replace('-', '_')}_url": f"{base.rstrip('/')}/{slug}/"
        for _, _, slug, _ in articles
    }


def select_templates(articles, preview: str | None):
    if preview is not None:
        choices = ["README", *(slug for _, _, slug, _ in articles), "CONTENTS"]
        if preview not in choices:
            raise UnknownPreviewPage(f"unknown page {preview!r}; choose from {', '.join(choices)}")

    templates = {}
    if preview in (None, "README"):
        path = SOURCE / "readme" / "template.md"
        templates[ROOT / "README.md"] = (path, Template(path.read_text(encoding="utf-8")))

    include_contents = preview in (None, "CONTENTS")
    contents = {group: [] for group in GROUPS}
    for group, order, slug, path in articles:
        if not include_contents and preview != slug:
            continue
        markdown = path.read_text(encoding="utf-8")
        heading = markdown.lstrip().partition("\n")[0]

        if not heading.startswith("# ") or not heading[2:].strip():
            raise ValueError(
                f"{path.relative_to(DOCS)} must begin with a level-one Markdown heading"
            )

        filename = f"{slug}.md"
        if preview != "CONTENTS":
            templates[PAGES / filename] = (path, Template(markdown))
        if include_contents:
            contents[group].append(f"{order}. [{heading[2:].strip()}]({filename})\n")

    index = None
    if include_contents:
        sections = [
            f"## {group.capitalize()}\n\n" + "".join(links)
            for group, links in contents.items()
            if links
        ]
        index = "\n".join(sections)

    if preview is None and PAGES / "cli-reference.md" not in templates:
        raise ValueError("Missing CLI Reference template for cli-reference.md")
    return templates, index
