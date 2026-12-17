import json
import os
import re
import subprocess
import sys

LATEST_TAG = "latest"


def image_reference(repository: str, tag: str = LATEST_TAG) -> str:
    return f"ghcr.io/{repository.lower()}:{tag}"


def main() -> None:
    repository = os.environ["GITHUB_REPOSITORY"]
    version = os.environ["VERSION"]
    tags = [f"sha-{os.environ['TESTED_SHA'][:12]}"]
    if version:
        tags.append(version)
    elif os.environ["RELEASE_REF"] in {"dev", "refs/tags/dev"}:
        tags.append("dev")

    stable = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
    if stable.fullmatch(version):
        owner, package = repository.lower().split("/")
        owner_type = subprocess.check_output(["gh", "api", f"users/{owner}", "--jq", ".type"], text=True).strip()
        namespace = {"Organization": "orgs", "User": "users"}[owner_type]
        path = f"{namespace}/{owner}/packages/container/{package}/versions?per_page=100"
        pages = json.loads(subprocess.check_output(["gh", "api", "--paginate", "--slurp", path]))
        tag_groups = [item["metadata"]["container"]["tags"] for page in pages for item in page]

        candidate = tuple(map(int, version.split(".")))
        for alias in (version.rsplit(".", 1)[0], LATEST_TAG):
            matches = [group for group in tag_groups if alias in group]
            if matches:
                exact = [tag for tag in matches[0] if stable.fullmatch(tag)]
                if len(matches) != 1 or len(exact) != 1:
                    sys.exit(f"Cannot identify the current stable version of {alias!r}")
                current = tuple(map(int, exact[0].split(".")))
                if candidate < current:
                    print(f"Keeping {alias} at {exact[0]} (candidate {version})")
                    continue
            tags.append(alias)

    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        images = ",".join(image_reference(repository, tag) for tag in tags)
        print(f"tags={images}", file=output)


if __name__ == "__main__":
    main()
