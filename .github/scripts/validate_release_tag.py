import os
import re
import subprocess
import sys
import tomllib

manual = os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
ref = os.environ["CHECKOUT_REF"] if manual else os.environ["GITHUB_REF_NAME"]
if manual and ref and not ref.startswith("refs/"):
    branch = subprocess.check_output(["git", "branch", "--show-current"], text=True).strip()
    if branch:
        tag_ref = f"refs/tags/{ref}"
        matches = subprocess.check_output(
            ["git", "for-each-ref", "--format=%(refname)", tag_ref], text=True
        ).splitlines()
        if tag_ref in matches:
            sys.exit(f"Ambiguous ref {ref!r}. Use refs/heads/{ref} or {tag_ref}.")
        sys.exit(0)

tag = ref.removeprefix("refs/tags/")
if not tag.startswith("v"):
    sys.exit(0)

if manual:
    tag_sha = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"], text=True
    ).strip()
    if tag_sha != os.environ["TESTED_SHA"]:
        sys.exit(f"Tag {tag!r} does not point to the checked-out commit")

def canonical(version):
    labels = {"alpha": "a", "beta": "b", "rc": "rc"}
    return re.sub(r"-(alpha|beta|rc)\.", lambda match: labels[match[1]], version)

number = r"(?:0|[1-9][0-9]*)"
supported = rf"{number}\.{number}\.{number}(?:(?:a|b|rc){number})?"
version = tag.removeprefix("v")
if len(version) > 128 or not re.fullmatch(supported, canonical(version)):
    sys.exit(f"Unsupported release tag {tag!r}")
with open("pyproject.toml", "rb") as project_file:
    package_version = tomllib.load(project_file)["project"]["version"]
if canonical(version) != canonical(package_version):
    sys.exit(f"Tag {tag!r} does not match package version {package_version!r}")

with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
    print(f"release_version={version}", file=output)
