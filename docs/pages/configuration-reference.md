# Configuration Reference

Secrets Hunter uses TOML configuration files to control which files, extensions and directories to exclude from directory and Git scans.

The scanner starts with its packaged defaults. Pass one or more files with `--config` to add or remove entries for a single command. Secrets Hunter does not automatically discover configuration files in your project.

> User configuration supports only ignore settings. Detection patterns, semantic rules and model thresholds are managed by the scanner. For command-line options such as entropy thresholds and minimum confidence, see the [CLI Reference](https://docs.fvlcn.dev/secrets-hunter/cli-reference/).

## Supported settings

All settings are optional and accept arrays of strings.

| Setting | Description |
|---|---|
| `ignore.files` | Add filenames to the ignore list. |
| `ignore.extensions` | Add file extensions to the ignore list. |
| `ignore.dirs` | Add directory names to the ignore list. |
| `remove_ignore_files` | Remove filenames from the ignore list. |
| `remove_ignore_extensions` | Remove file extensions from the ignore list. |
| `remove_ignore_dirs` | Remove directory names from the ignore list. |

### Example configuration

Save the following as `team.toml`.

```toml
remove_ignore_files = ["CHANGELOG.md"]
remove_ignore_extensions = [".lock"]
remove_ignore_dirs = ["build"]

[ignore]
files = ["generated.json"]
extensions = [".map"]
dirs = ["vendor"]
```

This configuration removes the default exclusions for `CHANGELOG.md`, the `.lock` extension and directories named `build`. It also excludes files named `generated.json`, files with the `.map` extension and directories named `vendor`.

Run the following command from the project root to apply these settings.

```bash
secrets-hunter scan --config team.toml
```

The CLI requires an existing UTF-8 encoded `.toml` file. Relative configuration paths are resolved from the current working directory, even when you specify a different scan target.

> Place `remove_ignore_*` settings before `[ignore]`. Otherwise, TOML treats them as members of the `ignore` table, where they have no effect.

## How matching works

Use literal names and extensions. Secrets Hunter does not interpret glob patterns, regular expressions or directory paths in ignore lists.

| Setting | Example | Matches | Does not match |
|---|---|---|---|
| `files` | `generated.json` | `src/generated.json` | `src/Generated.json` |
| `extensions` | `.map` | `src/bundle.js.MAP` | `src/bundle.map.js` |
| `dirs` | `vendor` | `src/vendor/config.js` | `src/vendor-old/config.js` |

Filenames and directory names are case-sensitive. Extension matching is case-insensitive.

### File extensions

Include the leading dot when specifying an extension. Secrets Hunter compares the final suffix of the filename.

| Filename | Extension |
|---|---|
| `config.json` | `.json` |
| `bundle.min.js` | `.js` |
| `archive.tar.gz` | `.gz` |
| `.env.local` | `.local` |
| `.env` | None |

To exclude files named `.env`, use `files`.

```toml
[ignore]
files = [".env"]
```

An extension of `.min.js` will not match `bundle.min.js` because its final suffix is `.js`.

### Overlapping rules

A file is excluded if any applicable ignore rule matches.

For example, removing `build` from the ignored directories allows the scanner to enter that directory. The file `build/generated.json` remains excluded because `generated.json` is still in the ignored filenames.

## Default ignore settings

Run `showconfig` without a configuration file to inspect the packaged defaults.

```bash
secrets-hunter showconfig
```

```text
Scanner Runtime Configuration
────────────────────────────────────────────────────────────────────────────────────────

ignore_files (9)
----------------------------------------------------------------------------------------
  - CHANGELOG.md, checksums.txt, go.mod, go.sum
  - MD5SUMS, package-lock.json, pnpm-lock.yaml, SHA256SUMS
  - shrinkwrap.yaml

ignore_extensions (35)
----------------------------------------------------------------------------------------
  - .7z, .a, .avi, .bin, .bz2, .class
  - .db, .dll, .dylib, .exe, .gif, .gz
  - .img, .iso, .jpeg, .jpg, .lock, .mkv
  - .mov, .mp4, .o, .otf, .pdf, .png
  - .rar, .so, .sqlite, .svg, .tar, .ttf
  - .webp, .woff, .woff2, .xz, .zip

ignore_dirs (13)
----------------------------------------------------------------------------------------
  - .cache, .git, .idea, .mypy_cache
  - .pytest_cache, .tox, .venv, __pycache__
  - build, dist, env, node_modules
  - venv
```

## Combining configuration files

Secrets Hunter applies configuration files in the order supplied. In each file, it first removes the entries listed in `remove_ignore_*` and then appends the entries from `[ignore]`.

After processing all files, the scanner removes exact duplicates, preserving the first occurrence of each remaining entry. An empty array leaves the existing list unchanged.

Removal requires an exact match, including capitalization. Removing `.LOCK` leaves the packaged `.lock` entry in place, even though extension matching during a scan is case-insensitive.

### Overriding team settings

Suppose your team uses `team.toml` from the earlier example, but you want to include vendored dependencies in a local scan.

Save the following as `local.toml`.

```toml
remove_ignore_dirs = ["vendor"]
```

Apply the local configuration after the team configuration.

```bash
secrets-hunter scan --config team.toml --config local.toml
```

Inspect the resulting directory settings.

```bash
secrets-hunter showconfig --config team.toml --config local.toml ignore_dirs
```

```text
ignore_dirs (12)
----------------------------------------------------------------------------------------
  - .cache, .git, .idea, .mypy_cache
  - .pytest_cache, .tox, .venv, __pycache__
  - dist, env, node_modules, venv
```

Both `build` and `vendor` are now absent from the ignored directories. Reversing the configuration order changes the result.

| Configuration order | `build` | `vendor` |
|---|---|---|
| Packaged defaults | Ignored | Included |
| `team.toml` | Included | Ignored |
| `team.toml` → `local.toml` | Included | Included |
| `local.toml` → `team.toml` | Included | Ignored |

## Which files are scanned?

To reproduce this example, start in an empty directory with `team.toml` and `local.toml` from above. Create each file listed in the table below with the same line of synthetic data.

```text
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
```

Run the three scans from the directory containing `src/`. Each command saves its report outside the scan target.

```bash
secrets-hunter scan --source directory --target src --json default.json
secrets-hunter scan --source directory --target src --config team.toml --json team.json
secrets-hunter scan --source directory --target src --config team.toml --config local.toml --json local.json
```

| File | Defaults | Team | Team + local |
|---|---|---|---|
| `src/config.env` | Scanned | Scanned | Scanned |
| `src/CHANGELOG.md` | Ignored | Scanned | Scanned |
| `src/dependencies.lock` | Ignored | Scanned | Scanned |
| `src/build/config.env` | Ignored | Scanned | Scanned |
| `src/generated.json` | Scanned | Ignored | Ignored |
| `src/bundle.js.MAP` | Scanned | Ignored | Ignored |
| `src/vendor/config.env` | Scanned | Ignored | Scanned |
| `src/build/generated.json` | Ignored | Ignored | Ignored |
| **Files scanned** | **4** | **4** | **5** |

The first two scans examine the same number of files, but different files.

Ignored files are excluded before scanning begins. They do not appear in `scan.skips` or contribute to the scan's item counts. See [Working with Reports](https://docs.fvlcn.dev/secrets-hunter/working-with-reports/) for how to interpret scan coverage.

## How ignore settings apply to scan sources

| Source | Ignore settings | Scope |
|---|---|---|
| Directory | Applied | Paths relative to the selected directory |
| File | Bypassed | The explicitly selected file |
| Git history | Applied | Repository-relative paths |
| Staged Git changes | Applied | Repository-relative paths |
| Domain | Unused | The scanner requests its predefined URL paths |

Directory scans use the scanner's own ignore settings. They do not read `.gitignore`.

### Scanning an ignored file

You can explicitly select a file that would otherwise be excluded from a directory scan. The following examples show the first line of each finding.

```bash
secrets-hunter scan --source file --target src/vendor/config.env --config team.toml
```

```text
[1] Hardcoded api key at config.env:1
```

The explicit file target bypasses ignore settings. The scanner still checks whether the target is a regular text file.

### Scanning an ignored directory

When you select a directory directly, it becomes the scan root. Directory ignore rules apply to paths underneath that root.

```bash
secrets-hunter scan --source directory --target src/vendor --config team.toml
```

```text
[1] Hardcoded api key at config.env:1
```

Git scans continue to evaluate repository-relative paths even when the target is a particular file or subdirectory.

## Configuration errors

| Problem | Example | Result |
|---|---|---|
| Missing configuration file | `--config missing.toml` | CLI error |
| Incorrect file extension | `--config settings.json` | CLI error |
| Invalid TOML | `[ignore]`<br>`files = [` | Configuration loading fails |
| Unsupported top-level setting | `secret_patterns = []` | Configuration loading fails |
| Non-string list entry under `[ignore]` | `[ignore]`<br>`dirs = [123]` | Configuration loading fails |
| Unknown setting under `[ignore]` | `[ignore]`<br>`directories = ["vendor"]` | Setting has no effect |
| Misplaced removal under `[ignore]` | `[ignore]`<br>`remove_ignore_dirs = ["build"]` | Setting has no effect |

Use `showconfig` to verify the effective settings before relying on a configuration file.
