# Configuration Reference

Secrets Hunter uses TOML configuration files to control which files, extensions and directories to exclude from directory and Git scans.

The scanner starts with its packaged defaults. Pass one or more files with `${cli_scan_config_flag}` to add or remove entries for a single command. Secrets Hunter does not automatically discover configuration files in your project.

> User configuration supports only ignore settings. Detection patterns, semantic rules and model thresholds are managed by the scanner. For command-line options such as entropy thresholds and minimum confidence, see the [CLI Reference](${page_cli_reference_url}).

## Supported settings

All settings are optional and accept arrays of strings.

| Setting | Description |
|---|---|
${configuration_settings}

### Example configuration

Save the following as `${configuration_team_filename}`.

```toml
${configuration_team_source}
```

This configuration removes the default exclusions for `CHANGELOG.md`, the `.lock` extension and directories named `build`. It also excludes files named `generated.json`, files with the `.map` extension and directories named `vendor`.

Run the following command from the project root to apply these settings.

```bash
${configuration_team_command}
```

The CLI requires an existing UTF-8 encoded `.toml` file. Relative configuration paths are resolved from the current working directory, even when you specify a different scan target.

> Place `remove_ignore_*` settings before `[ignore]`. Otherwise, TOML treats them as members of the `ignore` table, where they have no effect.

## How matching works

Use literal names and extensions. Secrets Hunter does not interpret glob patterns, regular expressions or directory paths in ignore lists.

| Setting | Example | Matches | Does not match |
|---|---|---|---|
${configuration_matches}

Filenames and directory names are case-sensitive. Extension matching is case-insensitive.

### File extensions

Include the leading dot when specifying an extension. Secrets Hunter compares the final suffix of the filename.

| Filename | Extension |
|---|---|
${configuration_extensions}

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

Run `${cli_showconfig}` without a configuration file to inspect the packaged defaults.

```bash
${configuration_default_command}
```

```text
${configuration_default_output}
```

## Combining configuration files

Secrets Hunter applies configuration files in the order supplied. In each file, it first removes the entries listed in `remove_ignore_*` and then appends the entries from `[ignore]`.

After processing all files, the scanner removes exact duplicates, preserving the first occurrence of each remaining entry. An empty array leaves the existing list unchanged.

Removal requires an exact match, including capitalization. Removing `.LOCK` leaves the packaged `.lock` entry in place, even though extension matching during a scan is case-insensitive.

### Overriding team settings

Suppose your team uses `${configuration_team_filename}` from the earlier example, but you want to include vendored dependencies in a local scan.

Save the following as `${configuration_local_filename}`.

```toml
${configuration_local_source}
```

Apply the local configuration after the team configuration.

```bash
${configuration_local_command}
```

Inspect the resulting directory settings.

```bash
${configuration_dirs_command}
```

```text
${configuration_dirs_output}
```

Both `build` and `vendor` are now absent from the ignored directories. Reversing the configuration order changes the result.

| Configuration order | `build` | `vendor` |
|---|---|---|
${configuration_order_rows}

## Which files are scanned?

To reproduce this example, start in an empty directory with `${configuration_team_filename}` and `${configuration_local_filename}` from above. Create each file listed in the table below with the same line of synthetic data.

```text
${configuration_assignment}
```

Run the three scans from the directory containing `${configuration_directory}/`. Each command saves its report outside the scan target.

```bash
${configuration_scan_commands}
```

| File | Defaults | Team | Team + local |
|---|---|---|---|
${configuration_scan_rows}

The first two scans examine the same number of files, but different files.

Ignored files are excluded before scanning begins. They do not appear in `scan.skips` or contribute to the scan's item counts. See [Working with Reports](${page_working_with_reports_url}) for how to interpret scan coverage.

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
${configuration_file_command}
```

```text
${configuration_file_finding}
```

The explicit file target bypasses ignore settings. The scanner still checks whether the target is a regular text file.

### Scanning an ignored directory

When you select a directory directly, it becomes the scan root. Directory ignore rules apply to paths underneath that root.

```bash
${configuration_root_command}
```

```text
${configuration_root_finding}
```

Git scans continue to evaluate repository-relative paths even when the target is a particular file or subdirectory.

## Configuration errors

| Problem | Example | Result |
|---|---|---|
${configuration_errors}

Use `${cli_showconfig}` to verify the effective settings before relying on a configuration file.
