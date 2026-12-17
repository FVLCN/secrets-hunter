# Run a Scan

Secrets Hunter can scan files on disk, content served by a domain you control, and changes introduced in Git commits. The examples below use the same sample API key to show what each scan finds and where it found it.

These examples use the Secrets Hunter CLI installed on your machine. If you installed it in a virtual environment, activate that environment before starting.

## Scan local files

From an empty project directory, create `${walkthrough_path}` with this sample configuration:

```javascript
${walkthrough_source}
```

Run a scan from the project root.

```bash
${walkthrough_current_command}
```

**Finding**

```text
${walkthrough_finding}
```

> By default, Secrets Hunter scans the current directory.

To narrow the scan, choose a file or directory explicitly.

| Task | Command |
|---|---|
| Scan one file | `${walkthrough_file_command}` |
| Scan a directory | `${walkthrough_directory_command}` |

File scans report paths relative to the file’s parent directory. Directory scans report paths relative to the selected directory.

## Scan a domain

A domain scan checks commonly exposed paths and scans the text it receives. Secrets Hunter follows redirects, including redirects to other hosts.

> [!WARNING]
> Only scan hosts you control or have permission to assess, including redirect destinations.

You can try it locally with the original `${walkthrough_path}` sample.

From the project root, start the server in one terminal. On Windows, substitute `py` or `python` for `${python_command}`.

```bash
${walkthrough_serve_command}
```

Leave the server running and open a second terminal. If you used a virtual environment for the first scan, activate that same environment in the new terminal. Then scan the local server.

```bash
${walkthrough_domain_command}
```

> Expect `404` messages in the server terminal. Secrets Hunter checks a predefined list of paths, and the example serves only the sample file.

**Finding excerpt**

```text
${walkthrough_http_excerpt}
```

The finding identifies the URL that served the key and the line in the response. Stop the example server with `Ctrl+C`.

## Scan Git history

A working-tree scan can come back clean even when a credential is still in Git history. To try this in a scratch repository, start a branch from `${walkthrough_base}`, commit the sample file above, then remove the API key and commit again.

> Git history scans report findings on added lines in selected non-merge commits. To check for credentials introduced during conflict resolution, run `${walkthrough_current_command}` from the repository root with the merge commit checked out.

From the scratch directory containing `${walkthrough_path}`, initialize the repository and commit the sample. Git uses your configured name and email for these commits.

```bash
${walkthrough_git_setup_commands}
```

Replace the contents of `${walkthrough_path}` with this line:

```javascript
${walkthrough_clean_source}
```

Commit the change:

```bash
${walkthrough_git_removal_commands}
```

Here’s the history of the example branch. Your commit hashes may differ.

```bash
${walkthrough_git_log_command}
```

```text
${walkthrough_git_log}
```

At the second commit, `${walkthrough_current_command}` finds no candidates. Scan the commits on the branch to find where the key was introduced:

```bash
${walkthrough_branch_command}
```

**Finding excerpt**

```text
${walkthrough_git_excerpt}
```

The `Commit` field identifies the commit whose diff contains the matching line. In this example, that’s the commit that introduced the key.

To scan a pull request, check out its branch and run the command from the repository root. Replace `${walkthrough_base}` with an up-to-date reference to the base branch, such as `origin/${walkthrough_base}`.

| Task | Command |
|---|---|
| Scan only the introducing commit in this example | `${walkthrough_single_commit_command}` |
| Scan up to ${walkthrough_limit} commits reachable from `HEAD` | `${walkthrough_recent_command}` |
