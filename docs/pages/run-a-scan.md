# Run a Scan

Secrets Hunter can scan files on disk, content served by a domain you control, and changes introduced in Git commits. The examples below use the same sample API key to show what each scan finds and where it found it.

These examples use the Secrets Hunter CLI installed on your machine. If you installed it in a virtual environment, activate that environment before starting.

## Scan local files

From an empty project directory, create `src/config.js` with this sample configuration:

```javascript
const config = {
apiKey: "e61250249e13453896fd938ce13ba05f",
};
```

Run a scan from the project root.

```bash
secrets-hunter scan
```

**Finding**

```text
[1] Hardcoded apiKey at src/config.js:2
    Value:      ***MASKED***
    Confidence: 85% [HIGH]
    Name:       apiKey
    Context:    ***MASKED***
    Decision:   Report — credential evidence with hash-shaped value
    Facts:
      Hash-shaped value (MD5 shape)
      High entropy in value (3.78 bits/char >= 3.00 hex threshold)
    Matched:
      auth_system_target [strong]
          Name: api
      key_credential [strong]
          Name: api_key, key
```

> By default, Secrets Hunter scans the current directory.

To narrow the scan, choose a file or directory explicitly.

| Task | Command |
|---|---|
| Scan one file | `secrets-hunter scan --source file --target src/config.js` |
| Scan a directory | `secrets-hunter scan --source directory --target src` |

File scans report paths relative to the file’s parent directory. Directory scans report paths relative to the selected directory.

## Scan a domain

A domain scan checks commonly exposed paths and scans the text it receives. Secrets Hunter follows redirects, including redirects to other hosts.

> [!WARNING]
> Only scan hosts you control or have permission to assess, including redirect destinations.

You can try it locally with the original `src/config.js` sample.

From the project root, start the server in one terminal. On Windows, substitute `py` or `python` for `python3`.

```bash
python3 -m http.server 8765 --bind 127.0.0.1 --directory src
```

Leave the server running and open a second terminal. If you used a virtual environment for the first scan, activate that same environment in the new terminal. Then scan the local server.

```bash
secrets-hunter scan --source domain --target http://127.0.0.1:8765
```

> Expect `404` messages in the server terminal. Secrets Hunter checks a predefined list of paths, and the example serves only the sample file.

**Finding excerpt**

```text
[1] Hardcoded apiKey at http://127.0.0.1:8765/config.js:2
    Confidence: 85% [HIGH]
    Decision:   Report — credential evidence with hash-shaped value
    URL:        http://127.0.0.1:8765/config.js
```

The finding identifies the URL that served the key and the line in the response. Stop the example server with `Ctrl+C`.

## Scan Git history

A working-tree scan can come back clean even when a credential is still in Git history. To try this in a scratch repository, start a branch from `main`, commit the sample file above, then remove the API key and commit again.

> Git history scans report findings on added lines in selected non-merge commits. To check for credentials introduced during conflict resolution, run `secrets-hunter scan` from the repository root with the merge commit checked out.

From the scratch directory containing `src/config.js`, initialize the repository and commit the sample. Git uses your configured name and email for these commits.

```bash
git init --template= --object-format=sha1 -b main
git commit --allow-empty -m 'Start project'
git switch -c feature
git add -- src/config.js
git commit -m 'Add site configuration'
```

Replace the contents of `src/config.js` with this line:

```javascript
const config = {};
```

Commit the change:

```bash
git add -- src/config.js
git commit -m 'Remove example key'
```

Here’s the history of the example branch. Your commit hashes may differ.

```bash
git log --oneline --reverse main..HEAD
```

```text
7d683fd Add site configuration
63341a5 Remove example key
```

At the second commit, `secrets-hunter scan` finds no candidates. Scan the commits on the branch to find where the key was introduced:

```bash
secrets-hunter scan --source git --revset main..HEAD
```

**Finding excerpt**

```text
[1] Hardcoded apiKey at src/config.js:2
    Confidence: 85% [HIGH]
    Decision:   Report — credential evidence with hash-shaped value
    Commit:     7d683fd50ff9cd98c633e72aa213ae64e938b376
```

The `Commit` field identifies the commit whose diff contains the matching line. In this example, that’s the commit that introduced the key.

To scan a pull request, check out its branch and run the command from the repository root. Replace `main` with an up-to-date reference to the base branch, such as `origin/main`.

| Task | Command |
|---|---|
| Scan only the introducing commit in this example | `secrets-hunter scan --source git --revset 'HEAD~1^!'` |
| Scan up to 20 commits reachable from `HEAD` | `secrets-hunter scan --source git --revset HEAD --max-count 20` |
