# safe-fs-mcp

A strict, root-jailed Model Context Protocol (MCP) server for AI file access and allowlisted project actions. Designed so an AI cannot escape its assigned folder, delete the root directory, follow symlinks outside the folder, or run arbitrary shell commands.

## Security Guarantees

- **Strict path containment:** Resolves canonical `realpath` for all existing ancestors and symlinks/junctions; blocks `..` traversal, sibling prefix tricks (`C:\proj` vs `C:\proj-secret`), UNC/device paths (`\\?\`, `\\server\share`), drive-relative paths (`C:foo`), and null bytes.
- **Root directory protection:** Refuses to start on a filesystem root (`C:\`, `/`) and blocks deleting, moving, or overwriting the sandbox root itself.
- **Safe deletion by default (`deleteMode: "trash"`):** Soft-deletes into `<root>/.safe-fs-trash/` with restore support (`restore_from_trash`), or disable deletes completely with `--delete-mode deny`.
- **Sensitive file protection & secret redaction:** Blocks `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `.git/config`, and `.git/hooks/*` by default, and automatically redacts leaked tokens/keys (`ghp_...`, `AKIA...`, `sk-...`, private key blocks) from `read_file` and `search_files` output.
- **Multi-root with per-root permissions:** Configure a single `--root` or multiple named `roots` in `safe-fs.config.json` (e.g., `app` read-write + `docs` read-only).
- **No arbitrary shell execution, env scrubbing & optional Docker isolation:** `run_action` only executes explicitly pre-configured commands from `safe-fs.config.json` with `shell: false`, `cwd` locked to the root, timeouts, output caps, a scrubbed environment allowlist, and optional per-action Docker execution (`network: "none"`, mounting only `rootDir` at `/workspace`).
- **Atomic writes, hardlink guard, optimistic concurrency & session quotas:** Writes use temp-file + atomic rename, reject hardlinked files (`nlink > 1`) by default, support `expectedHash` (`sha256` from `read_file`) to prevent clobbering concurrent IDE edits, return compact unified diffs on `edit_file`, and enforce configurable session write/delete quotas.
- **Trash size cap:** `.safe-fs-trash/` automatically prunes oldest entries when exceeding `maxTrashBytes` (default 100 MB).
- **Nested `.gitignore` & `.safe-fs-ignore`:** `directory_tree` and `search_files` respect root and subdirectory `.gitignore` and `.safe-fs-ignore` rules by default.
- **Optional audit log:** Append JSONL logs of every allowed/denied tool call via `--audit-log`.

> **Important:** An MCP server only governs calls made through it. In your AI client, disable built-in terminal/filesystem tools if you want `safe-fs-mcp` to be the sole gateway to your repo.

## Build & Test

```bash
npm install
npm run build
npm test
```

## Usage

### Option 1: CLI flags & helper commands

Install globally on your machine so `safe-fs-mcp` is available from anywhere:

```bash
npm link
```

Generate a starter config for a new repo:

```bash
safe-fs-mcp init-config safe-fs.config.json --root "C:/path/to/your/ai-repo"
```

Inspect an audit log summary (total calls, denied escape attempts, top targets):

```bash
safe-fs-mcp audit-summary C:/path/to/logs/safe-fs-audit.jsonl
```

Or run directly with CLI flags:

```bash
node dist/index.js --root "C:/path/to/your/ai-repo" --delete-mode trash
```

Available flags (also supported via environment variables):

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--root <dir>` | `SAFE_FS_ROOT` | *(required)* | Single allowed root directory |
| `--config <file>` | `SAFE_FS_CONFIG` | — | Path to JSON config file (see `safe-fs.config.example.json`) |
| `--delete-mode <mode>` | `SAFE_FS_DELETE_MODE` | `trash` | `trash`, `deny`, or `permanent` |
| `--read-only` | `SAFE_FS_READ_ONLY` | `false` | Block all write/edit/move/delete/mkdir/restore tools |
| `--allow-sensitive` | `SAFE_FS_ALLOW_SENSITIVE` | `false` | Disable default `.env` / key / `.git/hooks` deny patterns |
| `--no-gitignore` | `SAFE_FS_RESPECT_GITIGNORE=false` | `true` | Disable `.gitignore` / `.safe-fs-ignore` filtering in tree/search |
| `--no-redact-secrets` | `SAFE_FS_REDACT_SECRETS=false` | `true` | Disable automatic secret redaction on read/search output |
| `--max-file-size <bytes>` | `SAFE_FS_MAX_FILE_SIZE` | `5242880` | Max file size in bytes (5 MB) |
| `--max-depth <n>` | `SAFE_FS_MAX_DEPTH` | `10` | Max recursion depth for tree/search |
| `--max-writes <n>` | `SAFE_FS_MAX_WRITES` | `200` | Max write/edit calls per session (`0` = unlimited) |
| `--max-deletes <n>` | `SAFE_FS_MAX_DELETES` | `50` | Max delete calls per session (`0` = unlimited) |
| `--max-trash-bytes <n>` | `SAFE_FS_MAX_TRASH_BYTES` | `104857600` | Max `.safe-fs-trash` size in bytes before auto-prune (`0` = unlimited) |
| `--allow-hardlinks` | `SAFE_FS_BLOCK_HARDLINKS=false` | `false` | Allow editing files with hardlink count > 1 |
| `--audit-log <file>` | `SAFE_FS_AUDIT_LOG` | — | JSONL audit log file path |
| `-h, --help` | — | — | Show CLI help |
| `-v, --version` | — | — | Show version |

### Option 2: MCP Client Configuration

Add this to your MCP client config (e.g. Claude Desktop, Cursor, or Antigravity MCP config):

```json
{
  "mcpServers": {
    "safe-fs": {
      "command": "node",
      "args": [
        "/path/to/safe-fs-mcp/dist/index.js",
        "--root",
        "/path/to/your/ai-repo",
        "--delete-mode",
        "trash"
      ]
    }
  }
}
```

Or point to a config file (needed when configuring `allowedActions`):

```json
{
  "mcpServers": {
    "safe-fs": {
      "command": "node",
      "args": [
        "/path/to/safe-fs-mcp/dist/index.js",
        "--config",
        "/path/to/safe-fs.config.json"
      ]
    }
  }
}
```

## Exposed MCP Tools

- `get_sandbox_info` — Inspect active root, policies, session stats, and allowlisted actions
- `list_directory` — List entries inside a folder
- `directory_tree` — Recursive tree view (respects `.gitignore`, skips `node_modules`, `.git`, `.safe-fs-trash`)
- `stat_path` — Inspect path existence, type, size, and timestamps
- `read_file` — Read UTF-8 text file (supports `startLine` / `endLine`, returns `sha256`, redacts secrets)
- `read_image` — Read `.png` / `.jpg` / `.jpeg` / `.webp` / `.gif` and return an MCP image block
- `read_multiple_files` — Batch-read up to 20 files in one call
- `search_files` — Search file names or file contents (supports `isRegex`, `include` glob, `contextLines`, `.gitignore`, and secret redaction)
- `write_file` — Atomically create or overwrite a file inside root (supports `dryRun` and `expectedHash`)
- `edit_file` — Atomically replace exact text inside a file (supports `dryRun`, `expectedHash`, returns unified diff)
- `patch_file` — Atomically apply multiple sequential edits to a single file (all-or-nothing, returns combined diff)
- `create_directory` — Create a directory inside root
- `move_file` — Move/rename strictly inside root
- `delete_path` — Delete according to `deleteMode` (soft-delete by default; never deletes root)
- `list_trash` — List soft-deleted items
- `restore_from_trash` — Restore a soft-deleted item by `trashId`
- `run_action` — Execute a pre-configured allowlisted action (`shell: false`, scrubbed env)
