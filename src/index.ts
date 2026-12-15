#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AuditLogger, summarizeAuditLog } from "./audit.js";
import { loadConfig } from "./config.js";
import { PathSandbox, SandboxRegistry } from "./sandbox.js";
import { createSafeFsServer } from "./server.js";

const VERSION = "1.0.0";

const HELP_TEXT = `safe-fs-mcp v${VERSION}
Strict root-jailed MCP server for safe AI file access and allowlisted actions.

Usage:
  safe-fs-mcp --root <dir> [options]
  safe-fs-mcp --config <file>
  safe-fs-mcp init-config [output-file] [--root <dir>]
  safe-fs-mcp audit-summary <audit-log-file>

Options:
  --root <dir>             Single allowed root directory (or SAFE_FS_ROOT)
  --config <file>          Path to JSON config file (or SAFE_FS_CONFIG)
  --delete-mode <mode>     trash (default) | deny | permanent
  --read-only              Block all write/edit/move/delete/mkdir/restore tools
  --allow-sensitive        Disable default .env / key / .git/hooks deny patterns
  --no-gitignore           Do not filter .gitignore entries in tree/search
  --no-redact-secrets      Disable automatic secret redaction on read/search
  --max-file-size <bytes>  Max file size in bytes (default: 5242880)
  --max-depth <n>          Max traversal depth (default: 10)
  --max-writes <n>         Max writes/edits per session, 0=unlimited (default: 200)
  --max-deletes <n>        Max deletes per session, 0=unlimited (default: 50)
  --max-trash-bytes <n>    Max trash size in bytes before auto-prune (default: 100MB)
  --allow-hardlinks        Allow editing files with hardlink count > 1
  --audit-log <file>       Path to append JSONL audit logs
  -h, --help               Show this help message
  -v, --version            Show version
`;

function handleInitConfig(argv: string[]): void {
  const outputPath = path.resolve(argv[1] && !argv[1].startsWith("--") ? argv[1] : "safe-fs.config.json");
  const rootIdx = argv.indexOf("--root");
  const rootDir =
    rootIdx !== -1 && argv[rootIdx + 1] ? path.resolve(argv[rootIdx + 1]) : process.cwd();

  if (fs.existsSync(outputPath)) {
    console.error(`Refusing to overwrite existing file: ${outputPath}`);
    process.exit(1);
  }

  const starter = {
    rootDir: rootDir.replace(/\\/g, "/"),
    readOnly: false,
    deleteMode: "trash",
    maxFileSizeBytes: 5 * 1024 * 1024,
    maxDepth: 10,
    maxWritesPerSession: 200,
    maxDeletesPerSession: 50,
    maxTrashBytes: 100 * 1024 * 1024,
    blockHardlinks: true,
    respectGitignore: true,
    redactSecrets: true,
    allowedActions: {
      git_status: {
        command: "git",
        args: ["status", "--short"],
        description: "Show git working tree status",
        timeoutMs: 10000,
      },
      test: {
        command: "npm",
        args: ["test"],
        description: "Run project tests",
        timeoutMs: 60000,
      },
    },
  };

  fs.writeFileSync(outputPath, JSON.stringify(starter, null, 2) + "\n", "utf8");
  console.log(`Created ${outputPath} pointing to rootDir="${starter.rootDir}"`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);

  if (argv.includes("-h") || argv.includes("--help")) {
    console.log(HELP_TEXT);
    return;
  }

  if (argv.includes("-v") || argv.includes("--version")) {
    console.log(VERSION);
    return;
  }

  if (argv[0] === "init-config") {
    handleInitConfig(argv);
    return;
  }

  if (argv[0] === "audit-summary") {
    const logFile = argv[1];
    if (!logFile) {
      console.error("Usage: safe-fs-mcp audit-summary <audit-log-file>");
      process.exit(1);
    }
    const summary = summarizeAuditLog(path.resolve(logFile));
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  const config = loadConfig(argv);
  const registry = new SandboxRegistry(config);
  const audit = new AuditLogger(config.auditLogPath);
  const server = createSafeFsServer(registry, audit);

  const transport = new StdioServerTransport();
  await server.connect(transport);

  const rootSummary = registry
    .listRoots()
    .map((r) => `${r.name}="${r.rootDir}"(${r.readOnly ? "ro" : "rw"})`)
    .join(", ");

  // Log startup info to stderr only (stdout is reserved for MCP JSON-RPC)
  console.error(
    `[safe-fs-mcp] Running on stdio | roots=[${rootSummary}] | deleteMode=${config.deleteMode}`
  );
}

main().catch((err) => {
  console.error("[safe-fs-mcp] Fatal error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
