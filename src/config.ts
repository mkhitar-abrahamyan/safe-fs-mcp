import fs from "node:fs";
import path from "node:path";

export type DeleteMode = "trash" | "deny" | "permanent";

export interface DockerActionConfig {
  /** Docker image to run the action inside (e.g. "node:22-alpine") */
  image: string;
  /** Docker network mode (default: "none" for full network isolation) */
  network?: "none" | "bridge";
  /** Mount container root filesystem read-only (default: false) */
  readOnlyRootfs?: boolean;
  /** Optional memory limit (e.g. "512m") */
  memory?: string;
  /** Optional CPU limit (e.g. "1.0") */
  cpus?: string;
}

export interface AllowedActionConfig {
  /** Executable name or absolute path (executed with shell: false) */
  command: string;
  /** Fixed arguments always passed to the command */
  args?: string[];
  /** Human-readable description shown to the AI */
  description?: string;
  /** Timeout in milliseconds (default: 30000) */
  timeoutMs?: number;
  /** Optional subdirectory relative to sandbox root */
  cwd?: string;
  /**
   * Optional allowlist of extra positional arguments the AI may pass.
   * If omitted or false, no extra args are accepted.
   */
  allowExtraArgs?: boolean;
  /**
   * Regex pattern each extra arg must match when allowExtraArgs is true.
   * Defaults to safe identifier/path chars without traversal: ^[a-zA-Z0-9._/@:-]+$
   */
  extraArgPattern?: string;
  /** Optional explicit environment variables to inject for this action */
  env?: Record<string, string>;
  /** Optional list of host env var names to pass through for this action */
  passEnv?: string[];
  /** Optional Docker isolation config: mounts only rootDir at /workspace */
  docker?: DockerActionConfig;
}

export interface NamedRootConfig {
  path: string;
  readOnly?: boolean;
  deleteMode?: DeleteMode;
}

export interface SandboxConfig {
  /** Absolute path to the primary/default allowed root directory */
  rootDir: string;
  /** Optional named roots (each with its own path and optional readOnly/deleteMode override) */
  roots?: Record<string, NamedRootConfig>;
  /** If true, all mutating tools (write, edit, move, delete, mkdir, restore) are blocked */
  readOnly: boolean;
  /** How delete_path behaves: "trash" (default), "deny", or "permanent" */
  deleteMode: DeleteMode;
  /** Maximum file size in bytes for read/write operations (default: 5 MB) */
  maxFileSizeBytes: number;
  /** Maximum depth for directory_tree / search_files (default: 10) */
  maxDepth: number;
  /** Maximum write/edit operations per session (0 = unlimited, default: 200) */
  maxWritesPerSession: number;
  /** Maximum delete operations per session (0 = unlimited, default: 50) */
  maxDeletesPerSession: number;
  /** Maximum total bytes stored in .safe-fs-trash before oldest entries are pruned (0 = unlimited, default: 100 MB) */
  maxTrashBytes: number;
  /** Block mutating files with hardlink count > 1 (default: true) */
  blockHardlinks: boolean;
  /** Respect .gitignore and .safe-fs-ignore in directory_tree and search_files (default: true) */
  respectGitignore: boolean;
  /** Redact high-confidence secrets in read/search output (default: true) */
  redactSecrets: boolean;
  /** Glob-like patterns blocked from access (matched against relative path or filename) */
  denyPatterns: string[];
  /** Optional path to append JSONL audit logs */
  auditLogPath?: string;
  /** Named allowlisted commands that run with shell: false inside rootDir */
  allowedActions: Record<string, AllowedActionConfig>;
}

export const DEFAULT_DENY_PATTERNS: string[] = [
  ".env",
  ".env.*",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "id_rsa",
  "id_ed25519",
  ".git/config",
  ".git/hooks",
  ".git/hooks/*",
];

export const TRASH_DIR_NAME = ".safe-fs-trash";

interface RawConfigFile {
  rootDir?: string;
  roots?: Record<string, NamedRootConfig>;
  readOnly?: boolean;
  deleteMode?: DeleteMode;
  maxFileSizeBytes?: number;
  maxDepth?: number;
  maxWritesPerSession?: number;
  maxDeletesPerSession?: number;
  maxTrashBytes?: number;
  blockHardlinks?: boolean;
  respectGitignore?: boolean;
  redactSecrets?: boolean;
  denyPatterns?: string[];
  allowSensitive?: boolean;
  auditLogPath?: string;
  allowedActions?: Record<string, AllowedActionConfig>;
}

function parseArgs(argv: string[]): Record<string, string | boolean> {
  const result: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const eqIdx = token.indexOf("=");
    if (eqIdx !== -1) {
      const key = token.slice(2, eqIdx);
      const value = token.slice(eqIdx + 1);
      result[key] = value;
    } else {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        result[key] = next;
        i++;
      } else {
        result[key] = true;
      }
    }
  }
  return result;
}

export function loadConfig(argv: string[] = process.argv.slice(2), env: NodeJS.ProcessEnv = process.env): SandboxConfig {
  const args = parseArgs(argv);

  let fileConfig: RawConfigFile = {};
  const configPath = (typeof args["config"] === "string" ? args["config"] : undefined) ?? env["SAFE_FS_CONFIG"];
  if (configPath) {
    const resolvedConfigPath = path.resolve(configPath);
    const raw = fs.readFileSync(resolvedConfigPath, "utf8");
    fileConfig = JSON.parse(raw) as RawConfigFile;
  }

  const rawRoots = fileConfig.roots;
  const firstNamedRootPath =
    rawRoots && Object.keys(rawRoots).length > 0 ? rawRoots[Object.keys(rawRoots)[0]].path : undefined;

  const rootDir =
    (typeof args["root"] === "string" ? args["root"] : undefined) ??
    env["SAFE_FS_ROOT"] ??
    fileConfig.rootDir ??
    firstNamedRootPath;

  if (!rootDir) {
    throw new Error(
      "Missing root directory. Pass --root <path>, set SAFE_FS_ROOT, or set rootDir/roots in --config <file>."
    );
  }

  const readOnly =
    args["read-only"] === true ||
    args["read-only"] === "true" ||
    env["SAFE_FS_READ_ONLY"] === "true" ||
    fileConfig.readOnly === true;

  const rawDeleteMode =
    (typeof args["delete-mode"] === "string" ? args["delete-mode"] : undefined) ??
    env["SAFE_FS_DELETE_MODE"] ??
    fileConfig.deleteMode ??
    "trash";

  if (rawDeleteMode !== "trash" && rawDeleteMode !== "deny" && rawDeleteMode !== "permanent") {
    throw new Error(`Invalid deleteMode "${rawDeleteMode}". Must be "trash", "deny", or "permanent".`);
  }

  const allowSensitive =
    args["allow-sensitive"] === true ||
    args["allow-sensitive"] === "true" ||
    env["SAFE_FS_ALLOW_SENSITIVE"] === "true" ||
    fileConfig.allowSensitive === true;

  const denyPatterns = allowSensitive
    ? (fileConfig.denyPatterns ?? [])
    : (fileConfig.denyPatterns ?? [...DEFAULT_DENY_PATTERNS]);

  const maxFileSizeBytes = Number(
    (typeof args["max-file-size"] === "string" ? args["max-file-size"] : undefined) ??
      env["SAFE_FS_MAX_FILE_SIZE"] ??
      fileConfig.maxFileSizeBytes ??
      5 * 1024 * 1024
  );

  if (!Number.isFinite(maxFileSizeBytes) || maxFileSizeBytes <= 0) {
    throw new Error("maxFileSizeBytes must be a positive number.");
  }

  const maxDepth = Number(
    (typeof args["max-depth"] === "string" ? args["max-depth"] : undefined) ??
      env["SAFE_FS_MAX_DEPTH"] ??
      fileConfig.maxDepth ??
      10
  );

  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new Error("maxDepth must be a positive integer.");
  }

  const maxWritesPerSession = Number(
    (typeof args["max-writes"] === "string" ? args["max-writes"] : undefined) ??
      env["SAFE_FS_MAX_WRITES"] ??
      fileConfig.maxWritesPerSession ??
      200
  );
  if (!Number.isInteger(maxWritesPerSession) || maxWritesPerSession < 0) {
    throw new Error("maxWritesPerSession must be a non-negative integer (0 for unlimited).");
  }

  const maxDeletesPerSession = Number(
    (typeof args["max-deletes"] === "string" ? args["max-deletes"] : undefined) ??
      env["SAFE_FS_MAX_DELETES"] ??
      fileConfig.maxDeletesPerSession ??
      50
  );
  if (!Number.isInteger(maxDeletesPerSession) || maxDeletesPerSession < 0) {
    throw new Error("maxDeletesPerSession must be a non-negative integer (0 for unlimited).");
  }

  const maxTrashBytes = Number(
    (typeof args["max-trash-bytes"] === "string" ? args["max-trash-bytes"] : undefined) ??
      env["SAFE_FS_MAX_TRASH_BYTES"] ??
      fileConfig.maxTrashBytes ??
      100 * 1024 * 1024
  );
  if (!Number.isFinite(maxTrashBytes) || maxTrashBytes < 0) {
    throw new Error("maxTrashBytes must be a non-negative number (0 for unlimited).");
  }

  const blockHardlinks =
    args["allow-hardlinks"] === true || env["SAFE_FS_BLOCK_HARDLINKS"] === "false"
      ? false
      : (fileConfig.blockHardlinks ?? true);

  const respectGitignore =
    args["no-gitignore"] === true || env["SAFE_FS_RESPECT_GITIGNORE"] === "false"
      ? false
      : (fileConfig.respectGitignore ?? true);

  const redactSecrets =
    args["no-redact-secrets"] === true || env["SAFE_FS_REDACT_SECRETS"] === "false"
      ? false
      : (fileConfig.redactSecrets ?? true);

  const normalizedRoots: Record<string, NamedRootConfig> | undefined = rawRoots
    ? Object.fromEntries(
        Object.entries(rawRoots).map(([name, cfg]) => [
          name,
          { ...cfg, path: path.resolve(cfg.path) },
        ])
      )
    : undefined;

  const auditLogPath =
    (typeof args["audit-log"] === "string" ? args["audit-log"] : undefined) ??
    env["SAFE_FS_AUDIT_LOG"] ??
    fileConfig.auditLogPath;

  return {
    rootDir: path.resolve(rootDir),
    ...(normalizedRoots ? { roots: normalizedRoots } : {}),
    readOnly,
    deleteMode: rawDeleteMode,
    maxFileSizeBytes,
    maxDepth,
    maxWritesPerSession,
    maxDeletesPerSession,
    maxTrashBytes,
    blockHardlinks,
    respectGitignore,
    redactSecrets,
    denyPatterns,
    auditLogPath: auditLogPath ? path.resolve(auditLogPath) : undefined,
    allowedActions: fileConfig.allowedActions ?? {},
  };
}
