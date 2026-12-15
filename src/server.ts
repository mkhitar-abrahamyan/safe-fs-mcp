import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { runAllowedAction } from "./actions.js";
import { AuditLogger } from "./audit.js";
import {
  createDirectory,
  deletePath,
  directoryTree,
  editFileContent,
  listDirectory,
  listTrash,
  movePath,
  patchFileContent,
  readFileContent,
  readImageFile,
  readMultipleFiles,
  restoreFromTrash,
  searchFiles,
  statPath,
  writeFileContent,
} from "./fs-ops.js";
import { PathSandbox, SandboxError, SandboxRegistry } from "./sandbox.js";

function okJson(data: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  };
}

function okText(text: string) {
  return {
    content: [{ type: "text" as const, text }],
  };
}

function okImage(base64: string, mimeType: string, metaText: string) {
  return {
    content: [
      { type: "image" as const, data: base64, mimeType },
      { type: "text" as const, text: metaText },
    ],
  };
}

function fail(err: unknown) {
  const message =
    err instanceof SandboxError
      ? `[${err.code}] ${err.message}`
      : err instanceof Error
        ? err.message
        : String(err);
  return {
    isError: true,
    content: [{ type: "text" as const, text: message }],
  };
}

const rootParam = z
  .string()
  .optional()
  .describe("Optional named root (when multiple roots are configured; defaults to the primary root)");

export function createSafeFsServer(
  sandboxOrRegistry: PathSandbox | SandboxRegistry,
  audit: AuditLogger
): McpServer {
  const registry =
    sandboxOrRegistry instanceof SandboxRegistry
      ? sandboxOrRegistry
      : {
          defaultRootName: "default",
          get: (rootName?: string) => {
            if (rootName && rootName !== "default") {
              throw new SandboxError("INVALID_PATH", `Unknown root "${rootName}". Available roots: default`);
            }
            return sandboxOrRegistry;
          },
          listRoots: () => [
            {
              name: "default",
              isDefault: true,
              rootDir: sandboxOrRegistry.rootRealPath,
              readOnly: sandboxOrRegistry.config.readOnly,
              deleteMode: sandboxOrRegistry.config.deleteMode,
              sessionStats: sandboxOrRegistry.getSessionStats(),
            },
          ],
        };

  const server = new McpServer({
    name: "safe-fs-mcp",
    version: "1.0.0",
  });

  function audited<TArgs, TResult>(
    toolName: string,
    getTarget: (args: TArgs) => string | undefined,
    handler: (args: TArgs) => Promise<TResult> | TResult
  ) {
    return async (args: TArgs) => {
      const target = getTarget(args);
      try {
        const result = await handler(args);
        audit.log({ tool: toolName, status: "ok", target });
        return result;
      } catch (err) {
        const status = err instanceof SandboxError ? "denied" : "error";
        const detail = err instanceof Error ? err.message : String(err);
        audit.log({ tool: toolName, status, target, detail });
        return fail(err);
      }
    };
  }

  server.tool(
    "get_sandbox_info",
    "Returns the active sandbox configuration: allowed root directories, per-root permissions, policies, and configured allowlisted actions.",
    {},
    audited("get_sandbox_info", () => undefined, () => {
      const primary = registry.get();
      const actions = Object.entries(primary.config.allowedActions).map(([name, cfg]) => ({
        name,
        description: cfg.description ?? `${cfg.command} ${(cfg.args ?? []).join(" ")}`.trim(),
        backend: cfg.docker ? `docker (${cfg.docker.image}, network=${cfg.docker.network ?? "none"})` : "host",
        allowExtraArgs: Boolean(cfg.allowExtraArgs),
      }));
      return okJson({
        defaultRoot: registry.defaultRootName,
        roots: registry.listRoots(),
        maxFileSizeBytes: primary.config.maxFileSizeBytes,
        maxDepth: primary.config.maxDepth,
        maxWritesPerSession: primary.config.maxWritesPerSession,
        maxDeletesPerSession: primary.config.maxDeletesPerSession,
        maxTrashBytes: primary.config.maxTrashBytes,
        blockHardlinks: primary.config.blockHardlinks,
        respectGitignore: primary.config.respectGitignore,
        redactSecrets: primary.config.redactSecrets,
        denyPatterns: primary.config.denyPatterns,
        allowedActions: actions,
      });
    })
  );

  server.tool(
    "list_directory",
    "Lists files and folders inside a directory within the sandbox root.",
    {
      path: z.string().default(".").describe("Relative path inside the sandbox root (defaults to '.')"),
      root: rootParam,
    },
    audited("list_directory", (a) => a.path, ({ path, root }) => {
      const sb = registry.get(root);
      const entries = listDirectory(sb, path);
      return okJson({ root: root ?? registry.defaultRootName, path, entries });
    })
  );

  server.tool(
    "directory_tree",
    "Returns a recursive tree view of a directory inside the sandbox root (respects .gitignore and .safe-fs-ignore).",
    {
      path: z.string().default(".").describe("Relative path inside the sandbox root"),
      maxDepth: z.number().int().min(1).max(20).optional().describe("Maximum traversal depth"),
      maxEntries: z.number().int().min(1).max(2000).default(500).describe("Maximum entries to return"),
      root: rootParam,
    },
    audited("directory_tree", (a) => a.path, ({ path, maxDepth, maxEntries, root }) => {
      const sb = registry.get(root);
      const result = directoryTree(sb, path, maxDepth, maxEntries);
      const footer = result.truncated ? "\n\n[truncated: maxEntries reached]" : "";
      return okText(result.tree + footer);
    })
  );

  server.tool(
    "stat_path",
    "Returns metadata (exists, type, size, modifiedAt, createdAt) for a path strictly inside the sandbox root.",
    {
      path: z.string().describe("Relative path inside the sandbox root"),
      root: rootParam,
    },
    audited("stat_path", (a) => a.path, ({ path, root }) => {
      return okJson(statPath(registry.get(root), path));
    })
  );

  server.tool(
    "read_file",
    "Reads a UTF-8 text file strictly inside the sandbox root (with secret redaction enabled by default). Supports optional 1-based line range.",
    {
      path: z.string().describe("Relative path to the file inside the sandbox root"),
      startLine: z.number().int().min(1).optional().describe("Optional 1-based start line"),
      endLine: z.number().int().min(1).optional().describe("Optional 1-based end line (inclusive)"),
      root: rootParam,
    },
    audited("read_file", (a) => a.path, ({ path, startLine, endLine, root }) => {
      return okJson(readFileContent(registry.get(root), path, startLine, endLine));
    })
  );

  server.tool(
    "read_image",
    "Reads an image file (.png, .jpg, .jpeg, .webp, .gif) strictly inside the sandbox root and returns an MCP image block.",
    {
      path: z.string().describe("Relative path to the image file inside the sandbox root"),
      root: rootParam,
    },
    audited("read_image", (a) => a.path, ({ path, root }) => {
      const img = readImageFile(registry.get(root), path);
      return okImage(
        img.base64,
        img.mimeType,
        JSON.stringify({ path: img.path, mimeType: img.mimeType, sizeBytes: img.sizeBytes })
      );
    })
  );

  server.tool(
    "read_multiple_files",
    "Reads up to 20 UTF-8 text files inside the sandbox root in a single call. Individual failures return per-file errors without aborting the batch.",
    {
      paths: z.array(z.string()).min(1).max(20).describe("List of relative file paths inside the sandbox root"),
      root: rootParam,
    },
    audited("read_multiple_files", (a) => `${a.paths.length} files`, ({ paths, root }) => {
      return okJson({ files: readMultipleFiles(registry.get(root), paths) });
    })
  );

  server.tool(
    "search_files",
    "Searches file names or text contents strictly inside the sandbox root (respects .gitignore/.safe-fs-ignore and redacts secrets).",
    {
      query: z.string().min(1).describe("Substring or regex pattern to search for"),
      path: z.string().default(".").describe("Relative directory to search within"),
      searchContent: z.boolean().default(false).describe("If true, searches inside file text instead of file names"),
      isRegex: z.boolean().default(false).describe("Treat query as a case-insensitive regular expression"),
      include: z.string().optional().describe("Optional glob filter for file names/paths (e.g. '*.ts' or 'src/*.json')"),
      contextLines: z.number().int().min(0).max(5).default(0).describe("Number of context lines before/after each content match"),
      maxResults: z.number().int().min(1).max(500).default(100).describe("Maximum number of matches to return"),
      root: rootParam,
    },
    audited(
      "search_files",
      (a) => a.path,
      ({ query, path, searchContent, isRegex, include, contextLines, maxResults, root }) => {
        const result = searchFiles(registry.get(root), query, {
          targetPath: path,
          searchContent,
          isRegex,
          include,
          contextLines,
          maxResults,
        });
        return okJson(result);
      }
    )
  );

  server.tool(
    "write_file",
    "Atomically creates or overwrites a UTF-8 text file strictly inside the sandbox root. Supports optional expectedHash (from read_file) to prevent clobbering concurrent edits.",
    {
      path: z.string().describe("Relative path to the file inside the sandbox root"),
      content: z.string().describe("Full file content to write"),
      createParents: z.boolean().default(true).describe("Create parent directories inside root if missing"),
      dryRun: z.boolean().default(false).describe("Validate and preview without modifying disk"),
      expectedHash: z.string().optional().describe("Optional sha256 (or >=8 char prefix) from read_file for optimistic concurrency"),
      root: rootParam,
    },
    audited("write_file", (a) => a.path, ({ path, content, createParents, dryRun, expectedHash, root }) => {
      return okJson(writeFileContent(registry.get(root), path, content, createParents, dryRun, expectedHash));
    })
  );

  server.tool(
    "edit_file",
    "Atomically replaces exact matching text inside an existing file strictly within the sandbox root and returns a compact unified diff. Supports optional expectedHash.",
    {
      path: z.string().describe("Relative path to the file inside the sandbox root"),
      oldText: z.string().min(1).describe("Exact text to find"),
      newText: z.string().describe("Replacement text"),
      replaceAll: z.boolean().default(false).describe("Replace all occurrences instead of requiring a unique match"),
      dryRun: z.boolean().default(false).describe("Validate match count and return diff preview without modifying disk"),
      expectedHash: z.string().optional().describe("Optional sha256 (or >=8 char prefix) from read_file for optimistic concurrency"),
      root: rootParam,
    },
    audited("edit_file", (a) => a.path, ({ path, oldText, newText, replaceAll, dryRun, expectedHash, root }) => {
      return okJson(editFileContent(registry.get(root), path, oldText, newText, replaceAll, dryRun, expectedHash));
    })
  );

  server.tool(
    "patch_file",
    "Atomically applies multiple sequential search-and-replace edits to a single file (all-or-nothing) and returns one combined unified diff.",
    {
      path: z.string().describe("Relative path to the file inside the sandbox root"),
      edits: z
        .array(
          z.object({
            oldText: z.string().min(1).describe("Exact text to find"),
            newText: z.string().describe("Replacement text"),
            replaceAll: z.boolean().optional().describe("Replace all occurrences for this edit"),
          })
        )
        .min(1)
        .max(50)
        .describe("Ordered list of edits to apply atomically"),
      dryRun: z.boolean().default(false).describe("Validate all edits and return diff preview without modifying disk"),
      expectedHash: z.string().optional().describe("Optional sha256 (or >=8 char prefix) from read_file"),
      root: rootParam,
    },
    audited("patch_file", (a) => a.path, ({ path, edits, dryRun, expectedHash, root }) => {
      return okJson(patchFileContent(registry.get(root), path, edits, dryRun, expectedHash));
    })
  );

  server.tool(
    "create_directory",
    "Creates a directory (and any missing parent directories) strictly inside the sandbox root.",
    {
      path: z.string().describe("Relative path of the directory to create"),
      root: rootParam,
    },
    audited("create_directory", (a) => a.path, ({ path, root }) => {
      return okJson(createDirectory(registry.get(root), path));
    })
  );

  server.tool(
    "move_file",
    "Moves or renames a file or directory strictly inside the same sandbox root. Cannot move the root directory itself.",
    {
      source: z.string().describe("Relative source path inside the sandbox root"),
      destination: z.string().describe("Relative destination path inside the sandbox root"),
      root: rootParam,
    },
    audited("move_file", (a) => `${a.source} -> ${a.destination}`, ({ source, destination, root }) => {
      return okJson(movePath(registry.get(root), source, destination));
    })
  );

  server.tool(
    "delete_path",
    "Deletes a file or directory strictly inside the sandbox root according to deleteMode (default: soft-delete to .safe-fs-trash). Never deletes the root directory itself.",
    {
      path: z.string().describe("Relative path to delete inside the sandbox root"),
      root: rootParam,
    },
    audited("delete_path", (a) => a.path, ({ path, root }) => {
      return okJson(deletePath(registry.get(root), path));
    })
  );

  server.tool(
    "list_trash",
    "Lists soft-deleted items currently stored in .safe-fs-trash.",
    {
      root: rootParam,
    },
    audited("list_trash", (a) => a.root, ({ root }) => {
      return okJson({ items: listTrash(registry.get(root)) });
    })
  );

  server.tool(
    "restore_from_trash",
    "Restores a previously soft-deleted file or directory from .safe-fs-trash back to its original path.",
    {
      trashId: z.string().min(1).describe("The trashId returned by delete_path or list_trash"),
      root: rootParam,
    },
    audited("restore_from_trash", (a) => a.trashId, ({ trashId, root }) => {
      return okJson(restoreFromTrash(registry.get(root), trashId));
    })
  );

  server.tool(
    "run_action",
    "Runs a pre-configured allowlisted action (defined in safe-fs.config.json) with shell=false locked to the sandbox root. Arbitrary commands are never allowed.",
    {
      action: z.string().min(1).describe("Name of the allowlisted action (call get_sandbox_info to see available actions)"),
      extraArgs: z.array(z.string()).default([]).describe("Optional extra arguments (only accepted if the action explicitly allows them)"),
      root: rootParam,
    },
    audited("run_action", (a) => a.action, async ({ action, extraArgs, root }) => {
      const result = await runAllowedAction(registry.get(root), action, extraArgs);
      return okJson(result);
    })
  );

  return server;
}
