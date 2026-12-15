import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { buildDockerArgs, buildScrubbedEnv, runAllowedAction } from "../actions.js";
import { AuditLogger, summarizeAuditLog } from "../audit.js";
import { DEFAULT_DENY_PATTERNS, SandboxConfig } from "../config.js";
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
} from "../fs-ops.js";
import { PathSandbox, SandboxError, SandboxRegistry } from "../sandbox.js";

function makeConfig(rootDir: string, overrides: Partial<SandboxConfig> = {}): SandboxConfig {
  return {
    rootDir,
    readOnly: false,
    deleteMode: "trash",
    maxFileSizeBytes: 1024 * 1024,
    maxDepth: 8,
    maxWritesPerSession: 200,
    maxDeletesPerSession: 50,
    maxTrashBytes: 100 * 1024 * 1024,
    blockHardlinks: true,
    respectGitignore: true,
    redactSecrets: true,
    denyPatterns: [...DEFAULT_DENY_PATTERNS],
    allowedActions: {},
    ...overrides,
  };
}

function expectSandboxError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => err instanceof SandboxError && err.code === expectedCode,
    `Expected SandboxError with code ${expectedCode}`
  );
}

describe("PathSandbox security boundaries", () => {
  let tempBase: string;
  let rootDir: string;
  let siblingDir: string;
  let sandbox: PathSandbox;

  before(() => {
    tempBase = fs.mkdtempSync(path.join(os.tmpdir(), "safe-fs-mcp-test-"));
    rootDir = path.join(tempBase, "project");
    siblingDir = path.join(tempBase, "project-secret");
    fs.mkdirSync(rootDir, { recursive: true });
    fs.mkdirSync(siblingDir, { recursive: true });
    fs.writeFileSync(path.join(siblingDir, "secret.txt"), "top secret", "utf8");
    sandbox = new PathSandbox(makeConfig(rootDir));
  });

  after(() => {
    fs.rmSync(tempBase, { recursive: true, force: true });
  });

  it("refuses filesystem root as sandbox root", () => {
    const fsRoot = path.parse(rootDir).root;
    assert.throws(() => new PathSandbox(makeConfig(fsRoot)), /Refusing to use filesystem root/);
  });

  it("blocks path traversal outside root", () => {
    expectSandboxError(() => sandbox.resolvePath(".."), "OUTSIDE_ROOT");
    expectSandboxError(() => sandbox.resolvePath("../project-secret/secret.txt"), "OUTSIDE_ROOT");
    expectSandboxError(() => sandbox.resolvePath("a/b/../../../outside.txt"), "OUTSIDE_ROOT");
  });

  it("blocks sibling directory with matching prefix (C:\\project vs C:\\project-secret)", () => {
    const siblingFile = path.join(siblingDir, "secret.txt");
    expectSandboxError(() => sandbox.resolvePath(siblingFile), "OUTSIDE_ROOT");
  });

  it("blocks UNC, device, drive-relative, and null-byte paths", () => {
    expectSandboxError(() => sandbox.resolvePath("\\\\server\\share\\file.txt"), "INVALID_PATH");
    expectSandboxError(() => sandbox.resolvePath("\\\\?\\C:\\Windows"), "INVALID_PATH");
    expectSandboxError(() => sandbox.resolvePath("C:relative.txt"), "INVALID_PATH");
    expectSandboxError(() => sandbox.resolvePath("hello\0.txt"), "INVALID_PATH");
  });

  it("blocks symlink / junction pointing outside root", (t) => {
    const linkPath = path.join(rootDir, "escape-link");
    // Use 'junction' on Windows (doesn't require elevated admin privileges) and 'dir' elsewhere
    try {
      fs.symlinkSync(siblingDir, linkPath, process.platform === "win32" ? "junction" : "dir");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EPERM") {
        t.skip("Symlink/junction creation is not permitted in this environment");
        return;
      }
      throw err;
    }

    expectSandboxError(() => sandbox.resolvePath("escape-link"), "SYMLINK_ESCAPE");
    expectSandboxError(() => sandbox.resolvePath("escape-link/secret.txt"), "SYMLINK_ESCAPE");
    expectSandboxError(() => readFileContent(sandbox, "escape-link/secret.txt"), "SYMLINK_ESCAPE");
    expectSandboxError(() => writeFileContent(sandbox, "escape-link/pwn.txt", "bad"), "SYMLINK_ESCAPE");

    // Escaping symlink must also be hidden from directory listings
    const entries = listDirectory(sandbox, ".");
    assert.equal(entries.some((e) => e.name === "escape-link"), false);
  });

  it("never allows deleting, moving, or overwriting the root directory itself", () => {
    expectSandboxError(() => deletePath(sandbox, "."), "ROOT_PROTECTED");
    expectSandboxError(() => deletePath(sandbox, ""), "ROOT_PROTECTED");
    expectSandboxError(() => deletePath(sandbox, rootDir), "ROOT_PROTECTED");
    expectSandboxError(() => movePath(sandbox, ".", "sub"), "ROOT_PROTECTED");
    expectSandboxError(() => writeFileContent(sandbox, ".", "nope"), "ROOT_PROTECTED");
  });

  it("blocks sensitive files by default (.env, *.key, .git/hooks)", () => {
    expectSandboxError(() => writeFileContent(sandbox, ".env", "SECRET=1"), "SENSITIVE_PATH");
    expectSandboxError(() => writeFileContent(sandbox, ".env.local", "SECRET=1"), "SENSITIVE_PATH");
    expectSandboxError(() => writeFileContent(sandbox, "certs/private.key", "KEY"), "SENSITIVE_PATH");
    expectSandboxError(() => writeFileContent(sandbox, ".git/hooks/pre-commit", "echo hi"), "SENSITIVE_PATH");
  });

  it("blocks direct tampering with .safe-fs-trash", () => {
    expectSandboxError(() => writeFileContent(sandbox, ".safe-fs-trash/fake.txt", "x"), "TRASH_PROTECTED");
    expectSandboxError(() => deletePath(sandbox, ".safe-fs-trash"), "TRASH_PROTECTED");
  });
});

describe("File operations, delete modes, and allowlisted actions", () => {
  let tempBase: string;
  let rootDir: string;

  before(() => {
    tempBase = fs.mkdtempSync(path.join(os.tmpdir(), "safe-fs-mcp-ops-"));
    rootDir = path.join(tempBase, "repo");
    fs.mkdirSync(rootDir, { recursive: true });
  });

  after(() => {
    fs.rmSync(tempBase, { recursive: true, force: true });
  });

  it("supports write, read, edit, mkdir, move, list, tree, and search inside root", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir));

    writeFileContent(sandbox, "src/hello.ts", "line1\nconst x = 1;\nline3\n");
    const readFull = readFileContent(sandbox, "src/hello.ts");
    assert.equal(readFull.totalLines, 4);
    assert.match(readFull.content, /const x = 1;/);

    const readSlice = readFileContent(sandbox, "src/hello.ts", 2, 2);
    assert.equal(readSlice.content, "const x = 1;");

    editFileContent(sandbox, "src/hello.ts", "const x = 1;", "const x = 42;");
    assert.equal(readFileContent(sandbox, "src/hello.ts", 2, 2).content, "const x = 42;");

    createDirectory(sandbox, "docs/nested");
    movePath(sandbox, "src/hello.ts", "src/greet.ts");

    const listed = listDirectory(sandbox, "src");
    assert.deepEqual(
      listed.map((e) => e.name),
      ["greet.ts"]
    );

    const { tree } = directoryTree(sandbox, ".");
    assert.match(tree, /greet\.ts/);

    const nameSearch = searchFiles(sandbox, "greet", { targetPath: ".", searchContent: false });
    assert.equal(nameSearch.matches.length, 1);
    assert.equal(nameSearch.matches[0].path, "src/greet.ts");

    const contentSearch = searchFiles(sandbox, "42", { targetPath: ".", searchContent: true });
    assert.equal(contentSearch.matches.length, 1);
    assert.equal(contentSearch.matches[0].line, 2);
  });

  it("soft-deletes to trash and restores cleanly in trash mode", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir, { deleteMode: "trash" }));
    writeFileContent(sandbox, "temp.txt", "recoverable");

    const del = deletePath(sandbox, "temp.txt");
    assert.equal(del.mode, "trash");
    assert.ok(del.trashId);
    assert.equal(fs.existsSync(path.join(rootDir, "temp.txt")), false);

    const trashed = listTrash(sandbox);
    assert.equal(trashed.some((t) => t.id === del.trashId), true);

    const restored = restoreFromTrash(sandbox, del.trashId!);
    assert.equal(restored.restoredPath, "temp.txt");
    assert.equal(readFileContent(sandbox, "temp.txt").content, "recoverable");
  });

  it("blocks deletion when deleteMode=deny and blocks all writes when readOnly=true", () => {
    const denySandbox = new PathSandbox(makeConfig(rootDir, { deleteMode: "deny" }));
    writeFileContent(denySandbox, "keep.txt", "stay");
    expectSandboxError(() => deletePath(denySandbox, "keep.txt"), "DELETE_DISABLED");

    const roSandbox = new PathSandbox(makeConfig(rootDir, { readOnly: true }));
    expectSandboxError(() => writeFileContent(roSandbox, "new.txt", "no"), "READ_ONLY");
    expectSandboxError(() => editFileContent(roSandbox, "keep.txt", "stay", "go"), "READ_ONLY");
    expectSandboxError(() => deletePath(roSandbox, "keep.txt"), "READ_ONLY");
  });

  it("runs only allowlisted actions with shell=false and rejects traversal args", async () => {
    const sandbox = new PathSandbox(
      makeConfig(rootDir, {
        allowedActions: {
          node_version: {
            command: process.execPath,
            args: ["-e", "console.log(process.cwd())"],
            description: "Print cwd inside sandbox",
          },
          echo_arg: {
            command: process.execPath,
            args: ["-e", "console.log(process.argv[1])"],
            allowExtraArgs: true,
          },
        },
      })
    );

    const res = await runAllowedAction(sandbox, "node_version");
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.trim().toLowerCase(), sandbox.rootRealPath.toLowerCase());

    await assert.rejects(() => runAllowedAction(sandbox, "rm_rf"), /Unknown action/);
    await assert.rejects(() => runAllowedAction(sandbox, "node_version", ["extra"]), /does not accept extra arguments/);
    await assert.rejects(() => runAllowedAction(sandbox, "echo_arg", ["../outside"]), /path traversal/);

    const okArg = await runAllowedAction(sandbox, "echo_arg", ["src/index.ts"]);
    assert.equal(okArg.exitCode, 0);
    assert.equal(okArg.stdout.trim(), "src/index.ts");
  });

  it("scrubs host secrets from child process env in runAllowedAction", () => {
    const fakeHostEnv: NodeJS.ProcessEnv = {
      PATH: "/usr/bin",
      OPENAI_API_KEY: "sk-secret",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      CUSTOM_PASS: "allowed-val",
    };

    const scrubbed = buildScrubbedEnv(
      rootDir,
      {
        command: "node",
        passEnv: ["CUSTOM_PASS"],
        env: { INJECTED_VAR: "hello" },
      },
      fakeHostEnv
    );

    assert.equal(scrubbed["PATH"], "/usr/bin");
    assert.equal(scrubbed["CUSTOM_PASS"], "allowed-val");
    assert.equal(scrubbed["INJECTED_VAR"], "hello");
    assert.equal(scrubbed["OPENAI_API_KEY"], undefined);
    assert.equal(scrubbed["AWS_SECRET_ACCESS_KEY"], undefined);
  });

  it("enforces session write and delete quotas and supports dryRun", () => {
    const sandbox = new PathSandbox(
      makeConfig(rootDir, { maxWritesPerSession: 1, maxDeletesPerSession: 1 })
    );

    // dryRun should not write to disk or consume quota
    const dry = writeFileContent(sandbox, "quota-test.txt", "preview", true, true);
    assert.equal(dry.dryRun, true);
    assert.equal(fs.existsSync(path.join(rootDir, "quota-test.txt")), false);
    assert.equal(sandbox.getSessionStats().writes, 0);

    // Real write consumes the single allowed write
    writeFileContent(sandbox, "quota-test.txt", "real");
    expectSandboxError(() => writeFileContent(sandbox, "quota-test-2.txt", "blocked"), "QUOTA_EXCEEDED");

    // dryRun edit should still validate without writing
    const dryEdit = editFileContent(sandbox, "quota-test.txt", "real", "edited", false, true);
    assert.equal(dryEdit.dryRun, true);
    assert.equal(dryEdit.replacements, 1);

    // Real delete consumes the single allowed delete
    deletePath(sandbox, "quota-test.txt");
    expectSandboxError(() => deletePath(sandbox, "keep.txt"), "QUOTA_EXCEEDED");
  });

  it("respects .gitignore and supports regex, include glob, contextLines, statPath, and readMultipleFiles", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir));
    writeFileContent(sandbox, ".gitignore", "ignored-dir/\n*.log\n");
    writeFileContent(sandbox, "ignored-dir/skip.ts", "needle");
    writeFileContent(sandbox, "debug.log", "needle");
    writeFileContent(sandbox, "pkg/app.ts", "alpha\nconst target = 99;\nomega\n");
    writeFileContent(sandbox, "pkg/readme.md", "const target = 99;\n");

    const { tree } = directoryTree(sandbox, ".");
    assert.equal(tree.includes("ignored-dir"), false);
    assert.equal(tree.includes("debug.log"), false);
    assert.equal(tree.includes("app.ts"), true);

    const searchRes = searchFiles(sandbox, "target\\s*=\\s*\\d+", {
      searchContent: true,
      isRegex: true,
      include: "*.ts",
      contextLines: 1,
    });
    assert.equal(searchRes.matches.length, 1);
    assert.equal(searchRes.matches[0].path, "pkg/app.ts");
    assert.deepEqual(searchRes.matches[0].contextBefore, ["alpha"]);
    assert.deepEqual(searchRes.matches[0].contextAfter, ["omega"]);

    const st = statPath(sandbox, "pkg/app.ts");
    assert.equal(st.exists, true);
    assert.equal(st.type, "file");
    assert.equal(statPath(sandbox, "does-not-exist.ts").exists, false);

    const batch = readMultipleFiles(sandbox, ["pkg/app.ts", "../outside.txt"]);
    assert.equal(batch.length, 2);
    assert.match(batch[0].content ?? "", /target = 99/);
    assert.ok(batch[0].sha256 && batch[0].sha256.length === 64);
    assert.match(batch[1].error ?? "", /OUTSIDE_ROOT/);
  });

  it("supports sha256 optimistic concurrency (expectedHash) and compact unified diff on edit", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir));
    writeFileContent(sandbox, "concurrent.txt", "line1\nvalue=1\nline3\n");
    const initial = readFileContent(sandbox, "concurrent.txt");
    assert.equal(initial.sha256.length, 64);

    // Simulate external modification
    fs.writeFileSync(path.join(rootDir, "concurrent.txt"), "line1\nvalue=999\nline3\n", "utf8");

    // Stale expectedHash must be rejected
    expectSandboxError(
      () => editFileContent(sandbox, "concurrent.txt", "value=999", "value=2", false, false, initial.sha256),
      "HASH_MISMATCH"
    );

    // Re-read and edit with fresh prefix hash succeeds and returns unified diff
    const fresh = readFileContent(sandbox, "concurrent.txt");
    const edited = editFileContent(
      sandbox,
      "concurrent.txt",
      "value=999",
      "value=2",
      false,
      false,
      fresh.sha256.slice(0, 12)
    );
    assert.match(edited.diff, /-value=999/);
    assert.match(edited.diff, /\+value=2/);
    assert.notEqual(edited.sha256, fresh.sha256);
  });

  it("auto-prunes oldest trash entries when maxTrashBytes is exceeded", () => {
    const trashRoot = path.join(rootDir, "trash-cap-sub");
    fs.mkdirSync(trashRoot, { recursive: true });
    const sandbox = new PathSandbox(makeConfig(trashRoot, { maxTrashBytes: 50 }));

    writeFileContent(sandbox, "old.txt", "a".repeat(40));
    const del1 = deletePath(sandbox, "old.txt");

    writeFileContent(sandbox, "new.txt", "b".repeat(40));
    const del2 = deletePath(sandbox, "new.txt");

    assert.ok(del2.prunedTrashIds?.includes(del1.trashId!));
    const remaining = listTrash(sandbox);
    assert.equal(remaining.some((i) => i.id === del1.trashId), false);
    assert.equal(remaining.some((i) => i.id === del2.trashId), true);
  });

  it("respects nested .gitignore and .safe-fs-ignore scoped to subdirectories", () => {
    const nestedRoot = path.join(rootDir, "nested-ignore-sub");
    fs.mkdirSync(nestedRoot, { recursive: true });
    const sandbox = new PathSandbox(makeConfig(nestedRoot));

    writeFileContent(sandbox, ".safe-fs-ignore", "private-notes/\n");
    writeFileContent(sandbox, "private-notes/secret.md", "hidden");
    writeFileContent(sandbox, "packages/a/.gitignore", "*.gen.ts\n");
    writeFileContent(sandbox, "packages/a/auto.gen.ts", "generated");
    writeFileContent(sandbox, "packages/a/keep.ts", "keep");
    writeFileContent(sandbox, "packages/b/also.gen.ts", "not ignored in b");

    const { tree } = directoryTree(sandbox, ".");
    assert.equal(tree.includes("private-notes"), false);
    assert.equal(tree.includes("auto.gen.ts"), false);
    assert.equal(tree.includes("keep.ts"), true);
    assert.equal(tree.includes("also.gen.ts"), true);
  });

  it("builds isolated Docker arguments for docker-backed actions", () => {
    const args = buildDockerArgs(
      rootDir,
      "packages/app",
      { command: "npm", args: ["test"], env: { NODE_ENV: "test" } },
      { image: "node:22-alpine", network: "none", readOnlyRootfs: true, memory: "512m", cpus: "1.0" },
      []
    );
    assert.deepEqual(args, [
      "run",
      "--rm",
      "--network",
      "none",
      "-v",
      `${rootDir}:/workspace`,
      "-w",
      "/workspace/packages/app",
      "--read-only",
      "--memory",
      "512m",
      "--cpus",
      "1.0",
      "-e",
      "NODE_ENV=test",
      "node:22-alpine",
      "npm",
      "test",
    ]);

    expectSandboxError(
      () =>
        buildDockerArgs(
          rootDir,
          ".",
          { command: "npm" },
          { image: "bad image; rm -rf /" },
          []
        ),
      "INVALID_PATH"
    );
  });

  it("blocks editing hardlinked files when blockHardlinks=true", (t) => {
    const hlRoot = path.join(rootDir, "hardlink-sub");
    fs.mkdirSync(hlRoot, { recursive: true });
    const sandbox = new PathSandbox(makeConfig(hlRoot, { blockHardlinks: true }));

    writeFileContent(sandbox, "orig.txt", "hello");
    try {
      fs.linkSync(path.join(hlRoot, "orig.txt"), path.join(hlRoot, "linked.txt"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EPERM") {
        t.skip("Hardlink creation not permitted in this environment");
        return;
      }
      throw err;
    }

    expectSandboxError(
      () => editFileContent(sandbox, "linked.txt", "hello", "hacked"),
      "HARDLINK_BLOCKED"
    );
  });

  it("applies multi-hunk patch_file atomically and writes nothing if any edit fails", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir));
    writeFileContent(sandbox, "patch-target.ts", "const a = 1;\nconst b = 2;\nconst c = 3;\n");

    // Failing second edit must leave file completely untouched
    assert.throws(
      () =>
        patchFileContent(sandbox, "patch-target.ts", [
          { oldText: "const a = 1;", newText: "const a = 10;" },
          { oldText: "nonexistent", newText: "fail" },
        ]),
      /Edit #2/
    );
    assert.match(readFileContent(sandbox, "patch-target.ts").content, /const a = 1;/);

    // Valid multi-edit succeeds atomically in one write
    const res = patchFileContent(sandbox, "patch-target.ts", [
      { oldText: "const a = 1;", newText: "const a = 10;" },
      { oldText: "const c = 3;", newText: "const c = 30;" },
    ]);
    assert.equal(res.editsApplied, 2);
    assert.equal(res.totalReplacements, 2);
    assert.match(res.diff, /-const a = 1;/);
    assert.match(res.diff, /\+const c = 30;/);
    assert.equal(
      readFileContent(sandbox, "patch-target.ts").content,
      "const a = 10;\nconst b = 2;\nconst c = 30;\n"
    );
  });

  it("redacts leaked secrets in read_file and search_files output", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir, { redactSecrets: true }));
    const fakeGithub = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
    writeFileContent(sandbox, "leaked.ts", `const gh = "${fakeGithub}";\nconst aws = "${fakeAws}";\n`);

    const read = readFileContent(sandbox, "leaked.ts");
    assert.equal(read.redactedCount, 2);
    assert.equal(read.content.includes(fakeGithub), false);
    assert.equal(read.content.includes(fakeAws), false);
    assert.match(read.content, /\[REDACTED:GITHUB_TOKEN\]/);
    assert.match(read.content, /\[REDACTED:AWS_ACCESS_KEY\]/);

    const search = searchFiles(sandbox, "const gh", { searchContent: true });
    assert.equal(search.matches.length, 1);
    assert.equal(search.matches[0].snippet?.includes(fakeGithub), false);
    assert.match(search.matches[0].snippet ?? "", /\[REDACTED:GITHUB_TOKEN\]/);
  });

  it("reads safe images and rejects unsupported extensions", () => {
    const sandbox = new PathSandbox(makeConfig(rootDir));
    // 1x1 transparent PNG bytes
    const pngBytes = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
      "base64"
    );
    fs.writeFileSync(path.join(rootDir, "pixel.png"), pngBytes);

    const img = readImageFile(sandbox, "pixel.png");
    assert.equal(img.mimeType, "image/png");
    assert.equal(img.sizeBytes, pngBytes.length);
    assert.equal(Buffer.from(img.base64, "base64").equals(pngBytes), true);

    assert.throws(() => readImageFile(sandbox, "leaked.ts"), /Unsupported image extension/);
  });

  it("supports multi-root SandboxRegistry with per-root readOnly permissions", () => {
    const appDir = path.join(rootDir, "multi-app");
    const docsDir = path.join(rootDir, "multi-docs");
    fs.mkdirSync(appDir, { recursive: true });
    fs.mkdirSync(docsDir, { recursive: true });
    fs.writeFileSync(path.join(docsDir, "guide.md"), "# Guide", "utf8");

    const registry = new SandboxRegistry(
      makeConfig(appDir, {
        roots: {
          app: { path: appDir, readOnly: false },
          docs: { path: docsDir, readOnly: true },
        },
      })
    );

    // Default root is app (read-write)
    writeFileContent(registry.get(), "index.ts", "export const ok = true;");
    assert.equal(readFileContent(registry.get("docs"), "guide.md").content, "# Guide");

    // Writing to read-only docs root must fail
    expectSandboxError(() => writeFileContent(registry.get("docs"), "hack.md", "nope"), "READ_ONLY");
    // Unknown root must fail
    expectSandboxError(() => registry.get("nonexistent"), "INVALID_PATH");
  });

  it("summarizes JSONL audit logs cleanly", () => {
    const logPath = path.join(rootDir, "test-audit.jsonl");
    const logger = new AuditLogger(logPath);
    logger.log({ tool: "read_file", status: "ok", target: "a.ts" });
    logger.log({ tool: "write_file", status: "ok", target: "a.ts" });
    logger.log({ tool: "delete_path", status: "denied", target: ".", detail: "ROOT_PROTECTED" });

    const summary = summarizeAuditLog(logPath);
    assert.equal(summary.totalCalls, 3);
    assert.deepEqual(summary.byStatus, { ok: 2, denied: 1, error: 0 });
    assert.equal(summary.byTool["read_file"], 1);
    assert.equal(summary.recentDenied.length, 1);
    assert.equal(summary.topTargets[0].target, "a.ts");
    assert.equal(summary.topTargets[0].count, 2);
  });
});
