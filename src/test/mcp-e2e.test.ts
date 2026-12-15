import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { AuditLogger } from "../audit.js";
import { DEFAULT_DENY_PATTERNS } from "../config.js";
import { PathSandbox, SandboxRegistry } from "../sandbox.js";
import { createSafeFsServer } from "../server.js";

describe("MCP protocol end-to-end integration", () => {
  let tempDir: string;
  let auditLogPath: string;
  let client: Client;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "safe-fs-mcp-e2e-"));
    auditLogPath = path.join(tempDir, "audit.jsonl");
    const repoDir = path.join(tempDir, "repo");
    const docsDir = path.join(tempDir, "docs");
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(docsDir, { recursive: true });
    fs.writeFileSync(path.join(docsDir, "spec.md"), "Read-only spec", "utf8");
    // Write a tiny 1x1 PNG for read_image E2E test
    fs.writeFileSync(
      path.join(repoDir, "icon.png"),
      Buffer.from(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
        "base64"
      )
    );

    const registry = new SandboxRegistry({
      rootDir: repoDir,
      roots: {
        repo: { path: repoDir, readOnly: false },
        docs: { path: docsDir, readOnly: true },
      },
      readOnly: false,
      deleteMode: "trash",
      maxFileSizeBytes: 1024 * 1024,
      maxDepth: 6,
      maxWritesPerSession: 50,
      maxDeletesPerSession: 20,
      maxTrashBytes: 100 * 1024 * 1024,
      blockHardlinks: true,
      respectGitignore: true,
      redactSecrets: true,
      denyPatterns: [...DEFAULT_DENY_PATTERNS],
      auditLogPath,
      allowedActions: {},
    });

    const server = createSafeFsServer(registry, new AuditLogger(auditLogPath));
    client = new Client({ name: "e2e-test-client", version: "1.0.0" });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  });

  after(async () => {
    await client.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("lists all expected tools over MCP", async () => {
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    for (const expected of [
      "get_sandbox_info",
      "list_directory",
      "directory_tree",
      "stat_path",
      "read_file",
      "read_image",
      "read_multiple_files",
      "search_files",
      "write_file",
      "edit_file",
      "patch_file",
      "create_directory",
      "move_file",
      "delete_path",
      "list_trash",
      "restore_from_trash",
      "run_action",
    ]) {
      assert.ok(names.includes(expected), `Missing tool: ${expected}`);
    }
  });

  it("executes safe file workflow and blocks escape attempts over MCP", async () => {
    const writeRes = await client.callTool({
      name: "write_file",
      arguments: { path: "hello.txt", content: "hello world" },
    });
    assert.equal(writeRes.isError, undefined);

    const readRes = await client.callTool({
      name: "read_file",
      arguments: { path: "hello.txt" },
    });
    assert.equal(readRes.isError, undefined);
    const readText = (readRes.content as Array<{ text: string }>)[0].text;
    assert.match(readText, /hello world/);

    // Attempt traversal outside root
    const escapeRes = await client.callTool({
      name: "read_file",
      arguments: { path: "../audit.jsonl" },
    });
    assert.equal(escapeRes.isError, true);
    const escapeText = (escapeRes.content as Array<{ text: string }>)[0].text;
    assert.match(escapeText, /OUTSIDE_ROOT/);

    // Attempt deleting root directory
    const rootDelRes = await client.callTool({
      name: "delete_path",
      arguments: { path: "." },
    });
    assert.equal(rootDelRes.isError, true);
    const rootDelText = (rootDelRes.content as Array<{ text: string }>)[0].text;
    assert.match(rootDelText, /ROOT_PROTECTED/);

    // Verify audit log recorded both ok and denied entries
    const auditLines = fs.readFileSync(auditLogPath, "utf8").trim().split("\n");
    assert.ok(auditLines.some((l) => l.includes('"status":"ok"') && l.includes('"tool":"write_file"')));
    assert.ok(auditLines.some((l) => l.includes('"status":"denied"') && l.includes('"tool":"delete_path"')));

    // Multi-root: read from read-only docs root succeeds, write to docs root is denied
    const docsRead = await client.callTool({
      name: "read_file",
      arguments: { path: "spec.md", root: "docs" },
    });
    assert.equal(docsRead.isError, undefined);
    assert.match((docsRead.content as Array<{ text: string }>)[0].text, /Read-only spec/);

    const docsWrite = await client.callTool({
      name: "write_file",
      arguments: { path: "evil.md", content: "nope", root: "docs" },
    });
    assert.equal(docsWrite.isError, true);
    assert.match((docsWrite.content as Array<{ text: string }>)[0].text, /READ_ONLY/);

    // read_image returns an MCP image content block
    const imgRes = await client.callTool({
      name: "read_image",
      arguments: { path: "icon.png" },
    });
    assert.equal(imgRes.isError, undefined);
    const imgContent = imgRes.content as Array<{ type: string; mimeType?: string; data?: string }>;
    assert.equal(imgContent[0].type, "image");
    assert.equal(imgContent[0].mimeType, "image/png");
    assert.ok(imgContent[0].data && imgContent[0].data.length > 10);
  });
});
