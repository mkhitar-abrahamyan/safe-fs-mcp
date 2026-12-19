import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createPiiRedactor, PathSandbox } from "../lib.js";

describe("safe-fs-mcp v1.1.0 library & PII redaction", () => {
  it("reversibly redacts email, phone, address, and explicit values while keeping secrets non-reversible", () => {
    const redactor = createPiiRedactor({
      explicitValues: { full_name: "Mkhitar Abrahamyan" },
    });
    const source = [
      "Candidate: Mkhitar Abrahamyan",
      "Email: mkhitar@example.com",
      "Phone: +374 99 123-456",
      "Address: 42 Main Street",
      "Leaked key: sk-ant-1234567890abcdefghij12345",
      "Year: 2026",
    ].join("\n");

    const redacted = redactor.redact(source);
    assert.ok(!redacted.text.includes("mkhitar@example.com"));
    assert.ok(!redacted.text.includes("+374 99 123-456"));
    assert.ok(!redacted.text.includes("42 Main Street"));
    assert.ok(!redacted.text.includes("Mkhitar Abrahamyan"));
    assert.ok(redacted.text.includes("[REDACTED:API_SECRET_KEY]"));
    assert.ok(redacted.text.includes("Year: 2026"), "years must not be masked as phone numbers");

    const restored = redactor.restore(redacted.text, redacted.tokenMap);
    assert.ok(restored.includes("Mkhitar Abrahamyan"));
    assert.ok(restored.includes("mkhitar@example.com"));
    assert.ok(restored.includes("+374 99 123-456"));
    assert.ok(restored.includes("42 Main Street"));
    assert.ok(restored.includes("[REDACTED:API_SECRET_KEY]"), "secrets must remain permanently redacted");
  });

  it("exports PathSandbox from lib entrypoint without launching stdio server", () => {
    assert.equal(typeof PathSandbox, "function");
  });
});
