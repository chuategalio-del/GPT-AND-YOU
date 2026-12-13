import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { consumeOneTimeNonce, runMutationWithRollback } from "./write-safety";

const temporaryDirectories: string[] = [];
function makeAuditFile(): string {
  const directory = mkdtempSync(join(tmpdir(), "gayu-write-safety-"));
  temporaryDirectories.push(directory);
  const path = join(directory, "write-audit.jsonl");
  writeFileSync(path, "", { encoding: "utf8", mode: 0o600 });
  return path;
}

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

describe("consumeOneTimeNonce", () => {
  it("accepts a nonce once and rejects replay after reading the durable audit log", () => {
    const auditPath = makeAuditFile();
    assert.equal(consumeOneTimeNonce(auditPath, "nonce-123", { scriptId: "script-1" }), true);
    assert.equal(consumeOneTimeNonce(auditPath, "nonce-123", { scriptId: "script-1" }), false);
    const events = readFileSync(auditPath, "utf8");
    assert.equal(events.split("\n").filter(line => line.includes("approval_token_consumed")).length, 1);
    assert.equal(events.includes("nonce-123"), false);
  });

  it("fails closed when the audit log cannot be read", () => {
    const directory = mkdtempSync(join(tmpdir(), "gayu-write-safety-missing-"));
    temporaryDirectories.push(directory);
    assert.equal(consumeOneTimeNonce(join(directory, "missing.jsonl"), "nonce-456", {}), false);
  });
});

describe("runMutationWithRollback", () => {
  it("attempts rollback when the source write throws", async () => {
    let rollbackCalls = 0;
    const result = await runMutationWithRollback(
      async () => { throw new Error("simulated updateContent failure"); },
      async () => true,
      async () => { rollbackCalls += 1; return true; }
    );
    assert.deepEqual(result, { verified: false, rollbackAttempted: true, rollbackSucceeded: true });
    assert.equal(rollbackCalls, 1);
  });

  it("attempts rollback when read-back verification fails", async () => {
    let rollbackCalls = 0;
    const result = await runMutationWithRollback(
      async () => undefined,
      async () => false,
      async () => { rollbackCalls += 1; return false; }
    );
    assert.deepEqual(result, { verified: false, rollbackAttempted: true, rollbackSucceeded: false });
    assert.equal(rollbackCalls, 1);
  });

  it("does not roll back a verified write", async () => {
    let rollbackCalls = 0;
    const result = await runMutationWithRollback(
      async () => undefined,
      async () => true,
      async () => { rollbackCalls += 1; return true; }
    );
    assert.deepEqual(result, { verified: true, rollbackAttempted: false, rollbackSucceeded: false });
    assert.equal(rollbackCalls, 0);
  });
});
