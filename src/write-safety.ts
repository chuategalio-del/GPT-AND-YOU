import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";

export function consumeOneTimeNonce(
  auditPath: string,
  nonce: string,
  metadata: Record<string, unknown>
): boolean {
  if (!nonce) return false;
  try {
    const nonceHash = createHash("sha256").update(nonce, "utf8").digest("hex");
    let auditText: string;
    try {
      auditText = readFileSync(auditPath, "utf8");
    } catch {
      // Fail closed if the durable audit log cannot be read.
      return false;
    }
    for (const line of auditText.split("\n")) {
      if (!line) continue;
      const event = JSON.parse(line) as { event?: string; nonceHash?: string };
      if (event.event === "approval_token_consumed" && event.nonceHash === nonceHash) {
        return false;
      }
    }
    // This check+append has no await boundary and is safe within one Node event loop.
    // Keep the Gateway at one production replica unless this is replaced by a shared
    // transactional store/lock.
    appendFileSync(auditPath, JSON.stringify({
      at: new Date().toISOString(),
      event: "approval_token_consumed",
      nonceHash,
      ...metadata
    }) + "\n", { encoding: "utf8", mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

export type MutationOutcome = {
  verified: boolean;
  rollbackAttempted: boolean;
  rollbackSucceeded: boolean;
};

export async function runMutationWithRollback(
  mutate: () => Promise<void>,
  verify: () => Promise<boolean>,
  rollback: () => Promise<boolean>
): Promise<MutationOutcome> {
  try {
    await mutate();
    if (await verify()) {
      return { verified: true, rollbackAttempted: false, rollbackSucceeded: false };
    }
  } catch {
    // Any mutation or read-back failure is treated as an uncertain write.
  }
  let rollbackSucceeded = false;
  try {
    rollbackSucceeded = await rollback();
  } catch {
    rollbackSucceeded = false;
  }
  return { verified: false, rollbackAttempted: true, rollbackSucceeded };
}
