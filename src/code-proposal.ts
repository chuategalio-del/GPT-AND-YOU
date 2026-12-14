import { z } from "zod";

const proposalSchema = z.object({
  summary: z.string().min(1).max(2000),
  files: z.array(z.object({
    path: z.string().min(1).max(240),
    content: z.string().min(1).max(60000),
    reason: z.string().max(1000).optional()
  })).min(1).max(5),
  tests: z.array(z.string().max(1000)).max(20).optional()
});

export type CodeProposal = z.infer<typeof proposalSchema>;

const secretPatterns: RegExp[] = [
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*["'`]([A-Za-z0-9_./+=-]{16,})["'`]/i
];

function isSensitivePath(path: string): boolean {
  return path.split("/").some(segment =>
    /^\.env(?:\..*)?$/i.test(segment) ||
    /^(?:credentials?|secrets?)(?:\..*)?$/i.test(segment) ||
    /^(?:id_rsa|id_ed25519|.*\.(?:pem|p12|pfx|key))$/i.test(segment)
  );
}

export function parseCodeProposal(raw: string): CodeProposal {
  const normalized = raw.trim()
    .replace(/^\x60{3}(?:json)?\s*/i, "")
    .replace(/\s*\x60{3}$/i, "");
  const parsed = proposalSchema.parse(JSON.parse(normalized));
  const seen = new Set<string>();
  for (const file of parsed.files) {
    const allowed = file.path === "README.md" ||
      /^(src|tests|db\/migrations)\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(file.path);
    if (!allowed || file.path.split("/").some(part => part === "." || part === "..") || isSensitivePath(file.path)) {
      throw new Error("disallowed_code_path");
    }
    if (seen.has(file.path)) throw new Error("duplicate_code_path");
    seen.add(file.path);
    if (secretPatterns.some(pattern => pattern.test(file.content))) {
      throw new Error("potential_secret_in_code");
    }
  }
  return parsed;
}
