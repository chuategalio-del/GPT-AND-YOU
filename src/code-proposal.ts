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

export function parseCodeProposal(raw: string): CodeProposal {
  const normalized = raw.trim()
    .replace(/^\x60{3}(?:json)?\s*/i, "")
    .replace(/\s*\x60{3}$/i, "");
  const parsed = proposalSchema.parse(JSON.parse(normalized));
  const seen = new Set<string>();
  for (const file of parsed.files) {
    const allowed = file.path === "README.md" ||
      /^(src|tests|db\/migrations)\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(file.path);
    if (!allowed || file.path.split("/").some(part => part === "." || part === "..")) {
      throw new Error("disallowed_code_path");
    }
    if (seen.has(file.path)) throw new Error("duplicate_code_path");
    seen.add(file.path);
  }
  return parsed;
}
