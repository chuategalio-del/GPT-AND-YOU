const test = require("node:test");
const assert = require("node:assert/strict");
const { parseCodeProposal } = require("../dist/code-proposal.js");

const valid = () => JSON.stringify({
  summary: "Improve a module",
  files: [{ path: "src/example.ts", content: "export const ok = true;", reason: "example" }],
  tests: ["typecheck"]
});

test("accepts a valid bounded proposal", () => {
  const result = parseCodeProposal(valid());
  assert.equal(result.files[0].path, "src/example.ts");
});

test("accepts JSON wrapped in markdown fences", () => {
  assert.equal(parseCodeProposal("```json\n" + valid() + "\n```").summary, "Improve a module");
});

test("rejects paths outside the allowlist", () => {
  const value = JSON.parse(valid());
  value.files[0].path = "package.json";
  assert.throws(() => parseCodeProposal(JSON.stringify(value)), /disallowed_code_path/);
});

test("rejects directory traversal", () => {
  const value = JSON.parse(valid());
  value.files[0].path = "src/../../secret.txt";
  assert.throws(() => parseCodeProposal(JSON.stringify(value)), /disallowed_code_path/);
});

test("rejects duplicate file paths", () => {
  const value = JSON.parse(valid());
  value.files.push({ path: "src/example.ts", content: "duplicate" });
  assert.throws(() => parseCodeProposal(JSON.stringify(value)), /duplicate_code_path/);
});

test("rejects more than five files", () => {
  const value = JSON.parse(valid());
  value.files = Array.from({ length: 6 }, (_, i) => ({ path: `src/file${i}.ts`, content: "x" }));
  assert.throws(() => parseCodeProposal(JSON.stringify(value)));
});
