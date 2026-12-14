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

test("rejects environment and credential files inside allowed directories", () => {
  for (const path of ["src/.env", "tests/.env.production", "src/credentials.json", "db/migrations/private.pem"]) {
    const value = JSON.parse(valid());
    value.files[0].path = path;
    assert.throws(() => parseCodeProposal(JSON.stringify(value)), /disallowed_code_path/);
  }
});

test("rejects common provider API keys and private keys in source content", () => {
  for (const secret of [
    "const key = 'AIza" + "A".repeat(35) + "';",
    "const token = 'ghp_" + "A".repeat(36) + "';",
    "-----BEGIN RSA PRIVATE KEY-----"
  ]) {
    const value = JSON.parse(valid());
    value.files[0].content = secret;
    assert.throws(() => parseCodeProposal(JSON.stringify(value)), /potential_secret_in_code/);
  }
});

test("rejects hard-coded password and client secret assignments", () => {
  for (const content of [
    'password = "this-is-a-long-hardcoded-password"',
    'client_secret: "very_long_client_secret_value"'
  ]) {
    const value = JSON.parse(valid());
    value.files[0].content = content;
    assert.throws(() => parseCodeProposal(JSON.stringify(value)), /potential_secret_in_code/);
  }
});

test("allows environment variable references instead of literal secrets", () => {
  const value = JSON.parse(valid());
  value.files[0].content = 'const key = process.env.GEMINI_API_KEY;';
  assert.doesNotThrow(() => parseCodeProposal(JSON.stringify(value)));
});
