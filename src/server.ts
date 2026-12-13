import express, { Request, Response, NextFunction } from "express";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual
} from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  appendFileSync,
  renameSync,
  writeFileSync
} from "node:fs";
import { join } from "node:path";
import { consumeOneTimeNonce, runMutationWithRollback } from "./write-safety";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { google } from "googleapis";
import { z } from "zod";

const envSchema = z.object({
  PORT: z.coerce.number().int().positive().default(3000),
  NODE_ENV: z.enum(["development", "production", "test"]).default("production"),
  GOOGLE_CLIENT_ID: z.string().min(1).optional(),
  GOOGLE_CLIENT_SECRET: z.string().min(1).optional(),
  GOOGLE_REDIRECT_URI: z.string().url().optional(),
  ALLOWED_SCRIPT_ID: z.string().min(10).optional(),
  FOUNDER_EMAIL: z.string().email().optional(),
  DATA_DIR: z.string().min(1).default("/data"),
  SESSION_ENCRYPTION_KEY: z.string().regex(/^[0-9a-fA-F]{64}$/).optional()
});

const env = envSchema.parse(process.env);
const app = express();
app.disable("x-powered-by");
// Railway terminates TLS and forwards requests through one trusted proxy hop.
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "2mb" }));
app.use(rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: true, legacyHeaders: false }));

const SESSION_COOKIE = "__Host-gayu_session";
const OAUTH_STATE_COOKIE = "__Host-gayu_oauth_state";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

type GoogleCredentials = {
  access_token: string;
  refresh_token?: string;
  expiry_date?: number;
  token_type?: string;
  scope?: string;
  id_token?: string;
};

type EncryptedSession = {
  iv: string;
  authTag: string;
  ciphertext: string;
  expiresAt: number;
};

type SessionFile = {
  formatVersion: 1;
  sessions: Record<string, EncryptedSession>;
};

function parseEncryptionKey(value: string | undefined): Buffer | undefined {
  if (!value) return undefined;
  if (!/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error("SESSION_ENCRYPTION_KEY must be exactly 32 bytes encoded as 64 hexadecimal characters.");
  }
  return Buffer.from(value, "hex");
}

class EncryptedSessionStore {
  private readonly records: Record<string, EncryptedSession> = {};
  private readonly filePath: string;

  constructor(private readonly key: Buffer, dataDir: string) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    this.filePath = join(dataDir, "sessions.json");

    if (existsSync(this.filePath)) {
      const parsed = JSON.parse(readFileSync(this.filePath, "utf8")) as SessionFile;
      if (parsed.formatVersion !== 1 || !parsed.sessions || typeof parsed.sessions !== "object") {
        throw new Error("Session store has an unsupported or invalid format; refusing to start.");
      }
      Object.assign(this.records, parsed.sessions);
    } else {
      this.persist();
    }
    this.pruneExpired();
  }

  private hashSessionId(sessionId: string): string {
    return createHash("sha256").update(sessionId).digest("hex");
  }

  private encrypt(credentials: GoogleCredentials): Pick<EncryptedSession, "iv" | "authTag" | "ciphertext"> {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(credentials), "utf8"),
      cipher.final()
    ]);
    return {
      iv: iv.toString("hex"),
      authTag: cipher.getAuthTag().toString("hex"),
      ciphertext: ciphertext.toString("hex")
    };
  }

  private decrypt(record: EncryptedSession): GoogleCredentials {
    const decipher = createDecipheriv("aes-256-gcm", this.key, Buffer.from(record.iv, "hex"));
    decipher.setAuthTag(Buffer.from(record.authTag, "hex"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, "hex")),
      decipher.final()
    ]).toString("utf8");
    return JSON.parse(plaintext) as GoogleCredentials;
  }

  private persist(): void {
    const document: SessionFile = { formatVersion: 1, sessions: this.records };
    const temporaryPath = `${this.filePath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
    writeFileSync(temporaryPath, JSON.stringify(document), { encoding: "utf8", mode: 0o600 });
    renameSync(temporaryPath, this.filePath);
  }

  save(sessionId: string, credentials: GoogleCredentials, expiresAt: number): void {
    const encrypted = this.encrypt(credentials);
    this.records[this.hashSessionId(sessionId)] = { ...encrypted, expiresAt };
    this.persist();
  }

  get(sessionId: string): { credentials: GoogleCredentials; expiresAt: number } | undefined {
    const key = this.hashSessionId(sessionId);
    const record = this.records[key];
    if (!record) return undefined;
    if (record.expiresAt <= Date.now()) {
      delete this.records[key];
      this.persist();
      return undefined;
    }
    return { credentials: this.decrypt(record), expiresAt: record.expiresAt };
  }

  delete(sessionId: string): void {
    const key = this.hashSessionId(sessionId);
    if (this.records[key]) {
      delete this.records[key];
      this.persist();
    }
  }

  pruneExpired(): void {
    const now = Date.now();
    let changed = false;
    for (const [key, record] of Object.entries(this.records)) {
      if (record.expiresAt <= now) {
        delete this.records[key];
        changed = true;
      }
    }
    if (changed) this.persist();
  }
}

const encryptionKey = parseEncryptionKey(env.SESSION_ENCRYPTION_KEY);
const sessionStore = encryptionKey
  ? new EncryptedSessionStore(encryptionKey, env.DATA_DIR)
  : null;

const oauth = new google.auth.OAuth2(
  env.GOOGLE_CLIENT_ID ?? "",
  env.GOOGLE_CLIENT_SECRET ?? "",
  env.GOOGLE_REDIRECT_URI ?? ""
);

const oauthStates = new Map<string, number>();

function oauthReady(): boolean {
  return Boolean(
    env.GOOGLE_CLIENT_ID &&
    env.GOOGLE_CLIENT_SECRET &&
    env.GOOGLE_REDIRECT_URI &&
    sessionStore
  );
}

function randomToken(): string {
  return randomBytes(32).toString("hex");
}

function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;

  for (const item of header.split(";")) {
    const separator = item.indexOf("=");
    if (separator < 0 || item.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(item.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function setSecureCookie(res: Response, name: string, value: string, maxAgeSeconds: number, sameSite: "Lax" | "Strict"): void {
  res.append(
    "Set-Cookie",
    `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=${sameSite}`
  );
}

function clearSecureCookie(res: Response, name: string): void {
  res.append(
    "Set-Cookie",
    `${name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
  );
}

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function pruneExpiredEntries(): void {
  const now = Date.now();
  for (const [state, expiry] of oauthStates) {
    if (expiry <= now) oauthStates.delete(state);
  }
  sessionStore?.pruneExpired();
}

function requireSession(req: Request, res: Response, next: NextFunction) {
  const sid = readCookie(req, SESSION_COOKIE);
  if (!sid) return res.status(401).json({ error: "authentication_required" });
  if (!sessionStore) return res.status(503).json({ error: "session_store_unavailable" });

  let stored: ReturnType<EncryptedSessionStore["get"]>;
  try {
    stored = sessionStore.get(sid);
  } catch {
    return res.status(503).json({ error: "session_store_unavailable" });
  }

  if (!stored) {
    clearSecureCookie(res, SESSION_COOKIE);
    return res.status(401).json({ error: "session_expired_or_revoked" });
  }

  const requestAuth = new google.auth.OAuth2(
    env.GOOGLE_CLIENT_ID ?? "",
    env.GOOGLE_CLIENT_SECRET ?? "",
    env.GOOGLE_REDIRECT_URI ?? ""
  );
  requestAuth.setCredentials(stored.credentials);
  requestAuth.on("tokens", tokens => {
    try {
      sessionStore.save(sid, {
        ...stored.credentials,
        access_token: tokens.access_token ?? stored.credentials.access_token,
        refresh_token: tokens.refresh_token ?? stored.credentials.refresh_token,
        expiry_date: tokens.expiry_date ?? stored.credentials.expiry_date,
        token_type: tokens.token_type ?? stored.credentials.token_type,
        scope: tokens.scope ?? stored.credentials.scope,
        id_token: tokens.id_token ?? stored.credentials.id_token
      }, stored.expiresAt);
    } catch {
      // Never log token material. The current request may still complete.
    }
  });
  res.locals.googleAuth = requestAuth;
  next();
}

app.get("/health", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({
    ok: true,
    service: "gpt-and-you-remote-code-bridge",
    oauthConfigured: oauthReady(),
    sessionStore: sessionStore ? "encrypted-persistent" : "not_configured"
  });
});

app.get("/auth/google", (_req, res) => {
  if (!oauthReady()) return res.status(503).json({ error: "oauth_or_session_store_not_configured" });

  pruneExpiredEntries();
  const state = randomToken();
  oauthStates.set(state, Date.now() + OAUTH_STATE_TTL_MS);
  setSecureCookie(res, OAUTH_STATE_COOKIE, state, OAUTH_STATE_TTL_MS / 1000, "Lax");

  const url = oauth.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["openid", "email", "https://www.googleapis.com/auth/script.projects"],
    state
  });
  res.redirect(url);
});

app.get("/auth/google/callback", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!oauthReady() || !sessionStore) return res.status(503).send("OAuth or persistent session storage is not configured.");

  const state = String(req.query.state ?? "");
  const cookieState = readCookie(req, OAUTH_STATE_COOKIE);
  const expiry = oauthStates.get(state);
  oauthStates.delete(state);
  clearSecureCookie(res, OAUTH_STATE_COOKIE);

  if (!state || !cookieState || !safeEqual(state, cookieState) || !expiry || expiry < Date.now()) {
    return res.status(400).send("Invalid or expired OAuth state.");
  }

  const code = String(req.query.code ?? "");
  if (!code) return res.status(400).send("Missing OAuth authorization code.");

  try {
    const { tokens } = await oauth.getToken(code);
    if (!tokens.access_token) return res.status(401).send("Google did not return an access token.");

    const sid = randomToken();
    const expiresAt = Date.now() + SESSION_TTL_MS;
    sessionStore.save(sid, {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token ?? undefined,
      expiry_date: tokens.expiry_date ?? undefined,
      token_type: tokens.token_type ?? undefined,
      scope: tokens.scope ?? undefined,
      id_token: tokens.id_token ?? undefined
    }, expiresAt);

    setSecureCookie(res, SESSION_COOKIE, sid, SESSION_TTL_MS / 1000, "Strict");
    res.status(200).json({
      ok: true,
      authenticated: true,
      message: "Authorization successful. The encrypted persistent session cookie is set for this browser."
    });
  } catch {
    res.status(500).send("Google authorization or secure session storage failed.");
  }
});

app.post("/auth/logout", (req, res) => {
  const origin = req.get("origin");
  const host = req.get("host");
  let originIsValid = false;
  try {
    const parsedOrigin = origin ? new URL(origin) : null;
    originIsValid = Boolean(
      parsedOrigin &&
      host &&
      parsedOrigin.protocol === "https:" &&
      parsedOrigin.host === host
    );
  } catch {
    originIsValid = false;
  }
  if (!originIsValid) return res.status(403).json({ error: "invalid_request_origin" });

  const sid = readCookie(req, SESSION_COOKIE);
  try {
    if (sid) sessionStore?.delete(sid);
  } catch {
    return res.status(503).json({ error: "session_store_unavailable" });
  }
  clearSecureCookie(res, SESSION_COOKIE);
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, authenticated: false });
});

app.get("/api/scripts/:scriptId/files", requireSession, async (req, res) => {
  if (!env.ALLOWED_SCRIPT_ID) return res.status(503).json({ error: "script_allowlist_not_configured" });
  if (req.params.scriptId !== env.ALLOWED_SCRIPT_ID) {
    return res.status(403).json({ error: "script_not_allowlisted" });
  }
  try {
    const script = google.script({ version: "v1", auth: res.locals.googleAuth });
    const result = await script.projects.getContent({ scriptId: env.ALLOWED_SCRIPT_ID });
    res.setHeader("Cache-Control", "no-store");
    const files = (result.data.files ?? []).map(file => ({
      name: file.name ?? "",
      type: file.type ?? "",
      source: file.source ?? ""
    }));
    res.json({
      scriptId: env.ALLOWED_SCRIPT_ID,
      sourceHash: hashFiles(files),
      files
    });
  } catch {
    res.status(502).json({ error: "apps_script_api_request_failed" });
  }
});


type ScriptSourceFile = { name: string; type: string; source: string };
const writeFilesSchema = z.array(z.object({
  name: z.string().min(1).max(128),
  type: z.string().min(1).max(32),
  source: z.string().max(300_000)
})).min(1).max(50);
const previewSchema = z.object({
  expectedCurrentHash: z.string().regex(/^[0-9a-f]{64}$/),
  files: writeFilesSchema
});
const applySchema = z.object({
  approvalToken: z.string().min(20).max(4096),
  files: writeFilesSchema
});

function normalizeFiles(files: ScriptSourceFile[]): ScriptSourceFile[] {
  return [...files]
    .map(file => ({ name: file.name, type: file.type, source: file.source }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function hashFiles(files: ScriptSourceFile[]): string {
  return createHash("sha256")
    .update(JSON.stringify(normalizeFiles(files)), "utf8")
    .digest("hex");
}

function validateReplacementFiles(current: ScriptSourceFile[], proposed: ScriptSourceFile[]): string | undefined {
  if (proposed.reduce((sum, file) => sum + Buffer.byteLength(file.source, "utf8"), 0) > 1_500_000) {
    return "source_payload_too_large";
  }
  const names = proposed.map(file => file.name);
  if (new Set(names).size !== names.length) return "duplicate_file_names";
  if (proposed.some(file => file.name.includes("/") || file.name.includes("\\") || /[\x00-\x1f]/.test(file.name))) {
    return "invalid_file_name";
  }
  const currentByName = new Map(current.map(file => [file.name, file.type]));
  if (current.length !== proposed.length) return "file_set_must_match_current_project";
  for (const file of proposed) {
    if (!currentByName.has(file.name) || currentByName.get(file.name) !== file.type) {
      return "file_set_must_match_current_project";
    }
  }
  return undefined;
}

type ApprovalPayload = {
  scriptId: string;
  founderEmail: string;
  currentHash: string;
  targetHash: string;
  expiresAt: number;
  nonce: string;
};

function signApproval(payload: ApprovalPayload): string {
  if (!encryptionKey) throw new Error("approval_signing_key_unavailable");
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = createHmac("sha256", encryptionKey).update(encoded).digest("hex");
  return encoded + "." + signature;
}

function verifyApproval(token: string): ApprovalPayload | undefined {
  if (!encryptionKey) return undefined;
  const parts = token.split(".");
  if (parts.length !== 2) return undefined;
  const expected = createHmac("sha256", encryptionKey).update(parts[0]).digest("hex");
  if (!safeEqual(parts[1], expected)) return undefined;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as ApprovalPayload;
    if (!payload.scriptId || !payload.founderEmail || !payload.currentHash ||
        !payload.targetHash || !Number.isFinite(payload.expiresAt) ||
        !payload.nonce || payload.expiresAt <= Date.now()) return undefined;
    return payload;
  } catch {
    return undefined;
  }
}

function consumeApprovalNonce(nonce: string, metadata: Record<string, unknown>): boolean {
  return consumeOneTimeNonce(join(env.DATA_DIR, "write-audit.jsonl"), nonce, metadata);
}

function auditWrite(event: Record<string, unknown>): boolean {
  try {
    const line = JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n";
    appendFileSync(join(env.DATA_DIR, "write-audit.jsonl"), line, { encoding: "utf8", mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

function requireFounderSession(req: Request, res: Response, next: NextFunction): void {
  requireSession(req, res, () => {
    const origin = req.get("origin");
    const host = req.get("host");
    let validOrigin = false;
    try {
      const parsed = origin ? new URL(origin) : null;
      validOrigin = Boolean(parsed && host && parsed.protocol === "https:" && parsed.host === host);
    } catch {
      validOrigin = false;
    }
    if (!validOrigin) {
      res.status(403).json({ error: "invalid_request_origin" });
      return;
    }
    const configuredFounderEmail = env.FOUNDER_EMAIL?.trim().toLowerCase();
    if (!configuredFounderEmail) {
      res.status(503).json({ error: "founder_identity_not_configured" });
      return;
    }
    void (async () => {
      const identity = google.oauth2({ version: "v2", auth: res.locals.googleAuth });
      const response = await identity.userinfo.get();
      const email = String(response.data.email ?? "").trim().toLowerCase();
      if (!response.data.verified_email || email !== configuredFounderEmail) {
        res.status(403).json({ error: "founder_access_required" });
        return;
      }
      res.locals.founderEmail = email;
      next();
    })().catch(() => {
      res.status(403).json({ error: "founder_identity_verification_failed" });
    });
  });
}

async function getAllowlistedScriptFiles(scriptId: string, auth: unknown): Promise<ScriptSourceFile[]> {
  const script = google.script({ version: "v1", auth: auth as never });
  const result = await script.projects.getContent({ scriptId });
  return (result.data.files ?? []).map(file => ({
    name: file.name ?? "",
    type: file.type ?? "",
    source: file.source ?? ""
  }));
}

app.post("/api/scripts/:scriptId/changes/preview", requireFounderSession, async (req, res) => {
  if (!env.ALLOWED_SCRIPT_ID || req.params.scriptId !== env.ALLOWED_SCRIPT_ID) {
    return res.status(403).json({ error: "script_not_allowlisted" });
  }
  const parsed = previewSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "invalid_change_proposal" });
  try {
    const current = await getAllowlistedScriptFiles(env.ALLOWED_SCRIPT_ID, res.locals.googleAuth);
    const currentHash = hashFiles(current);
    if (currentHash !== parsed.data.expectedCurrentHash) {
      return res.status(409).json({ error: "source_changed_since_review", currentHash });
    }
    const validationError = validateReplacementFiles(current, parsed.data.files);
    if (validationError) return res.status(400).json({ error: validationError });
    const targetHash = hashFiles(parsed.data.files);
    if (targetHash === currentHash) return res.status(400).json({ error: "no_changes_to_apply" });
    const expiresAt = Date.now() + 5 * 60 * 1000;
    const payload: ApprovalPayload = {
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail: String(res.locals.founderEmail),
      currentHash,
      targetHash,
      expiresAt,
      nonce: randomToken()
    };
    const approvalToken = signApproval(payload);
    const changedFiles = normalizeFiles(parsed.data.files)
      .filter(file => current.find(item => item.name === file.name)?.source !== file.source)
      .map(file => file.name);
    const auditLogged = auditWrite({
      event: "write_preview_created",
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail: payload.founderEmail,
      currentHash,
      targetHash,
      changedFiles,
      expiresAt
    });
    if (!auditLogged) return res.status(503).json({ error: "write_audit_unavailable" });
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      ok: true,
      scriptId: env.ALLOWED_SCRIPT_ID,
      currentHash,
      targetHash,
      changedFiles,
      approvalToken,
      expiresAt: new Date(expiresAt).toISOString(),
      message: "Preview only. No Apps Script source has been changed. Submit this one-time token to the apply endpoint to approve this exact source payload."
    });
  } catch {
    return res.status(502).json({ error: "apps_script_preview_failed" });
  }
});

app.post("/api/scripts/:scriptId/changes/apply", requireFounderSession, async (req, res) => {
  if (!env.ALLOWED_SCRIPT_ID || req.params.scriptId !== env.ALLOWED_SCRIPT_ID) {
    return res.status(403).json({ error: "script_not_allowlisted" });
  }
  const parsed = applySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "invalid_apply_request" });
  const approval = verifyApproval(parsed.data.approvalToken);
  const founderEmail = String(res.locals.founderEmail);
  if (!approval || approval.scriptId !== env.ALLOWED_SCRIPT_ID ||
      approval.founderEmail !== founderEmail ||
      approval.targetHash !== hashFiles(parsed.data.files)) {
    return res.status(403).json({ error: "approval_token_invalid_or_mismatched" });
  }

  let snapshotVersion: number | undefined;
  try {
    const script = google.script({ version: "v1", auth: res.locals.googleAuth });
    const current = await getAllowlistedScriptFiles(env.ALLOWED_SCRIPT_ID, res.locals.googleAuth);
    const currentHash = hashFiles(current);
    if (currentHash !== approval.currentHash) {
      return res.status(409).json({ error: "source_changed_after_approval", currentHash });
    }
    const validationError = validateReplacementFiles(current, parsed.data.files);
    if (validationError) return res.status(400).json({ error: validationError });

    const snapshot = await script.projects.versions.create({
      scriptId: env.ALLOWED_SCRIPT_ID,
      requestBody: { description: "Automatic pre-write snapshot by GPT AND YOU Gateway" }
    });
    snapshotVersion = snapshot.data.versionNumber ?? undefined;
    if (!snapshotVersion) return res.status(502).json({ error: "pre_write_snapshot_failed" });

    const snapshotAudited = auditWrite({
      event: "write_snapshot_created",
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail,
      sourceHash: currentHash,
      snapshotVersion
    });
    if (!snapshotAudited) return res.status(503).json({ error: "write_audit_unavailable", snapshotVersion });

    // Consume durably before any source mutation. Synchronous check+append is atomic
    // within this single Node process; production must remain single-replica.
    const nonceConsumed = consumeApprovalNonce(approval.nonce, {
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail,
      targetHash: approval.targetHash
    });
    if (!nonceConsumed) {
      return res.status(409).json({ error: "approval_token_already_used_or_audit_unavailable", snapshotVersion });
    }

    const rollback = async (): Promise<boolean> => {
      try {
        const snapshotContent = await script.projects.getContent({
          scriptId: env.ALLOWED_SCRIPT_ID,
          versionNumber: snapshotVersion
        });
        await script.projects.updateContent({
          scriptId: env.ALLOWED_SCRIPT_ID,
          requestBody: {
            files: (snapshotContent.data.files ?? []).map(file => ({
              name: file.name ?? "",
              type: file.type as never,
              source: file.source ?? ""
            }))
          }
        });
        return hashFiles(await getAllowlistedScriptFiles(env.ALLOWED_SCRIPT_ID, res.locals.googleAuth)) === currentHash;
      } catch {
        return false;
      }
    };

    const mutationResult = await runMutationWithRollback(
      async () => {
        await script.projects.updateContent({
          scriptId: env.ALLOWED_SCRIPT_ID,
          requestBody: {
            files: parsed.data.files.map(file => ({
              name: file.name,
              type: file.type as never,
              source: file.source
            }))
          }
        });
      },
      async () => hashFiles(await getAllowlistedScriptFiles(env.ALLOWED_SCRIPT_ID, res.locals.googleAuth)) === approval.targetHash,
      rollback
    );

    if (!mutationResult.verified) {
      auditWrite({
        event: "write_verification_failed",
        scriptId: env.ALLOWED_SCRIPT_ID,
        founderEmail,
        expectedHash: approval.targetHash,
        snapshotVersion,
        rollbackAttempted: mutationResult.rollbackAttempted,
        rollbackSucceeded: mutationResult.rollbackSucceeded
      });
      return res.status(502).json({
        error: "write_verification_failed",
        rollbackAttempted: mutationResult.rollbackAttempted,
        rollbackSucceeded: mutationResult.rollbackSucceeded,
        snapshotVersion
      });
    }
    const actualHash = approval.targetHash;

    let resultingVersion: number | undefined;
    try {
      const version = await script.projects.versions.create({
        scriptId: env.ALLOWED_SCRIPT_ID,
        requestBody: { description: "Founder-approved source update via GPT AND YOU Gateway" }
      });
      resultingVersion = version.data.versionNumber ?? undefined;
    } catch {
      resultingVersion = undefined;
    }

    const auditLogged = auditWrite({
      event: "write_applied_and_verified",
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail,
      previousHash: currentHash,
      appliedHash: actualHash,
      snapshotVersion,
      resultingVersion
    });
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      ok: true,
      verified: true,
      scriptId: env.ALLOWED_SCRIPT_ID,
      previousHash: currentHash,
      appliedHash: actualHash,
      snapshotVersion,
      resultingVersion: resultingVersion ?? null,
      auditLogged,
      message: "Source update was read back and hash-verified. No deployment or script execution was performed."
    });
  } catch {
    auditWrite({
      event: "write_failed",
      scriptId: env.ALLOWED_SCRIPT_ID,
      founderEmail,
      snapshotVersion: snapshotVersion ?? null
    });
    return res.status(502).json({
      error: "apps_script_write_failed",
      snapshotVersion: snapshotVersion ?? null,
      message: "The write did not complete cleanly. The approval token is consumed if mutation was reached; inspect the source and audit log before retrying."
    });
  }
});


app.use((_req, res) => res.status(404).json({ error: "not_found" }));
app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  res.status(500).json({ error: "internal_error" });
});

app.listen(env.PORT, "0.0.0.0", () => {
  process.stdout.write(`Remote Code Bridge listening on port ${env.PORT}\\n`);
});
