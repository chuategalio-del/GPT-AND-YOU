import express, { Request, Response, NextFunction } from "express";
import { randomBytes, timingSafeEqual } from "node:crypto";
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
  ALLOWED_SCRIPT_ID: z.string().min(10).optional()
});

const env = envSchema.parse(process.env);
const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "32kb" }));
app.use(rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: true, legacyHeaders: false }));

const SESSION_COOKIE = "__Host-gayu_session";
const OAUTH_STATE_COOKIE = "__Host-gayu_oauth_state";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

type StoredSession = {
  access_token: string;
  refresh_token?: string;
  expiry_date?: number;
  expiresAt: number;
};

const oauth = new google.auth.OAuth2(
  env.GOOGLE_CLIENT_ID ?? "",
  env.GOOGLE_CLIENT_SECRET ?? "",
  env.GOOGLE_REDIRECT_URI ?? ""
);

const sessions = new Map<string, StoredSession>();
const oauthStates = new Map<string, number>();

function oauthReady(): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.GOOGLE_REDIRECT_URI);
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
  for (const [sid, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(sid);
  }
}

function requireSession(req: Request, res: Response, next: NextFunction) {
  const sid = readCookie(req, SESSION_COOKIE);
  if (!sid) return res.status(401).json({ error: "authentication_required" });

  const session = sessions.get(sid);
  if (!session || session.expiresAt <= Date.now()) {
    if (session) sessions.delete(sid);
    clearSecureCookie(res, SESSION_COOKIE);
    return res.status(401).json({ error: "session_expired" });
  }

  const requestAuth = new google.auth.OAuth2(
    env.GOOGLE_CLIENT_ID ?? "",
    env.GOOGLE_CLIENT_SECRET ?? "",
    env.GOOGLE_REDIRECT_URI ?? ""
  );
  requestAuth.setCredentials({
    access_token: session.access_token,
    refresh_token: session.refresh_token,
    expiry_date: session.expiry_date
  });
  res.locals.googleAuth = requestAuth;
  next();
}

app.get("/health", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, service: "gpt-and-you-remote-code-bridge", oauthConfigured: oauthReady() });
});

app.get("/auth/google", (_req, res) => {
  if (!oauthReady()) return res.status(503).json({ error: "oauth_not_configured" });

  pruneExpiredEntries();
  const state = randomToken();
  oauthStates.set(state, Date.now() + OAUTH_STATE_TTL_MS);
  setSecureCookie(res, OAUTH_STATE_COOKIE, state, OAUTH_STATE_TTL_MS / 1000, "Lax");

  const url = oauth.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["https://www.googleapis.com/auth/script.projects.readonly"],
    state
  });
  res.redirect(url);
});

app.get("/auth/google/callback", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!oauthReady()) return res.status(503).send("OAuth is not configured.");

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

    pruneExpiredEntries();
    const sid = randomToken();
    sessions.set(sid, {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token ?? undefined,
      expiry_date: tokens.expiry_date ?? undefined,
      expiresAt: Date.now() + SESSION_TTL_MS
    });
    setSecureCookie(res, SESSION_COOKIE, sid, SESSION_TTL_MS / 1000, "Strict");
    res.status(200).json({
      ok: true,
      authenticated: true,
      message: "Authorization successful. The secure session cookie is set for this browser."
    });
  } catch {
    res.status(401).send("Google OAuth authorization failed.");
  }
});

app.post("/auth/logout", (req, res) => {
  const sid = readCookie(req, SESSION_COOKIE);
  if (sid) sessions.delete(sid);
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
    res.json({
      scriptId: env.ALLOWED_SCRIPT_ID,
      files: (result.data.files ?? []).map(file => ({
        name: file.name,
        type: file.type,
        source: file.source ?? ""
      }))
    });
  } catch {
    res.status(502).json({ error: "apps_script_api_request_failed" });
  }
});

app.use((_req, res) => res.status(404).json({ error: "not_found" }));
app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  res.status(500).json({ error: "internal_error" });
});

app.listen(env.PORT, "0.0.0.0", () => {
  process.stdout.write(`Remote Code Bridge listening on port ${env.PORT}\\n`);
});
