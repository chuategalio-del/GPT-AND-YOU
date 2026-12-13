import express, { Request, Response, NextFunction } from "express";
import { randomBytes } from "node:crypto";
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

const oauth = new google.auth.OAuth2(
  env.GOOGLE_CLIENT_ID ?? "",
  env.GOOGLE_CLIENT_SECRET ?? "",
  env.GOOGLE_REDIRECT_URI ?? ""
);

const sessions = new Map<string, { access_token: string; refresh_token?: string; expiry_date?: number }>();
const oauthStates = new Map<string, number>();

function oauthReady(): boolean {
  return Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.GOOGLE_REDIRECT_URI);
}

function requireSession(req: Request, res: Response, next: NextFunction) {
  const sid = req.header("x-gayu-session");
  if (!sid) return res.status(401).json({ error: "authentication_required" });
  const session = sessions.get(sid);
  if (!session) return res.status(401).json({ error: "session_expired" });
  const requestAuth = new google.auth.OAuth2(
    env.GOOGLE_CLIENT_ID ?? "",
    env.GOOGLE_CLIENT_SECRET ?? "",
    env.GOOGLE_REDIRECT_URI ?? ""
  );
  requestAuth.setCredentials(session);
  res.locals.googleAuth = requestAuth;
  next();
}

app.get("/health", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, service: "gpt-and-you-remote-code-bridge", oauthConfigured: oauthReady() });
});

app.get("/auth/google", (_req, res) => {
  if (!oauthReady()) return res.status(503).json({ error: "oauth_not_configured" });
  const state = cryptoRandomState();
  oauthStates.set(state, Date.now() + 10 * 60_000);
  const url = oauth.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["https://www.googleapis.com/auth/script.projects.readonly"],
    state
  });
  res.redirect(url);
});

app.get("/auth/google/callback", async (req, res) => {
  if (!oauthReady()) return res.status(503).send("OAuth is not configured.");
  const state = String(req.query.state ?? "");
  const expiry = oauthStates.get(state);
  oauthStates.delete(state);
  if (!expiry || expiry < Date.now()) return res.status(400).send("Invalid or expired OAuth state.");
  const code = String(req.query.code ?? "");
  if (!code) return res.status(400).send("Missing OAuth authorization code.");
  try {
    const { tokens } = await oauth.getToken(code);
    if (!tokens.access_token) return res.status(401).send("Google did not return an access token.");
    const sid = cryptoRandomState() + cryptoRandomState();
    sessions.set(sid, {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token ?? undefined,
      expiry_date: tokens.expiry_date ?? undefined
    });
    res.setHeader("Cache-Control", "no-store");
    res.type("text/plain").send("Authorization successful. Session ID (store securely): " + sid);
  } catch {
    res.status(401).send("Google OAuth authorization failed.");
  }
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
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  res.status(500).json({ error: "internal_error" });
});

function cryptoRandomState(): string {
  return randomBytes(32).toString("hex");
}

app.listen(env.PORT, "0.0.0.0", () => {
  process.stdout.write(`Remote Code Bridge listening on port ${env.PORT}\n`);
});
