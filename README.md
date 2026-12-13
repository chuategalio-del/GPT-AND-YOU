# GPT AND YOU — Remote Code Bridge

A controlled gateway for inspecting one allowlisted Google Apps Script project and preparing Founder-approved source changes.

## Current bootstrap scope

- Node.js 20+ / TypeScript service suitable for Railway.
- Google OAuth authorization using the least-privilege `script.projects.readonly` scope.
- `GET /health` health check.
- `GET /auth/google` starts Google OAuth.
- `GET /auth/google/callback` completes authorization and sets an HttpOnly browser session cookie.
- `POST /auth/logout` revokes the stored browser session and clears its cookie.
- `GET /api/scripts/:scriptId/files` reads the allowlisted Apps Script project source using the browser session cookie.

## Session and OAuth security

- OAuth state is bound to a short-lived, HttpOnly, Secure, SameSite=Lax cookie and checked against the callback state. OAuth state is intentionally kept in process memory; a restart invalidates an in-flight OAuth attempt, which can simply be restarted.
- The session identifier is held only in an HttpOnly, Secure, SameSite=Strict cookie; it is never returned in the callback response or expected in a custom request header.
- Logout rejects requests without an HTTPS Origin matching the Gateway host, providing an explicit same-origin CSRF check in addition to SameSite cookie restrictions.
- Only a SHA-256 hash of the session identifier is stored. Google credentials are encrypted at rest using AES-256-GCM with a 32-byte key supplied through `SESSION_ENCRYPTION_KEY`.
- The encrypted session file is stored under `DATA_DIR` (Railway mount: `/data`). Writes use a temporary file and atomic rename; the file is created with owner-only permissions.
- Session records expire after seven days. Logout removes the server-side record. Expired records are pruned.
- Google token refresh events update the encrypted stored credentials. Tokens, authorization codes, session identifiers, and full upstream error payloads are never logged or returned.
- Responses containing authentication/session outcomes or source are marked `Cache-Control: no-store`.

## Deployment constraints

- The encrypted file store requires a persistent Railway volume mounted at `/data`; without it, the filesystem may be ephemeral and sessions will not survive replacement.
- Run exactly one Gateway replica while using this file-backed store. Do not scale horizontally or attach the same file store to multiple processes. A future multi-instance deployment should migrate to a transactional shared database.
- Keep `SESSION_ENCRYPTION_KEY` stable and backed up securely. Rotating it without re-encrypting existing records makes current sessions unreadable and requires users to authenticate again.
- OAuth state is short-lived and memory-only. A process restart during Google consent requires the user to restart the authorization flow.
- This hardening is a single-instance persistent session foundation, not a complete production identity platform. Review operational backups, key recovery, alerting, and shared-store migration before scaling or long-term production use.

## Required configuration

Copy `.env.example` values into the deployment environment (Railway Variables). Never commit real credentials.

- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI` — exact deployed callback URL ending in `/auth/google/callback`
- `ALLOWED_SCRIPT_ID` — the intended GPT AND YOU Apps Script ID
- `SESSION_ENCRYPTION_KEY` — exactly 32 random bytes encoded as 64 hexadecimal characters; keep it secret and stable
- `DATA_DIR` — persistent volume mount path; use `/data` on Railway
- `PORT` — supplied by Railway

In Google Cloud, enable the Google Apps Script API and configure the OAuth consent screen. Add the exact callback URL as an authorized redirect URI on the OAuth client. The JavaScript origin, if configured, must contain only the scheme and host, with no path.

In the Apps Script dashboard, enable API access for third-party applications. The user must authorize the gateway with the read-only scope.

## Safety boundaries

- Only the configured script ID is accessible.
- The gateway requests read-only Apps Script scope.
- There is no source update, deployment, or execution endpoint in this bootstrap.
- Do not add `script.projects` write scope until a separately reviewed approval workflow exists.
- Apps Script `projects.updateContent` replaces the project's complete file set. Any future write path must first fetch and snapshot the complete current file set, produce a reviewable diff, require explicit Founder approval, and reject stale proposals if the live source changed.
- Never log OAuth tokens, secrets, authorization codes, or full upstream error payloads.

## Local checks

```sh
npm install
npm run typecheck
npm run build
npm start
```

No Railway deployment is performed by this repository bootstrap.
