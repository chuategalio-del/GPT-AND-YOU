# GPT AND YOU — Remote Code Bridge

A controlled gateway for inspecting one allowlisted Google Apps Script project and preparing Founder-approved source changes.

## Current bootstrap scope

- Node.js 20+ / TypeScript service suitable for Railway.
- Google OAuth authorization with `openid`, `email`, and `script.projects` scopes; write routes additionally verify the signed-in Google identity against `FOUNDER_EMAIL`.
- `GET /health` health check.
- `GET /auth/google` starts Google OAuth.
- `GET /auth/google/callback` completes authorization and sets an HttpOnly browser session cookie.
- `POST /auth/logout` revokes the stored browser session and clears its cookie.
- `GET /api/scripts/:scriptId/files` reads the allowlisted Apps Script project source and returns a canonical SHA-256 source hash.
- `POST /api/scripts/:scriptId/changes/preview` validates a complete proposed file set, checks the expected live-source hash, and returns a five-minute HMAC-signed approval token. It does not write source.
- `POST /api/scripts/:scriptId/changes/apply` accepts only the exact payload bound to a valid approval token, creates a pre-write Apps Script version, updates source, reads it back, and verifies the resulting hash. On verification mismatch it attempts rollback to the pre-write version.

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
- `FOUNDER_EMAIL` — exact verified Google account email allowed to invoke source-write routes
- `SESSION_ENCRYPTION_KEY` — exactly 32 random bytes encoded as 64 hexadecimal characters; keep it secret and stable
- `DATA_DIR` — persistent volume mount path; use `/data` on Railway
- `PORT` — supplied by Railway

In Google Cloud, enable the Google Apps Script API and configure the OAuth consent screen. Add the exact callback URL as an authorized redirect URI on the OAuth client. The JavaScript origin, if configured, must contain only the scheme and host, with no path.

In the Apps Script dashboard, enable API access for third-party applications. The Founder must authorize the gateway with the requested `openid`, `email`, and `script.projects` scopes. Re-authorize the existing OAuth session after deploying a version that changes scopes.

## Source-write safety boundaries

- Only the configured `ALLOWED_SCRIPT_ID` can be read or written.
- Read and write operations require the encrypted browser session. Write routes additionally require a verified Google email matching `FOUNDER_EMAIL` and a same-origin HTTPS request.
- A write is a two-step operation: preview first, then apply with the short-lived HMAC-signed approval token returned by preview. The token is bound to the Founder identity, script ID, current source hash, and exact proposed source hash.
- Proposals are rejected if the live source changed after review, if file names/types differ from the existing project, if names are duplicated/unsafe, or if the payload exceeds the configured limit.
- Before changing source, the gateway creates an immutable Apps Script version as a rollback snapshot. It then calls `projects.updateContent`, reads the source back, and compares the canonical SHA-256 hash. A mismatch triggers an attempted rollback to the snapshot.
- Write audit events are appended to `DATA_DIR/write-audit.jsonl`; they contain hashes, file names, version numbers, timestamps, and Founder email, never source text or credentials. Approval nonces are hashed and durably marked consumed before snapshot/mutation; replay is rejected, and a failed attempt requires a new preview. The synchronous check-and-append relies on the Gateway running as a single Node process/replica; use a shared transactional store/lock before scaling horizontally.
- This API changes Apps Script source only. It does not deploy a web app, execute Apps Script functions, or run tests inside Apps Script.
- Apps Script `projects.updateContent` replaces the project's complete file set. This implementation deliberately requires the proposed file set to match the live set exactly; additions/deletions require a separate reviewed workflow.
- `npm test` exercises durable replay rejection and rollback after both thrown writes and failed read-back verification.
- Never log OAuth tokens, secrets, authorization codes, session identifiers, or full upstream error payloads.

## Local checks

```sh
npm install
npm run typecheck
npm run build
npm start
```

No Railway deployment is performed by this repository bootstrap.
