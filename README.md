# GPT AND YOU — Remote Code Bridge

A controlled gateway for inspecting one allowlisted Google Apps Script project and preparing Founder-approved source changes.

## Current bootstrap scope

- Node.js 20+ / TypeScript service suitable for Railway.
- Google OAuth authorization using the least-privilege `script.projects.readonly` scope.
- `GET /health` health check.
- `GET /auth/google` starts Google OAuth.
- `GET /auth/google/callback` completes authorization and sets an HttpOnly browser session cookie.
- `POST /auth/logout` clears the browser session.
- `GET /api/scripts/:scriptId/files` reads the allowlisted Apps Script project source using the browser session cookie.

## Session and OAuth security

- OAuth state is bound to a short-lived, HttpOnly, Secure, SameSite=Lax cookie and checked against the callback state.
- The session identifier is held only in an HttpOnly, Secure, SameSite=Strict cookie; it is never returned in the callback response or expected in a custom request header.
- Session cookies expire after seven days. Expired in-memory entries are pruned opportunistically.
- Responses containing authentication/session outcomes or source are marked `Cache-Control: no-store`.
- The callback never logs or displays OAuth tokens, authorization codes, or session identifiers.

## Important limitations

This is a security improvement for the bootstrap, not a production-ready identity/session platform. OAuth state and session records remain in process memory. A Railway restart or replacement instance invalidates active sessions and in-flight OAuth state. The next hardening stage should use a durable, encrypted session store with key rotation and explicit revocation before multi-instance or long-lived production use.

The current browser-cookie flow assumes the Gateway is used from the same browser origin. Do not expose session cookies to client-side JavaScript or forward them to unrelated origins.

## Required configuration

Copy `.env.example` values into the deployment environment (Railway Variables). Never commit real credentials.

- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI` — exact deployed callback URL ending in `/auth/google/callback`
- `ALLOWED_SCRIPT_ID` — the intended GPT AND YOU Apps Script ID
- `PORT` — supplied by Railway

In Google Cloud, enable the Google Apps Script API and configure the OAuth consent screen. Add the exact callback URL as an authorized redirect URI on the OAuth client.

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
