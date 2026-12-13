# GPT AND YOU — Remote Code Bridge

A controlled gateway for inspecting one allowlisted Google Apps Script project and preparing Founder-approved source changes.

## Current bootstrap scope

- Node.js 20+ / TypeScript service suitable for Railway.
- Google OAuth authorization using the least-privilege `script.projects.readonly` scope.
- `GET /health` health check.
- `GET /auth/google` starts Google OAuth.
- `GET /auth/google/callback` completes authorization.
- `GET /api/scripts/:scriptId/files` reads the allowlisted Apps Script project source.

## Important limitations

This is an initial foundation, not a production-ready deployment. Temporary OAuth state and session stores are held in process memory and are lost on restart. The callback displays a session token once; treat it as a secret. Before production use, replace this bootstrap session mechanism with a durable encrypted session store, secure browser session cookies, CSRF protections, and a reviewed login UX.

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
