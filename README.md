# GPT AND YOU — Native Node.js Platform

Google Apps Script is no longer part of the target architecture. The native backend runs on Node.js 20+ and PostgreSQL (Railway-compatible).

## Included in this migration foundation
- Native health/readiness endpoints.
- PostgreSQL schema for conversations, messages, approved AI Memory, pending memory proposals, and audit events.
- Gemini chat endpoint.
- Founder-key protected API.
- Memory approval is transactional: an item enters `gayu_memory` only after an explicit Founder approval.
- Idempotent review protection through row locking and pending-state validation.

## Railway variables
- `DATABASE_URL` — reference the Railway PostgreSQL service.
- `FOUNDER_API_KEY` — random secret of at least 32 characters.
- `GEMINI_API_KEY` — Gemini API key, stored only in Railway Variables.
- `GEMINI_MODEL` — defaults to `gemini-2.5-flash`.
- `PORT` — supplied by Railway.

## Build and run
```sh
npm install
npm run typecheck
npm run build
npm start
```

Apply `db/migrations/001_native_core.sql` once to the target PostgreSQL database before enabling the API.

## API
- `GET /health`
- `GET /ready`
- `POST /api/conversations`
- `GET /api/conversations`
- `GET /api/conversations/:id/messages`
- `POST /api/chat` body: `{ "conversationId": "optional UUID", "message": "..." }`
- `GET /api/founder/memory/proposals`
- `POST /api/founder/memory/proposals/:id/review` body: `{ "decision": "approve" | "reject" }`
- `GET /api/founder/memory`

Founder endpoints require `x-founder-key`. Do not expose the key in browser code; a production web session/BFF must hold it server-side. This branch is a migration foundation and is not deployed. It does not yet migrate historical Sheets data, implement the full previous Agent/War Room/Recovery feature set, or replace the frontend.
