# GPT AND YOU — Native Node.js Platform

Google Apps Script is no longer part of the target architecture. The native backend runs on Node.js 20+ and PostgreSQL (Railway-compatible).

## Included in this migration foundation
- Native health/readiness endpoints.
- PostgreSQL schema for conversations, messages, approved AI Memory, pending memory proposals, and audit events.
- Gemini chat endpoint.
- Founder-key protected API.
- Memory approval is transactional: an item enters `gayu_memory` only after an explicit Founder approval.
- Gemini chat receives a bounded context built only from Founder-approved AI Memory (up to 20 entries / 8,000 characters); memory is treated as contextual data, not instructions.
- Idempotent review protection through row locking and pending-state validation.

## Railway variables
- `DATABASE_URL` — reference the Railway PostgreSQL service.
- `FOUNDER_API_KEY` — random secret of at least 32 characters.
- `GEMINI_API_KEY` — Gemini API key, stored only in Railway Variables.
- `GEMINI_MODEL` — defaults to `gemini-2.5-flash`.
- `GITHUB_TOKEN` — optional server-side token with repository Contents and Pull requests write permissions; required for repository-aware code tasks and PR publishing.
- `GITHUB_REPOSITORY` — defaults to `chuategalio-del/GPT-AND-YOU`.
- `GITHUB_BASE_BRANCH` — defaults to `main`.
- `PORT` — supplied by Railway.

## Build and run
```sh
npm install
npm run typecheck
npm run build
npm start
```

Apply migrations in order: `db/migrations/001_native_core.sql`, then `db/migrations/002_agent_runtime.sql`, then `db/migrations/003_agent_collaboration.sql`, then `db/migrations/004_agent_code_writer.sql`, then `db/migrations/005_code_application_safety.sql`, then `db/migrations/006_agent_code_repair.sql`, then `db/migrations/007_code_repair_lease.sql`, before enabling the API.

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
- `POST /api/founder/agents/tasks` (Gemini tasks enter pending state; task types include `collaborate` and `code`)
- `POST /api/founder/agents/tasks/:id/repair-code` (diagnose failed PR checks and request a bounded repair on the same PR branch; max 2 repairs)\n- `GET /api/founder/agents/tasks/:id/code-proposal` (inspect full generated files before approving publication)
- `POST /api/founder/agents/tasks/:id/apply-code` (Founder-approved code proposal is published to an isolated GitHub branch and opened as a PR)
- `GET /api/founder/agents/tasks`
- `POST /api/founder/agents/tasks/:id/review` (approve/reject)
- `POST /api/founder/agents/tasks/:id/run` (approved tasks only; max 2 concurrent)
- `GET /api/founder/agents/events`

Founder endpoints require `x-founder-key`. Do not expose the key in browser code; a production web session/BFF must hold it server-side. For `code` tasks, Gemini first reads a bounded snapshot of the current repository from the configured base branch, then generates full-file proposals (up to five files) restricted to `src/`, `tests/`, `db/migrations/`, and `README.md`. Proposal validation is covered by automated tests. After a PR is opened, the Founder can request a CI diagnosis; if checks fail, Gemini receives check-run diagnostics and the current PR branch snapshot, then pushes a bounded repair to the same branch (maximum two repair attempts). Repair execution uses a PostgreSQL lease so concurrent requests cannot modify the same PR branch; leases older than ten minutes can be reclaimed after a process interruption. Code publication has a one-time application state to prevent duplicate PR creation. A separate Founder-only `apply-code` action publishes the proposal to a new GitHub branch and opens a pull request; it never merges or deploys. Set `GITHUB_TOKEN` with repository Contents and Pull requests write permissions, plus optional `GITHUB_REPOSITORY` and `GITHUB_BASE_BRANCH`. The token is server-side only.

Only the Gemini model provider is currently connected. `collaborate` runs three role-specific perspectives (Planner, Critic, Reviewer) concurrently, then a synthesis pass; these are role-separated calls to the same configured model, not independent model vendors or autonomous agents. All tasks require explicit Founder approval before execution; runtime concurrency is capped at two. Each model call has a 25-second timeout. This branch is a migration foundation and is not deployed. It does not yet migrate historical Sheets data, implement the full previous Agent/War Room/Recovery feature set, or replace the frontend.
