ALTER TABLE gayu_agent_tasks
  ADD COLUMN IF NOT EXISTS code_revision_count INTEGER NOT NULL DEFAULT 0
  CHECK (code_revision_count BETWEEN 0 AND 3);
ALTER TABLE gayu_agent_tasks
  ADD COLUMN IF NOT EXISTS code_last_ci_summary TEXT;
