ALTER TABLE gayu_agent_tasks
  ADD COLUMN IF NOT EXISTS code_application_status TEXT NOT NULL DEFAULT 'pending'
  CHECK (code_application_status IN ('pending','publishing','published','failed'));
ALTER TABLE gayu_agent_tasks
  ADD COLUMN IF NOT EXISTS code_applied_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS gayu_agent_tasks_code_application_idx
  ON gayu_agent_tasks(code_application_status) WHERE code_proposal IS NOT NULL;
