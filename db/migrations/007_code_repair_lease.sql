ALTER TABLE gayu_agent_tasks
  ADD COLUMN IF NOT EXISTS code_repair_in_progress BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS code_repair_started_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS gayu_agent_tasks_repair_lease_idx
  ON gayu_agent_tasks(code_repair_started_at)
  WHERE code_repair_in_progress = true;
