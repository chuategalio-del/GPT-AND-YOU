CREATE TABLE IF NOT EXISTS gayu_agent_tasks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_id TEXT NOT NULL CHECK (agent_id IN ('agent:gemini','agent:script')),
  task_type TEXT NOT NULL CHECK (task_type IN ('analyze','draft','research')),
  input_text TEXT NOT NULL CHECK (char_length(input_text) BETWEEN 1 AND 12000),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','running','completed','failed')),
  output_text TEXT,
  error_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS gayu_agent_tasks_status_created_idx ON gayu_agent_tasks(status,created_at);
CREATE TABLE IF NOT EXISTS gayu_agent_events (
  id BIGSERIAL PRIMARY KEY,
  task_id UUID REFERENCES gayu_agent_tasks(id),
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
