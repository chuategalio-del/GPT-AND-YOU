ALTER TABLE gayu_agent_tasks DROP CONSTRAINT IF EXISTS gayu_agent_tasks_task_type_check;
ALTER TABLE gayu_agent_tasks ADD CONSTRAINT gayu_agent_tasks_task_type_check
  CHECK (task_type IN ('analyze','draft','research','collaborate'));
