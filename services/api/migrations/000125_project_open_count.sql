-- 000125_project_open_count.sql
-- How often a person opened a project, next to when they last did, so the
-- shortlist can later put the projects somebody works in every day first.
ALTER TABLE project_shortlist ADD COLUMN IF NOT EXISTS open_count INTEGER NOT NULL DEFAULT 0;
