ALTER TABLE findings ADD COLUMN IF NOT EXISTS path text;
ALTER TABLE patches ADD COLUMN IF NOT EXISTS base_branch text;
ALTER TABLE patches ADD COLUMN IF NOT EXISTS base_sha text;
