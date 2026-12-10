-- Cloudflare D1 schema (already applied to clf-study-db)
CREATE TABLE IF NOT EXISTS progress (
  user_id    TEXT PRIMARY KEY,   -- Cognito "sub": the user's permanent unique ID
  data       TEXT NOT NULL,      -- the whole progress snapshot as JSON
  updated_at INTEGER NOT NULL    -- last save time (ms since 1970)
);
