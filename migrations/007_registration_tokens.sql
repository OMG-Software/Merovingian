-- merovingian-migration version=7 name=registration_tokens direction=upgrade
-- statement create_registration_tokens
CREATE TABLE "registration_tokens" (token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, created_by TEXT NOT NULL, created_ms TEXT NOT NULL, expires_ms TEXT NOT NULL, uses_allowed TEXT NOT NULL, uses_completed TEXT NOT NULL)
