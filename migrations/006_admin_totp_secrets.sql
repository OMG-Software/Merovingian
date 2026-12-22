-- merovingian-migration version=6 name=admin_totp_secrets direction=upgrade
-- statement create_admin_totp_secrets
CREATE TABLE "admin_totp_secrets" (user_id TEXT PRIMARY KEY, sealed_secret TEXT NOT NULL, last_used_step TEXT NOT NULL, enrolled_at_ms TEXT NOT NULL)
