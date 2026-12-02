-- The coordinator enables foreign_keys on every connection before opening a transaction.
CREATE TABLE subscriptions (
    id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    device_limit INTEGER CHECK (device_limit IS NULL OR device_limit > 0)
) STRICT;

-- A legacy identifier is attached only after its original credential verifier succeeds.
CREATE TABLE account_aliases (
    legacy_user_id TEXT PRIMARY KEY NOT NULL,
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
    display_name TEXT NOT NULL
) STRICT;

-- Revocation keeps the binding so a revoked installation cannot silently re-enrol.
CREATE TABLE devices (
    installation_key BLOB PRIMARY KEY NOT NULL CHECK (length(installation_key) = 32),
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
    display_name TEXT NOT NULL,
    enrolled_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    revoked_at INTEGER
) STRICT;

CREATE INDEX active_devices ON devices(subscription_id) WHERE revoked_at IS NULL;

CREATE TRIGGER reserve_device_slot BEFORE INSERT ON devices
WHEN NEW.revoked_at IS NULL AND
     (SELECT count(*) FROM devices WHERE subscription_id = NEW.subscription_id AND revoked_at IS NULL)
     >= (SELECT device_limit FROM subscriptions WHERE id = NEW.subscription_id)
BEGIN
    SELECT RAISE(ABORT, 'device_limit_reached');
END;

CREATE TRIGGER protect_device_binding BEFORE UPDATE OF installation_key, subscription_id, revoked_at ON devices
WHEN OLD.installation_key != NEW.installation_key OR OLD.subscription_id != NEW.subscription_id
     OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'device_binding_is_permanent');
END;

CREATE TABLE pairing_requests (
    challenge_hash BLOB PRIMARY KEY NOT NULL CHECK (length(challenge_hash) = 32),
    installation_key BLOB NOT NULL CHECK (length(installation_key) = 32),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;
