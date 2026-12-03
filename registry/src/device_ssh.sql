CREATE TABLE IF NOT EXISTS device_ssh_keys (
    installation_key BLOB PRIMARY KEY NOT NULL REFERENCES devices(installation_key),
    public_key BLOB UNIQUE NOT NULL CHECK(length(public_key) = 32 AND public_key != installation_key)
) STRICT;

CREATE TABLE IF NOT EXISTS device_ssh_exits (
    installation_key BLOB NOT NULL REFERENCES device_ssh_keys(installation_key),
    exit_id TEXT NOT NULL CHECK(length(exit_id) BETWEEN 1 AND 128),
    PRIMARY KEY (installation_key, exit_id)
) STRICT;

CREATE VIEW IF NOT EXISTS active_ssh_exits AS
SELECT e.exit_id, e.installation_key, k.public_key
FROM device_ssh_exits e JOIN device_ssh_keys k USING (installation_key)
JOIN devices d USING (installation_key) WHERE d.revoked_at IS NULL;

-- Independent operator approval; may be staged before device enrollment.
-- Existing grants without an explicit policy no longer emit any key.
CREATE TABLE IF NOT EXISTS managed_ssh_targets (
    installation_key BLOB NOT NULL REFERENCES devices(installation_key),
    exit_id TEXT NOT NULL CHECK(length(exit_id) BETWEEN 1 AND 128),
    authority TEXT NOT NULL CHECK(length(authority) BETWEEN 3 AND 53),
    PRIMARY KEY (installation_key, exit_id, authority)
) STRICT;
