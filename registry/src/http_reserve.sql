-- Install only on the current authoritative registry, never on a stale read replica.
CREATE TABLE IF NOT EXISTS http_reserve_access (
    installation_key BLOB NOT NULL REFERENCES devices(installation_key),
    audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 96),
    PRIMARY KEY (installation_key, audience)
) STRICT;

CREATE TABLE IF NOT EXISTS http_reserve_grants (
    installation_key BLOB NOT NULL,
    audience TEXT NOT NULL,
    credential_hash BLOB UNIQUE NOT NULL CHECK (length(credential_hash) = 32),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    PRIMARY KEY (installation_key, audience),
    FOREIGN KEY (installation_key, audience) REFERENCES http_reserve_access ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS http_reserve_nonces (
    installation_key BLOB NOT NULL REFERENCES devices(installation_key),
    nonce_hash BLOB NOT NULL CHECK (length(nonce_hash) = 32),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (installation_key, nonce_hash)
) STRICT;
CREATE INDEX IF NOT EXISTS http_reserve_nonce_expiry ON http_reserve_nonces(expires_at);
