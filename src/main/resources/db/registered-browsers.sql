-- Apply to the identity database before enabling remembered-browser registration.
-- Credential hashes are stored instead of reusable browser credentials.
CREATE TABLE IF NOT EXISTS registered_browser (
    id UUID PRIMARY KEY,
    organization_id VARCHAR(128) NOT NULL,
    application_id VARCHAR(128) NOT NULL,
    subject_id VARCHAR(256) NOT NULL,
    credential_hash BYTEA NOT NULL UNIQUE,
    display_name VARCHAR(150) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_registered_browser_owner
    ON registered_browser (organization_id, application_id, subject_id, status);

CREATE TABLE IF NOT EXISTS browser_session_binding (
    organization_id VARCHAR(128) NOT NULL,
    application_id VARCHAR(128) NOT NULL,
    subject_id VARCHAR(256) NOT NULL,
    session_id VARCHAR(128) NOT NULL,
    browser_id UUID NOT NULL REFERENCES registered_browser(id),
    bound_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_verified_at TIMESTAMPTZ,
    PRIMARY KEY (organization_id, application_id, subject_id, session_id)
);
