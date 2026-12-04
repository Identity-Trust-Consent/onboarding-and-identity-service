-- Proposed managed-browser inventory. Apply only when the associated API is deployed.
-- A credential identifies a browser installation; it is not proof of physical hardware.
CREATE TABLE IF NOT EXISTS managed_device_inventory (
    id UUID PRIMARY KEY,
    organization_id VARCHAR(128) NOT NULL,
    application_id VARCHAR(128) NOT NULL,
    subject_id VARCHAR(256) NOT NULL,
    display_name VARCHAR(150) NOT NULL,
    credential_hash BYTEA UNIQUE,
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACTIVE', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(256) NOT NULL,
    enrolled_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_managed_device_owner
    ON managed_device_inventory (organization_id, application_id, subject_id, status);

CREATE TABLE IF NOT EXISTS managed_device_observation (
    id UUID PRIMARY KEY,
    organization_id VARCHAR(128) NOT NULL,
    application_id VARCHAR(128) NOT NULL,
    subject_id VARCHAR(256) NOT NULL,
    session_id VARCHAR(128) NOT NULL,
    browser_marker_hash BYTEA NOT NULL,
    managed_device_id UUID REFERENCES managed_device_inventory(id),
    observed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_managed_device_observation_window
    ON managed_device_observation (organization_id, application_id, subject_id, observed_at DESC);
