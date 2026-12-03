-- Apply to the onboarding database before deploying minor registration.
-- Existing BIGINT minor_id columns require migrate-parent-guardian-minor-id.sql;
-- CREATE TABLE IF NOT EXISTS does not alter an existing table.
CREATE TABLE IF NOT EXISTS parent_guardian (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    email VARCHAR(255) NOT NULL,
    contact_no VARCHAR(15) NOT NULL,
    aadhaar_no VARCHAR(12) NOT NULL,
    minor_aadhaar_no VARCHAR(12) NOT NULL,
    uploaded_doc TEXT,
    dob DATE NOT NULL,
    minor_id UUID NOT NULL REFERENCES identity_users(id),
    relation_with_minor VARCHAR(30) NOT NULL CHECK (relation_with_minor IN ('PARENT', 'LEGAL_GUARDIAN')),
    verification_status VARCHAR(20) DEFAULT 'PENDING',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_parent_minor UNIQUE (aadhaar_no, minor_id)
);
