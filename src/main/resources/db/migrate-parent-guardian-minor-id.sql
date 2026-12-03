-- Repairs the original BIGINT minor_id schema only when no guardian records exist.
-- BIGINT values cannot be converted to identity_users UUIDs without a mapping.
BEGIN;
LOCK TABLE parent_guardian IN ACCESS EXCLUSIVE MODE;
DO $$
DECLARE minor_type text;
BEGIN
    SELECT data_type INTO minor_type FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'parent_guardian' AND column_name = 'minor_id';
    IF minor_type = 'bigint' THEN
        IF EXISTS (SELECT 1 FROM parent_guardian) THEN
            RAISE EXCEPTION 'parent_guardian contains records; map existing minor IDs to identity_users UUIDs before migration';
        END IF;
        ALTER TABLE parent_guardian ALTER COLUMN minor_id TYPE UUID USING NULL::UUID;
    ELSIF minor_type IS DISTINCT FROM 'uuid' THEN
        RAISE EXCEPTION 'Unexpected parent_guardian.minor_id type: %', minor_type;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint c
        WHERE c.conrelid = 'parent_guardian'::regclass AND c.contype = 'f'
          AND c.confrelid = 'identity_users'::regclass
          AND c.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='parent_guardian'::regclass AND attname='minor_id')]::smallint[]) THEN
        ALTER TABLE parent_guardian ADD CONSTRAINT fk_parent_guardian_minor FOREIGN KEY (minor_id) REFERENCES identity_users(id);
    END IF;
END $$;
COMMIT;
