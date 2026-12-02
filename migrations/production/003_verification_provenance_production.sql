-- Production-safe PostgreSQL migration for Auth verification metadata.
-- Existing rows with no provenance evidence are marked "unknown"; this does
-- not assert that they were OTP-verified or change their verification state.
-- Existing non-NULL values are preserved.

DO $$
DECLARE
    users_oid oid := to_regclass('users');
    col record;
    column_attnum smallint;
    found_type text;
    found_not_null boolean;
BEGIN
    IF users_oid IS NULL THEN
        RAISE EXCEPTION 'Auth production migration requires table users in the active search_path';
    END IF;

    ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_provenance VARCHAR(64);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_reason VARCHAR(255);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS verified_by VARCHAR(255);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;

    FOR col IN
        SELECT * FROM (VALUES
            ('verification_provenance', 'character varying(64)', true),
            ('verification_reason', 'character varying(255)', false),
            ('verified_by', 'character varying(255)', false),
            ('verified_at', 'timestamp with time zone', false)
        ) AS definitions(column_name, expected_type, expected_not_null)
    LOOP
        SELECT attnum, format_type(atttypid, atttypmod), attnotnull
        INTO column_attnum, found_type, found_not_null
        FROM pg_attribute
        WHERE attrelid = users_oid
          AND attname = col.column_name
          AND NOT attisdropped;

        IF column_attnum IS NULL OR found_type <> col.expected_type THEN
            RAISE EXCEPTION 'Auth users.% has incompatible type; expected %, found %',
                col.column_name, col.expected_type, COALESCE(found_type, 'missing');
        END IF;

        IF NOT col.expected_not_null AND found_not_null THEN
            EXECUTE format('ALTER TABLE users ALTER COLUMN %I DROP NOT NULL', col.column_name);
        END IF;
    END LOOP;

    -- Neutral provenance only. Do not infer verification method, reason,
    -- actor, timestamp, or change is_verified for any existing account.
    UPDATE users
    SET verification_provenance = 'unknown'
    WHERE verification_provenance IS NULL;

    ALTER TABLE users
        ALTER COLUMN verification_provenance SET DEFAULT 'otp';
    ALTER TABLE users
        ALTER COLUMN verification_provenance SET NOT NULL;
END
$$;
