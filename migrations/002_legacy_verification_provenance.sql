-- Add provenance metadata for legacy owner-attested verification without overwriting existing Auth data.
-- This migration is for local/dev/test databases only; do not apply to production.
-- PostgreSQL migration for schema 001; column additions are idempotent and safe to rerun.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS verification_provenance varchar(64) NOT NULL DEFAULT 'otp';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS verification_reason varchar(255);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS verified_by varchar(255);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS verified_at timestamptz;

UPDATE users
SET verification_provenance = 'otp'
WHERE verification_provenance IS NULL;
