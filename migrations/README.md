# Auth PostgreSQL migration execution

The Auth SQL migrations are PostgreSQL-specific. Production execution must use an explicit allow-list and a migration ledger;
do not run every numbered SQL file found recursively or lexicographically.

## Fresh installation

1. Apply `001_initial_schema.sql`.
2. Apply `production/003_verification_provenance_production.sql`.

Do **not** apply `002_legacy_verification_provenance.sql` in production.
That file is explicitly for local/development/test use and fills missing
provenance with `otp`, which asserts a historical verification method.

## Existing Auth database

1. Back up the Auth database and inspect its current schema and migration
   history.
2. Do not apply `001_initial_schema.sql` to existing tables.
3. Reconcile the current `users` column types/nullability. Apply only
   `production/003_verification_provenance_production.sql` after review.
4. Record the applied version in the deployment's migration ledger.

If `002_legacy_verification_provenance.sql` has already been applied, pause
adoption and review every non-NULL `verification_provenance` value against
independent evidence before recording the production migration as adopted.
Do not automatically rewrite any non-NULL values, including historical
`otp`; migration 003 preserves them. Null provenance values become the neutral
`unknown`. Record the evidence review and the reconciled migration-ledger
state as an operational adoption step, not as a schema migration.
`verification_reason`, `verified_by`, and `verified_at` remain null unless
they already held data. It never changes `is_verified`, refresh-token rows,
or OTP rows.

The production SQL validates existing column types, relaxes optional metadata
columns to the model's nullable definitions, backfills only the neutral
provenance value, then enforces the model's non-null provenance field and
`otp` default for future records. Existing incompatible provenance types fail
with a diagnostic rather than being cast or overwritten.
