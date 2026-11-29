-- Invitations acceptées supprimées plutôt que gardées (moins de données), et chiffrement des
-- informations sur la clé de secours : date, origine, notification à afficher (issue #13).
-- Les valeurs sont chiffrées par Cléa au démarrage (fields::encrypt_existing).

DELETE FROM invitations WHERE accepted_at IS NOT NULL;
ALTER TABLE invitations DROP COLUMN accepted_at;

ALTER TABLE organizations ALTER COLUMN recovery_created_at TYPE TEXT
    USING to_char(recovery_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
ALTER TABLE organizations DROP CONSTRAINT IF EXISTS organizations_recovery_source_check;
ALTER TABLE organizations ALTER COLUMN recovery_notice_pending DROP DEFAULT;
ALTER TABLE organizations ALTER COLUMN recovery_notice_pending TYPE TEXT
    USING recovery_notice_pending::text;
