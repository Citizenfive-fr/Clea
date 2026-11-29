-- Chiffrement du journal d'audit (issue #13) : action, type de ressource et date.
-- Les valeurs sont chiffrées par Cléa au démarrage (fields::encrypt_existing). L'hébergeur
-- lit le journal avec la commande clea audit, qui a la clé maîtresse.

DROP INDEX IF EXISTS audit_logs_created_at_idx;
ALTER TABLE audit_logs ALTER COLUMN created_at DROP DEFAULT;
ALTER TABLE audit_logs ALTER COLUMN created_at TYPE TEXT
    USING to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
