-- Chiffrement du rôle, de l'état de la 2FA et des dates de création (issue #13).
-- Les valeurs sont chiffrées par Cléa au démarrage (fields::encrypt_existing) : cette
-- migration passe seulement les colonnes en texte. Les contrôles (rôles possibles, etc.)
-- sont faits par Cléa, plus par la base.

-- Rôle
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ALTER COLUMN role DROP DEFAULT;
ALTER TABLE invitations DROP CONSTRAINT IF EXISTS invitations_role_check;
ALTER TABLE invitations ALTER COLUMN role DROP DEFAULT;

-- 2FA activée (par compte) et obligatoire (par organisation) : 'true' ou 'false', chiffré
ALTER TABLE users ALTER COLUMN totp_enabled DROP DEFAULT;
ALTER TABLE users ALTER COLUMN totp_enabled TYPE TEXT USING totp_enabled::text;
ALTER TABLE organizations ALTER COLUMN require_2fa DROP DEFAULT;
ALTER TABLE organizations ALTER COLUMN require_2fa TYPE TEXT USING require_2fa::text;

-- Dates de création, au format RFC 3339 (UTC) : le tri se fait par Cléa après déchiffrement
ALTER TABLE users ALTER COLUMN created_at DROP DEFAULT;
ALTER TABLE users ALTER COLUMN created_at TYPE TEXT
    USING to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
ALTER TABLE news_favorites ALTER COLUMN created_at DROP DEFAULT;
ALTER TABLE news_favorites ALTER COLUMN created_at TYPE TEXT
    USING to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');

-- Jamais mise à faux : un compte supprimé disparaît, rien ne le désactive
ALTER TABLE users DROP COLUMN is_active;
