-- Chiffrement du nom et des durées de l'organisation (issue #13).
-- Les valeurs sont chiffrées par Cléa au démarrage (org_settings::encrypt_plain_fields) :
-- cette migration prépare seulement les colonnes.

-- Le slug, tiré du nom, n'était jamais lu : il révélait le nom en clair
ALTER TABLE organizations DROP COLUMN slug;

-- Les durées deviennent du texte chiffré : leurs bornes sont vérifiées par Cléa (config.rs)
ALTER TABLE organizations DROP CONSTRAINT IF EXISTS organizations_session_hours_check;
ALTER TABLE organizations DROP CONSTRAINT IF EXISTS organizations_invitation_hours_check;
ALTER TABLE organizations ALTER COLUMN session_hours TYPE TEXT USING session_hours::text;
ALTER TABLE organizations ALTER COLUMN invitation_hours TYPE TEXT USING invitation_hours::text;
