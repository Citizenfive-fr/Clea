-- Chiffrement des emails, noms d'utilisateur et favoris d'Actualités (issue #13).
-- Les valeurs sont chiffrées par Cléa au démarrage (fields::encrypt_existing), qui calcule
-- aussi les empreintes : cette migration prépare seulement les colonnes.
-- L'unicité porte désormais sur les empreintes (HMAC), propres à chaque organisation.

ALTER TABLE users ADD COLUMN email_hash TEXT;
ALTER TABLE users ADD COLUMN username_hash TEXT;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_username_key;
DROP INDEX IF EXISTS users_email_idx;
CREATE UNIQUE INDEX users_email_hash_key ON users (organization_id, email_hash);
CREATE UNIQUE INDEX users_username_hash_key ON users (organization_id, username_hash);

ALTER TABLE invitations ADD COLUMN email_hash TEXT;
DROP INDEX IF EXISTS invitations_email_idx;
CREATE INDEX invitations_email_hash_idx ON invitations (organization_id, email_hash);

ALTER TABLE news_favorites ADD COLUMN link_hash TEXT;
ALTER TABLE news_favorites DROP CONSTRAINT IF EXISTS news_favorites_organization_id_link_key;
CREATE UNIQUE INDEX news_favorites_link_hash_key ON news_favorites (organization_id, link_hash);
