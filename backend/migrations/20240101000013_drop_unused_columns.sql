-- Colonnes jamais lues par Cléa : moins on garde, moins un dump révèle (logs minimaux).

-- Sessions : l'IP et le navigateur n'ont jamais été enregistrés, et la date de dernière
-- activité ou de création montrerait quand chaque personne utilise Cléa
ALTER TABLE sessions DROP COLUMN ip_address;
ALTER TABLE sessions DROP COLUMN user_agent;
ALTER TABLE sessions DROP COLUMN last_seen_at;
ALTER TABLE sessions DROP COLUMN created_at;

-- Montrait quand une personne a changé son mot de passe ou son nom
ALTER TABLE users DROP COLUMN updated_at;

-- La date d'expiration suffit
ALTER TABLE invitations DROP COLUMN created_at;

ALTER TABLE organizations DROP COLUMN created_at;
ALTER TABLE setup_state DROP COLUMN completed_at;
