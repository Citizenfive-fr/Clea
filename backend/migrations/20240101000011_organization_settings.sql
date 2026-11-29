-- Réglages de l'organisation, modifiés par la propriétaire dans la page Administration.
-- En clair : ce sont des réglages techniques que le serveur doit lire à chaque connexion,
-- ils ne disent rien de la conformité de l'entreprise.

-- Toute l'équipe doit activer la 2FA : sans elle, on ne peut que l'activer dans Mon profil
ALTER TABLE organizations ADD COLUMN require_2fa BOOLEAN NOT NULL DEFAULT FALSE;

-- Durées choisies par l'organisation. NULL : la valeur du serveur s'applique
-- (SESSION_DURATION_HOURS, INVITATION_DURATION_HOURS). Bornes identiques à config.rs.
ALTER TABLE organizations ADD COLUMN session_hours INT
    CHECK (session_hours BETWEEN 1 AND 168);
ALTER TABLE organizations ADD COLUMN invitation_hours INT
    CHECK (invitation_hours BETWEEN 1 AND 336);
