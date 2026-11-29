-- Chiffrement des réglages des sauvegardes (issue #13) : fréquence, jours, conservation,
-- dates de la clé et de la dernière sauvegarde. Chiffrés avec la clé de l'organisation qui
-- a créé la clé de sauvegarde ; avant cela, ce sont les valeurs par défaut, en clair.
-- Les valeurs sont chiffrées par Cléa au démarrage (backup::seal_settings).

ALTER TABLE backup_settings DROP CONSTRAINT IF EXISTS backup_settings_frequency_check;
ALTER TABLE backup_settings DROP CONSTRAINT IF EXISTS backup_settings_month_day_check;
ALTER TABLE backup_settings DROP CONSTRAINT IF EXISTS backup_settings_week_day_check;
ALTER TABLE backup_settings DROP CONSTRAINT IF EXISTS backup_settings_retention_days_check;

ALTER TABLE backup_settings ALTER COLUMN month_day DROP DEFAULT;
ALTER TABLE backup_settings ALTER COLUMN month_day TYPE TEXT USING month_day::text;
ALTER TABLE backup_settings ALTER COLUMN month_day SET DEFAULT '1';
ALTER TABLE backup_settings ALTER COLUMN week_day DROP DEFAULT;
ALTER TABLE backup_settings ALTER COLUMN week_day TYPE TEXT USING week_day::text;
ALTER TABLE backup_settings ALTER COLUMN week_day SET DEFAULT '1';
ALTER TABLE backup_settings ALTER COLUMN retention_days DROP DEFAULT;
ALTER TABLE backup_settings ALTER COLUMN retention_days TYPE TEXT USING retention_days::text;
ALTER TABLE backup_settings ALTER COLUMN retention_days SET DEFAULT '30';

ALTER TABLE backup_settings ALTER COLUMN key_created_at TYPE TEXT
    USING to_char(key_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
ALTER TABLE backup_settings ALTER COLUMN last_backup_at TYPE TEXT
    USING to_char(last_backup_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
