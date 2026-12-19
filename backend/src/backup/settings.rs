//! Réglages des sauvegardes, chiffrés avec la clé de l'organisation.

use super::*;

// --- Réglages (chiffrés) ---

/// Réglages des sauvegardes, déchiffrés.
pub struct Settings {
    pub frequency: String,
    pub month_day: i32,
    pub week_day: i32,
    pub retention_days: i32,
    pub last_backup_at: Option<OffsetDateTime>,
    /// Date de création de la clé de sauvegarde (RFC 3339)
    pub key_created_at: Option<String>,
}

/// La ligne de `backup_settings` : organisation propriétaire, clé publique, réglages.
pub struct Loaded {
    pub org_id: Option<Uuid>,
    pub public_key: Option<String>,
    pub settings: Settings,
    /// Une valeur est encore en clair alors que l'organisation est connue
    pub has_plain: bool,
}

const SETTING_COLUMNS: [(&str, &crate::fields::Field); 6] = [
    ("frequency", &crate::fields::BACKUP_FREQUENCY),
    ("month_day", &crate::fields::BACKUP_MONTH_DAY),
    ("week_day", &crate::fields::BACKUP_WEEK_DAY),
    ("retention_days", &crate::fields::BACKUP_RETENTION_DAYS),
    ("last_backup_at", &crate::fields::BACKUP_LAST_AT),
    ("key_created_at", &crate::fields::BACKUP_KEY_CREATED_AT),
];

/// Clé de l'organisation qui possède les sauvegardes.
fn settings_key(
    master_key: &str,
    org_id: Uuid,
    locked: Option<String>,
) -> Result<keys::OrgKey, String> {
    let locked = locked.ok_or("Organisation des sauvegardes sans clé de chiffrement")?;
    keys::unlock_org_key(master_key, org_id, &locked).map_err(message)
}

/// Lit et déchiffre les réglages. Avant la création de la clé de sauvegarde, aucune
/// organisation n'est liée : ce sont les valeurs par défaut, en clair.
pub async fn load_settings(
    conn: &mut sqlx::PgConnection,
    master_key: &str,
) -> Result<Loaded, String> {
    let row = sqlx::query(
        "SELECT b.organization_id, b.public_key, b.frequency, b.month_day, b.week_day,
                b.retention_days, b.last_backup_at, b.key_created_at, o.locked_key
         FROM backup_settings b
         LEFT JOIN organizations o ON o.id = b.organization_id
         WHERE b.id = 1",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let org_id: Option<Uuid> = row.get("organization_id");
    let key = match org_id {
        Some(id) => Some(settings_key(master_key, id, row.get("locked_key"))?),
        None => None,
    };

    let mut has_plain = false;
    let mut values: Vec<Option<String>> = Vec::with_capacity(SETTING_COLUMNS.len());
    for (column, field) in SETTING_COLUMNS {
        let stored: Option<String> = row.get(column);
        let value = match (&key, org_id, stored) {
            (Some(key), Some(id), Some(stored)) => {
                has_plain |= !crate::fields::is_sealed(key, id, field, &stored);
                Some(crate::fields::open(key, id, field, &stored).map_err(message)?)
            }
            (_, _, stored) => stored,
        };
        values.push(value);
    }
    let int = |i: usize, name: &str| -> Result<i32, String> {
        values[i]
            .as_deref()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| format!("Réglage des sauvegardes illisible ({name})"))
    };
    let settings = Settings {
        frequency: values[0].clone().unwrap_or_else(|| "daily".into()),
        month_day: int(1, "month_day")?,
        week_day: int(2, "week_day")?,
        retention_days: int(3, "retention_days")?,
        last_backup_at: values[4]
            .as_deref()
            .and_then(|v| OffsetDateTime::parse(v, &Rfc3339).ok())
            .map(|d| d.to_offset(time::UtcOffset::UTC)),
        key_created_at: values[5].clone(),
    };
    Ok(Loaded {
        org_id,
        public_key: row.get("public_key"),
        settings,
        has_plain,
    })
}

/// Chiffre et enregistre les réglages pour l'organisation qui possède les sauvegardes.
pub async fn save_settings(
    conn: &mut sqlx::PgConnection,
    master_key: &str,
    org_id: Uuid,
    settings: &Settings,
) -> Result<(), String> {
    let locked: Option<String> =
        sqlx::query_scalar("SELECT locked_key FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
    let key = settings_key(master_key, org_id, locked)?;
    let seal = |field: &crate::fields::Field, value: &str| {
        crate::fields::seal(&key, org_id, field, value).map_err(message)
    };
    let last = settings.last_backup_at.map(crate::fields::date_text);
    sqlx::query(
        "UPDATE backup_settings
         SET frequency = $1, month_day = $2, week_day = $3, retention_days = $4,
             last_backup_at = $5, key_created_at = $6
         WHERE id = 1",
    )
    .bind(seal(&crate::fields::BACKUP_FREQUENCY, &settings.frequency)?)
    .bind(seal(
        &crate::fields::BACKUP_MONTH_DAY,
        &settings.month_day.to_string(),
    )?)
    .bind(seal(
        &crate::fields::BACKUP_WEEK_DAY,
        &settings.week_day.to_string(),
    )?)
    .bind(seal(
        &crate::fields::BACKUP_RETENTION_DAYS,
        &settings.retention_days.to_string(),
    )?)
    .bind(
        last.map(|l| seal(&crate::fields::BACKUP_LAST_AT, &l))
            .transpose()?,
    )
    .bind(
        settings
            .key_created_at
            .as_deref()
            .map(|k| seal(&crate::fields::BACKUP_KEY_CREATED_AT, k))
            .transpose()?,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// Au démarrage : chiffre les réglages encore en clair (base d'une version précédente,
/// sauvegarde ancienne restaurée).
pub async fn seal_settings(db: &PgPool, master_key: &str) -> Result<(), String> {
    let mut tx = db.begin().await.map_err(db_error)?;
    let loaded = load_settings(&mut tx, master_key).await?;
    if let (Some(org_id), true) = (loaded.org_id, loaded.has_plain) {
        save_settings(&mut tx, master_key, org_id, &loaded.settings).await?;
        tracing::info!("Réglages des sauvegardes chiffrés");
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}
