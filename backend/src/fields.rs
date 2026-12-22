//! Champs chiffrés des tables (issue #13).
//!
//! - Chaque valeur est chiffrée avec la clé de l'organisation. L'aad lie la valeur à sa
//!   ligne et à son champ : on ne peut ni la copier dans une autre ligne, ni l'échanger
//!   avec un autre champ.
//! - Une recherche exacte (connexion par email, doublons) passe par une empreinte : un
//!   HMAC-SHA256 sous une clé tirée de la clé de l'organisation, propre à chaque usage.
//!   L'empreinte permet de retrouver une valeur connue, pas de la deviner.
//! - Les valeurs d'avant ce chiffrement sont converties au démarrage (`encrypt_existing`).

use hkdf::Hkdf;
use sha2::Sha256;
use sqlx::{PgPool, Row};
use time::{format_description::BorrowedFormatItem, macros::format_description};
use time::{OffsetDateTime, UtcOffset};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{error::AppError, keys};

/// Préfixe des valeurs chiffrées (format `v2:` de keys.rs)
const SEALED_PREFIX: &str = "v2:";

/// Un champ chiffré : sa table et sa colonne, qui entrent dans l'aad.
pub struct Field {
    table: &'static str,
    column: &'static str,
}

pub const USER_EMAIL: Field = Field {
    table: "users",
    column: "email",
};
pub const USER_USERNAME: Field = Field {
    table: "users",
    column: "username",
};
pub const INVITATION_EMAIL: Field = Field {
    table: "invitations",
    column: "email",
};
pub const INVITATION_USERNAME: Field = Field {
    table: "invitations",
    column: "username",
};
pub const FAVORITE_LINK: Field = Field {
    table: "news_favorites",
    column: "link",
};
pub const FAVORITE_TITLE: Field = Field {
    table: "news_favorites",
    column: "title",
};
pub const FAVORITE_SOURCE: Field = Field {
    table: "news_favorites",
    column: "source",
};
pub const FAVORITE_CREATED_AT: Field = Field {
    table: "news_favorites",
    column: "created_at",
};
pub const USER_ROLE: Field = Field {
    table: "users",
    column: "role",
};
pub const USER_TOTP_ENABLED: Field = Field {
    table: "users",
    column: "totp_enabled",
};
pub const USER_CREATED_AT: Field = Field {
    table: "users",
    column: "created_at",
};
pub const INVITATION_ROLE: Field = Field {
    table: "invitations",
    column: "role",
};
pub const ORG_REQUIRE_2FA: Field = Field {
    table: "organizations",
    column: "require_2fa",
};

pub const AUDIT_ACTION: Field = Field {
    table: "audit_logs",
    column: "action",
};
pub const AUDIT_RESOURCE_TYPE: Field = Field {
    table: "audit_logs",
    column: "resource_type",
};
pub const AUDIT_CREATED_AT: Field = Field {
    table: "audit_logs",
    column: "created_at",
};

/// Durée de conservation du journal d'audit, en mois (voir audit::retention_months)
pub const ORG_AUDIT_RETENTION: Field = Field {
    table: "organizations",
    column: "audit_retention_months",
};

/// Informations sur la clé de secours (la clé elle-même est déjà verrouillée)
pub const ORG_RECOVERY_CREATED_AT: Field = Field {
    table: "organizations",
    column: "recovery_created_at",
};
pub const ORG_RECOVERY_SOURCE: Field = Field {
    table: "organizations",
    column: "recovery_source",
};
pub const ORG_RECOVERY_NOTICE: Field = Field {
    table: "organizations",
    column: "recovery_notice_pending",
};

/// Réglages des sauvegardes : l'aad utilise l'id de l'organisation (la table n'a qu'une ligne)
pub const BACKUP_FREQUENCY: Field = Field {
    table: "backup_settings",
    column: "frequency",
};
pub const BACKUP_MONTH_DAY: Field = Field {
    table: "backup_settings",
    column: "month_day",
};
pub const BACKUP_WEEK_DAY: Field = Field {
    table: "backup_settings",
    column: "week_day",
};
pub const BACKUP_RETENTION_DAYS: Field = Field {
    table: "backup_settings",
    column: "retention_days",
};
pub const BACKUP_LAST_AT: Field = Field {
    table: "backup_settings",
    column: "last_backup_at",
};
pub const BACKUP_KEY_CREATED_AT: Field = Field {
    table: "backup_settings",
    column: "key_created_at",
};

/// Rôles possibles (contrôlés par Cléa : la base ne voit que des valeurs chiffrées)
pub const ROLES: &[&str] = &["owner", "admin", "member"];

/// Usages des empreintes : une même valeur n'a pas la même empreinte d'un usage à l'autre.
pub const INDEX_EMAIL: &str = "email";
pub const INDEX_USERNAME: &str = "username";
pub const INDEX_LINK: &str = "news_favorites.link";

/// Aad d'un champ : id de la ligne + « table.colonne » (même forme que org_settings.rs).
pub fn aad(row_id: Uuid, table: &str, column: &str) -> Vec<u8> {
    let mut aad = row_id.as_bytes().to_vec();
    aad.extend_from_slice(table.as_bytes());
    aad.push(b'.');
    aad.extend_from_slice(column.as_bytes());
    aad
}

pub fn seal(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    value: &str,
) -> Result<String, AppError> {
    key.encrypt(&aad(row_id, field.table, field.column), value)
}

/// Valeur lisible. Une valeur d'avant le chiffrement (sans préfixe) est rendue telle quelle :
/// elle sera chiffrée au prochain démarrage.
pub fn open(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    stored: &str,
) -> Result<String, AppError> {
    if stored.starts_with(SEALED_PREFIX) {
        key.decrypt(&aad(row_id, field.table, field.column), stored)
    } else {
        Ok(stored.to_string())
    }
}

/// Comme `open`, pour une colonne qui peut être vide.
pub fn open_opt(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    stored: Option<&str>,
) -> Result<Option<String>, AppError> {
    stored.map(|s| open(key, row_id, field, s)).transpose()
}

/// Booléen chiffré (`true` / `false`).
pub fn seal_bool(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    value: bool,
) -> Result<String, AppError> {
    seal(key, row_id, field, if value { "true" } else { "false" })
}

pub fn open_bool(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    stored: &str,
) -> Result<bool, AppError> {
    match open(key, row_id, field, stored)?.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(AppError::Internal(format!(
            "Valeur illisible ({}.{})",
            field.table, field.column
        ))),
    }
}

/// Rôle déchiffré, vérifié contre la liste des rôles possibles.
pub fn open_role(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    stored: &str,
) -> Result<String, AppError> {
    let role = open(key, row_id, field, stored)?;
    if ROLES.contains(&role.as_str()) {
        Ok(role)
    } else {
        Err(AppError::Internal(format!(
            "Rôle illisible ({}.{})",
            field.table, field.column
        )))
    }
}

/// 2FA activée pour ce compte (valeur chiffrée).
pub async fn totp_enabled(
    state: &crate::state::AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, AppError> {
    let stored: String = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    let key = keys::org_key(state, org_id).await?;
    open_bool(&key, user_id, &USER_TOTP_ENABLED, &stored)
}

/// 2FA obligatoire dans l'organisation (valeur chiffrée).
pub async fn require_2fa(state: &crate::state::AppState, org_id: Uuid) -> Result<bool, AppError> {
    let stored: String = sqlx::query_scalar("SELECT require_2fa FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(&state.db)
        .await?;
    let key = keys::org_key(state, org_id).await?;
    open_bool(&key, org_id, &ORG_REQUIRE_2FA, &stored)
}

/// Origines possibles d'une clé de secours
pub const RECOVERY_SOURCES: &[&str] = &["setup", "profile", "recover", "new-recovery-key"];

/// Infos chiffrées d'une nouvelle clé de secours : date (maintenant), origine, et si la
/// personne propriétaire doit en être prévenue. Dans l'ordre des colonnes recovery_created_at,
/// recovery_source, recovery_notice_pending.
pub fn seal_recovery_info(
    key: &keys::OrgKey,
    org_id: Uuid,
    source: &str,
    notice: bool,
) -> Result<(String, String, String), AppError> {
    Ok((
        seal(key, org_id, &ORG_RECOVERY_CREATED_AT, &now_text())?,
        seal(key, org_id, &ORG_RECOVERY_SOURCE, source)?,
        seal_bool(key, org_id, &ORG_RECOVERY_NOTICE, notice)?,
    ))
}

/// Date et heure actuelles au format enregistré (RFC 3339, UTC, microsecondes) : le même
/// que celui de la migration, pour que le tri par texte suive l'ordre des dates.
pub fn now_text() -> String {
    date_text(OffsetDateTime::now_utc())
}

/// Format des dates enregistrées : « 2026-11-30T03:00:00.000000Z ». Ne pas le changer : le
/// tri et la purge comparent ces textes entre eux.
const STORED_DATE: &[BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z");

/// Une date au format enregistré (convertie en UTC).
pub fn date_text(at: OffsetDateTime) -> String {
    at.to_offset(UtcOffset::UTC)
        .format(STORED_DATE)
        .expect("every component of the format exists in an OffsetDateTime")
}

/// Déjà chiffrée pour ce champ ? (un texte qui commence par hasard par `v2:` ne s'ouvre pas)
pub fn is_sealed(key: &keys::OrgKey, row_id: Uuid, field: &Field, stored: &str) -> bool {
    stored.starts_with(SEALED_PREFIX)
        && key
            .decrypt(&aad(row_id, field.table, field.column), stored)
            .is_ok()
}

/// Empreinte d'une valeur pour un usage : HMAC-SHA256(clé d'usage, valeur), en hexadécimal.
/// La clé d'usage est tirée de la clé de l'organisation par HKDF-Expand ; HKDF-Extract avec
/// cette clé comme sel calcule exactement HMAC-SHA256(sel, valeur).
pub fn index(key: &keys::OrgKey, purpose: &str, value: &str) -> String {
    let mut usage_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, key.as_bytes())
        .expand(
            format!("clea-index-v1:{purpose}").as_bytes(),
            usage_key.as_mut(),
        )
        .expect("32 octets : longueur valide pour HKDF-SHA256");
    let (mac, _) = Hkdf::<Sha256>::extract(Some(usage_key.as_ref()), value.as_bytes());
    mac.iter().map(|b| format!("{b:02x}")).collect()
}

/// Valeur chiffrée à enregistrer : celle d'origine si elle l'est déjà, sinon chiffrée.
fn sealed_value(
    key: &keys::OrgKey,
    row_id: Uuid,
    field: &Field,
    stored: &str,
    plain: &str,
) -> Result<String, AppError> {
    if is_sealed(key, row_id, field, stored) {
        Ok(stored.to_string())
    } else {
        seal(key, row_id, field, plain)
    }
}

/// Au démarrage : chiffre les emails, noms d'utilisateur et favoris encore en clair, et
/// calcule les empreintes manquantes. Sans effet quand tout est déjà fait.
pub async fn encrypt_existing(db: &PgPool, master_key: &str) -> Result<(), String> {
    let mut tx = db.begin().await.map_err(|e| err("Base inaccessible", &e))?;
    let orgs = sqlx::query("SELECT id, locked_key FROM organizations")
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| err("Lecture des organisations impossible", &e))?;

    let mut converted = 0;
    for org in orgs {
        let org_id: Uuid = org.get("id");
        let Some(locked) = org.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, org_id, &locked).map_err(crate::cli::message)?;

        converted += seal_organization(&mut tx, &key, org_id).await?;

        // Rôle, 2FA activée et dates de création : chiffrés tels quels
        let simple: [(&str, &[&Field]); 4] = [
            ("users", &[&USER_ROLE, &USER_TOTP_ENABLED, &USER_CREATED_AT]),
            ("invitations", &[&INVITATION_ROLE]),
            ("news_favorites", &[&FAVORITE_CREATED_AT]),
            (
                "audit_logs",
                &[&AUDIT_ACTION, &AUDIT_RESOURCE_TYPE, &AUDIT_CREATED_AT],
            ),
        ];
        for (table, fields) in simple {
            converted += seal_columns(&mut tx, &key, org_id, table, fields).await?;
        }

        converted += seal_users(&mut tx, &key, org_id).await?;
        converted += seal_invitations(&mut tx, &key, org_id).await?;
        converted += seal_favorites(&mut tx, &key, org_id).await?;
    }
    tx.commit()
        .await
        .map_err(|e| err("Chiffrement des données impossible", &e))?;
    if converted > 0 {
        tracing::info!("{converted} ligne(s) chiffrée(s) (comptes, invitations, favoris)");
    }
    Ok(())
}

/// Message d'erreur des conversions faites au démarrage.
fn err(what: &str, e: &dyn std::fmt::Display) -> String {
    format!("{what} : {e}")
}

/// Organisation : 2FA obligatoire et infos de la clé de secours.
async fn seal_organization(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
) -> Result<usize, String> {
    let mut converted = 0;
    let require: String = sqlx::query_scalar("SELECT require_2fa FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| err("Lecture de l'organisation impossible", &e))?;
    if !is_sealed(key, org_id, &ORG_REQUIRE_2FA, &require) {
        let sealed = seal(key, org_id, &ORG_REQUIRE_2FA, &require).map_err(crate::cli::message)?;
        sqlx::query("UPDATE organizations SET require_2fa = $2 WHERE id = $1")
            .bind(org_id)
            .bind(sealed)
            .execute(&mut *tx)
            .await
            .map_err(|e| err("Chiffrement de l'organisation impossible", &e))?;
        converted += 1;
    }

    // Organisation : infos de la clé de secours
    let info = sqlx::query(
        "SELECT recovery_created_at, recovery_source, recovery_notice_pending
         FROM organizations WHERE id = $1",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| err("Lecture de l'organisation impossible", &e))?;
    let mut sealed_info = Vec::with_capacity(3);
    let mut info_changed = false;
    for field in [
        &ORG_RECOVERY_CREATED_AT,
        &ORG_RECOVERY_SOURCE,
        &ORG_RECOVERY_NOTICE,
    ] {
        let stored: Option<String> = info.get(field.column);
        sealed_info.push(match stored {
            Some(v) if !is_sealed(key, org_id, field, &v) => {
                info_changed = true;
                Some(seal(key, org_id, field, &v).map_err(crate::cli::message)?)
            }
            other => other,
        });
    }
    if info_changed {
        sqlx::query(
            "UPDATE organizations SET recovery_created_at = $2, recovery_source = $3,
                    recovery_notice_pending = $4
             WHERE id = $1",
        )
        .bind(org_id)
        .bind(&sealed_info[0])
        .bind(&sealed_info[1])
        .bind(&sealed_info[2])
        .execute(&mut *tx)
        .await
        .map_err(|e| err("Chiffrement de l'organisation impossible", &e))?;
        converted += 1;
    }
    Ok(converted)
}

/// Comptes : email et nom d'utilisateur chiffrés, empreintes à jour.
async fn seal_users(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
) -> Result<usize, String> {
    let mut converted = 0;
    let users = sqlx::query(
        "SELECT id, email, username, email_hash, username_hash FROM users
         WHERE organization_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| err("Lecture des comptes impossible", &e))?;
    for row in users {
        let id: Uuid = row.get("id");
        let email_stored: String = row.get("email");
        let username_stored: Option<String> = row.get("username");
        let email = open(key, id, &USER_EMAIL, &email_stored).map_err(crate::cli::message)?;
        let username = open_opt(key, id, &USER_USERNAME, username_stored.as_deref())
            .map_err(crate::cli::message)?;
        let new_email = sealed_value(key, id, &USER_EMAIL, &email_stored, &email)
            .map_err(crate::cli::message)?;
        let new_username = match (&username_stored, &username) {
            (Some(stored), Some(plain)) => Some(
                sealed_value(key, id, &USER_USERNAME, stored, plain)
                    .map_err(crate::cli::message)?,
            ),
            _ => None,
        };
        let email_hash = index(key, INDEX_EMAIL, &email);
        let username_hash = username.as_deref().map(|u| index(key, INDEX_USERNAME, u));
        if new_email == email_stored
            && new_username == username_stored
            && row.get::<Option<String>, _>("email_hash").as_deref() == Some(email_hash.as_str())
            && row.get::<Option<String>, _>("username_hash") == username_hash
        {
            continue;
        }
        sqlx::query(
            "UPDATE users SET email = $2, username = $3, email_hash = $4, username_hash = $5
             WHERE id = $1",
        )
        .bind(id)
        .bind(new_email)
        .bind(new_username)
        .bind(email_hash)
        .bind(username_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| err("Chiffrement des comptes impossible", &e))?;
        converted += 1;
    }
    Ok(converted)
}

/// Invitations : email et nom d'utilisateur chiffrés, empreinte de l'email à jour.
async fn seal_invitations(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
) -> Result<usize, String> {
    let mut converted = 0;
    let invitations = sqlx::query(
        "SELECT id, email, username, email_hash FROM invitations
         WHERE organization_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| err("Lecture des invitations impossible", &e))?;
    for row in invitations {
        let id: Uuid = row.get("id");
        let email_stored: String = row.get("email");
        let username_stored: Option<String> = row.get("username");
        let email = open(key, id, &INVITATION_EMAIL, &email_stored).map_err(crate::cli::message)?;
        let new_email = sealed_value(key, id, &INVITATION_EMAIL, &email_stored, &email)
            .map_err(crate::cli::message)?;
        let new_username = match &username_stored {
            Some(stored) => {
                let plain =
                    open(key, id, &INVITATION_USERNAME, stored).map_err(crate::cli::message)?;
                Some(
                    sealed_value(key, id, &INVITATION_USERNAME, stored, &plain)
                        .map_err(crate::cli::message)?,
                )
            }
            None => None,
        };
        let email_hash = index(key, INDEX_EMAIL, &email);
        if new_email == email_stored
            && new_username == username_stored
            && row.get::<Option<String>, _>("email_hash").as_deref() == Some(email_hash.as_str())
        {
            continue;
        }
        sqlx::query(
            "UPDATE invitations SET email = $2, username = $3, email_hash = $4 WHERE id = $1",
        )
        .bind(id)
        .bind(new_email)
        .bind(new_username)
        .bind(email_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| err("Chiffrement des invitations impossible", &e))?;
        converted += 1;
    }
    Ok(converted)
}

/// Favoris d'Actualités : lien, titre et source chiffrés, empreinte du lien à jour.
async fn seal_favorites(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
) -> Result<usize, String> {
    let mut converted = 0;
    let favorites = sqlx::query(
        "SELECT id, link, title, source, link_hash FROM news_favorites
         WHERE organization_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| err("Lecture des favoris impossible", &e))?;
    for row in favorites {
        let id: Uuid = row.get("id");
        let mut values = Vec::with_capacity(3);
        let mut changed = false;
        for (field, column) in [
            (&FAVORITE_LINK, "link"),
            (&FAVORITE_TITLE, "title"),
            (&FAVORITE_SOURCE, "source"),
        ] {
            let stored: String = row.get(column);
            let plain = open(key, id, field, &stored).map_err(crate::cli::message)?;
            let sealed =
                sealed_value(key, id, field, &stored, &plain).map_err(crate::cli::message)?;
            changed |= sealed != stored;
            values.push((plain, sealed));
        }
        let link_hash = index(key, INDEX_LINK, &values[0].0);
        if !changed
            && row.get::<Option<String>, _>("link_hash").as_deref() == Some(link_hash.as_str())
        {
            continue;
        }
        sqlx::query(
            "UPDATE news_favorites SET link = $2, title = $3, source = $4, link_hash = $5
             WHERE id = $1",
        )
        .bind(id)
        .bind(&values[0].1)
        .bind(&values[1].1)
        .bind(&values[2].1)
        .bind(link_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| err("Chiffrement des favoris impossible", &e))?;
        converted += 1;
    }
    Ok(converted)
}

/// Chiffre les colonnes encore en clair d'une table, pour une organisation.
async fn seal_columns(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    table: &str,
    fields: &[&Field],
) -> Result<usize, String> {
    let mut converted = 0;
    for field in fields {
        // Safe : tables et colonnes viennent des constantes de ce module, jamais d'une saisie
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, {col} AS value FROM {table} WHERE organization_id = $1 FOR UPDATE",
            col = field.column
        )))
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| format!("Lecture de {table} impossible : {e}"))?;
        for row in rows {
            let id: Uuid = row.get("id");
            let Some(stored) = row.get::<Option<String>, _>("value") else {
                continue;
            };
            if is_sealed(key, id, field, &stored) {
                continue;
            }
            let sealed = seal(key, id, field, &stored).map_err(crate::cli::message)?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET {col} = $2 WHERE id = $1",
                col = field.column
            )))
            .bind(id)
            .bind(sealed)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("Chiffrement de {table} impossible : {e}"))?;
            converted += 1;
        }
    }
    Ok(converted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_bound_to_their_row_and_field() {
        let key = keys::OrgKey::generate();
        let row = Uuid::new_v4();
        let sealed = seal(&key, row, &USER_EMAIL, "lea@exemple.fr").unwrap();
        assert_eq!(
            open(&key, row, &USER_EMAIL, &sealed).unwrap(),
            "lea@exemple.fr"
        );
        assert!(open(&key, row, &USER_USERNAME, &sealed).is_err());
        assert!(open(&key, Uuid::new_v4(), &USER_EMAIL, &sealed).is_err());
        // Valeur d'avant le chiffrement : rendue telle quelle, et reconnue comme non chiffrée
        assert_eq!(
            open(&key, row, &USER_EMAIL, "lea@exemple.fr").unwrap(),
            "lea@exemple.fr"
        );
        assert!(!is_sealed(&key, row, &USER_EMAIL, "lea@exemple.fr"));
        assert!(is_sealed(&key, row, &USER_EMAIL, &sealed));
    }

    #[test]
    fn booleans_roles_and_dates() {
        let key = keys::OrgKey::generate();
        let row = Uuid::new_v4();
        let on = seal_bool(&key, row, &USER_TOTP_ENABLED, true).unwrap();
        assert!(open_bool(&key, row, &USER_TOTP_ENABLED, &on).unwrap());
        assert!(!open_bool(&key, row, &USER_TOTP_ENABLED, "false").unwrap());
        assert!(open_bool(&key, row, &USER_TOTP_ENABLED, "oui").is_err());
        let role = seal(&key, row, &USER_ROLE, "admin").unwrap();
        assert_eq!(open_role(&key, row, &USER_ROLE, &role).unwrap(), "admin");
        assert!(open_role(&key, row, &USER_ROLE, "superadmin").is_err());
        // Même format que la migration : le tri par texte suit l'ordre des dates
        let now = now_text();
        assert_eq!(now.len(), "2026-11-29T22:55:11.602322Z".len());
        assert!("2026-11-29T22:55:11.602322Z" < now.as_str());
    }

    #[test]
    fn index_is_stable_per_key_and_purpose() {
        let key = keys::OrgKey::generate();
        let a = index(&key, INDEX_EMAIL, "lea@exemple.fr");
        assert_eq!(a, index(&key, INDEX_EMAIL, "lea@exemple.fr"));
        assert_eq!(a.len(), 64);
        assert_ne!(a, index(&key, INDEX_EMAIL, "leo@exemple.fr"));
        assert_ne!(a, index(&key, INDEX_USERNAME, "lea@exemple.fr"));
        assert_ne!(
            a,
            index(&keys::OrgKey::generate(), INDEX_EMAIL, "lea@exemple.fr")
        );
    }

    /// Les empreintes déjà enregistrées doivent rester valables après une mise à jour de
    /// bibliothèque : sinon plus personne ne pourrait se connecter. Valeur calculée à part
    /// (HMAC-SHA256 de la bibliothèque standard Python). Ne jamais la changer pour faire
    /// passer ce test.
    /// Même texte qu'avant le passage de chrono à time : les dates déjà enregistrées se
    /// comparent toujours aux nouvelles. Ne jamais changer ces valeurs.
    #[test]
    fn date_text_format_is_stable() {
        use time::macros::datetime;
        assert_eq!(
            date_text(datetime!(2026-11-30 03:00:00.5 UTC)),
            "2026-11-30T03:00:00.500000Z"
        );
        assert_eq!(
            date_text(datetime!(2026-12-01 00:30:00.123456789 +1)),
            "2026-11-30T23:30:00.123456Z"
        );
    }

    #[test]
    fn index_format_is_stable() {
        let key = keys::OrgKey::from_key_bytes(&[7u8; 32]).unwrap();
        assert_eq!(
            index(&key, INDEX_EMAIL, "lea@exemple.fr"),
            "afb2dcd3b9948085497d612a093384a1dd6d76449548b9e246c3632037ed567f"
        );
    }
}
