//! Journal d'audit : les actions sensibles (comptes, clés, réglages), jamais le contenu.
//!
//! Chiffré avec la clé de l'organisation (issue #13) : l'action, le type de ressource et la
//! date. Seuls restent en clair les identifiants. L'hébergeur le lit avec `clea audit`,
//! qui a la clé maîtresse (voir `read`).

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{error::AppError, fields, keys, state::AppState};

/// Ligne du journal, chiffrée, prête à être enregistrée.
struct Entry {
    id: Uuid,
    action: String,
    resource_type: Option<String>,
    created_at: String,
}

fn seal_entry(
    key: &keys::OrgKey,
    action: &str,
    resource_type: Option<&str>,
) -> Result<Entry, AppError> {
    let id = Uuid::new_v4();
    Ok(Entry {
        id,
        action: fields::seal(key, id, &fields::AUDIT_ACTION, action)?,
        resource_type: resource_type
            .map(|r| fields::seal(key, id, &fields::AUDIT_RESOURCE_TYPE, r))
            .transpose()?,
        created_at: fields::seal(key, id, &fields::AUDIT_CREATED_AT, &fields::now_text())?,
    })
}

pub async fn log(
    state: &AppState,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
) {
    let entry = match keys::org_key(state, org_id)
        .await
        .and_then(|key| seal_entry(&key, action, resource_type))
    {
        Ok(entry) => entry,
        Err(e) => {
            tracing::warn!("Écriture du journal d'audit échouée : {e:?}");
            return;
        }
    };
    if let Err(e) = sqlx::query(
        "INSERT INTO audit_logs (id, organization_id, user_id, action, resource_type, resource_id,
                                 created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(entry.id)
    .bind(org_id)
    .bind(user_id)
    .bind(&entry.action)
    .bind(&entry.resource_type)
    .bind(resource_id)
    .bind(&entry.created_at)
    .execute(&state.db)
    .await
    {
        // Never block the main flow, but do not fail silently either
        tracing::warn!("Écriture du journal d'audit échouée : {}", e);
    }
}

/// Entrée écrite dans la même transaction qu'un changement fait par une commande du
/// serveur (clea recover, rotate-key...) : pas de changement sans sa trace.
pub async fn log_in_tx(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
) -> Result<(), AppError> {
    let entry = seal_entry(key, action, None)?;
    sqlx::query(
        "INSERT INTO audit_logs (id, organization_id, user_id, action, created_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(entry.id)
    .bind(org_id)
    .bind(user_id)
    .bind(&entry.action)
    .bind(&entry.created_at)
    .execute(tx)
    .await?;
    Ok(())
}

/// Une entrée déchiffrée du journal, pour `clea audit`.
pub struct ReadEntry {
    pub created_at: String,
    pub action: String,
    pub resource_type: Option<String>,
    /// Nom de la personne (ou son email), si l'action vient d'un compte
    pub user: Option<String>,
}

/// Journal de toutes les organisations, déchiffré avec la clé maîtresse, du plus récent au
/// plus ancien. `limit` : nombre d'entrées au plus.
pub async fn read(db: &PgPool, master_key: &str, limit: usize) -> Result<Vec<ReadEntry>, String> {
    let orgs = sqlx::query("SELECT id, locked_key FROM organizations")
        .fetch_all(db)
        .await
        .map_err(|e| format!("Lecture des organisations impossible : {e}"))?;
    let mut entries = Vec::new();
    for org in orgs {
        let org_id: Uuid = org.get("id");
        let Some(locked) = org.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, org_id, &locked).map_err(crate::cli::message)?;
        let rows = sqlx::query(
            "SELECT a.id, a.action, a.resource_type, a.created_at,
                    u.id AS user_id, u.username, u.email
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.user_id
             WHERE a.organization_id = $1",
        )
        .bind(org_id)
        .fetch_all(db)
        .await
        .map_err(|e| format!("Lecture du journal impossible : {e}"))?;
        for row in rows {
            let id: Uuid = row.get("id");
            let open = |field: &fields::Field, stored: &str| {
                fields::open(&key, id, field, stored).map_err(crate::cli::message)
            };
            let user = match row.get::<Option<Uuid>, _>("user_id") {
                Some(user_id) => {
                    let name = fields::open_opt(
                        &key,
                        user_id,
                        &fields::USER_USERNAME,
                        row.get::<Option<String>, _>("username").as_deref(),
                    )
                    .map_err(crate::cli::message)?;
                    Some(match name {
                        Some(name) => name,
                        None => fields::open(
                            &key,
                            user_id,
                            &fields::USER_EMAIL,
                            &row.get::<String, _>("email"),
                        )
                        .map_err(crate::cli::message)?,
                    })
                }
                None => None,
            };
            entries.push(ReadEntry {
                created_at: open(
                    &fields::AUDIT_CREATED_AT,
                    &row.get::<String, _>("created_at"),
                )?,
                action: open(&fields::AUDIT_ACTION, &row.get::<String, _>("action"))?,
                resource_type: row
                    .get::<Option<String>, _>("resource_type")
                    .map(|r| open(&fields::AUDIT_RESOURCE_TYPE, &r))
                    .transpose()?,
                user,
            });
        }
    }
    entries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    entries.truncate(limit);
    Ok(entries)
}
