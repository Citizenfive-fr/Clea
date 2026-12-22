//! Journal d'audit : les actions sensibles (comptes, clés, réglages), jamais le contenu.
//!
//! - Chiffré avec la clé de l'organisation (issue #13) : l'action, le type de ressource et
//!   la date. Restent en clair les identifiants, le numéro d'ordre et l'empreinte chaînée.
//! - Chaîné : chaque entrée porte un numéro (`seq`) et une empreinte (`chain`) calculée
//!   avec l'empreinte de l'entrée précédente. Une entrée supprimée, déplacée ou modifiée
//!   casse la chaîne, et `verify` le signale. L'empreinte est un HMAC sous une clé tirée de
//!   la clé de l'organisation : avoir accès à la base ne suffit pas pour refaire la chaîne.
//! - Purgé : les entrées plus anciennes que la durée de conservation sont supprimées ; la
//!   dernière empreinte supprimée devient le point de départ (`audit_chain_anchor`).
//! - Lu par la personne propriétaire (page Administration, clé de l'organisation) et par
//!   l'hébergeur (`clea audit`, clé maîtresse).

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{error::AppError, fields, keys, state::AppState};

/// Mentions du système dans la colonne « Personne », entre parenthèses pour ne jamais être
/// confondues avec un nom (ces noms sont d'ailleurs refusés, voir validation::username)
pub const UNKNOWN_PERSON: &str = "(personne inconnue)";
pub const SERVER: &str = "(serveur)";
pub const DELETED_ACCOUNT: &str = "(compte supprimé)";

/// Action du constat de rupture : couvre toutes les ruptures qui la précèdent dans la chaîne
const ACK_ACTION: &str = "audit.break_acknowledged";

/// Usage de l'empreinte chaînée (voir fields::index)
const CHAIN_PURPOSE: &str = "audit_logs.chain";

/// Conservation du journal, en mois : par défaut et bornes (réglable dans Administration)
pub const RETENTION_DEFAULT_MONTHS: u32 = 6;
pub const RETENTION_MONTHS: std::ops::RangeInclusive<u32> = 1..=36;

/// Libellé lisible d'une action, pour l'affichage. Une action inconnue garde son code.
pub fn label(action: &str) -> &str {
    match action {
        "auth.login" => "Connexion",
        "auth.login_2fa" => "Connexion avec double authentification",
        "auth.login_failed" => "Échec de connexion : mot de passe incorrect",
        "auth.login_unknown" => "Échec de connexion : compte inconnu",
        "audit.break_acknowledged" => "Rupture de la chaîne du journal constatée",
        "auth.2fa_failed" => "Échec de connexion : code de double authentification incorrect",
        "auth.2fa_replayed" => "Échec de connexion : code de double authentification déjà utilisé",
        "auth.logout" => "Déconnexion",
        "auth.password_change" => "Mot de passe changé",
        "auth.2fa_enabled" => "Double authentification activée",
        "auth.2fa_disabled" => "Double authentification désactivée",
        "invitation.create" => "Invitation envoyée",
        "invitation.accept" => "Invitation acceptée",
        "user.delete" => "Compte supprimé",
        "user.logout_sessions" => "Compte déconnecté de force",
        "organization.settings_update" => "Réglages de l'organisation modifiés",
        "backup_key.created" => "Clé de sauvegarde créée",
        "backup_key.replaced" => "Clé de sauvegarde remplacée",
        "backup.run_manual" => "Sauvegarde lancée à la main",
        "backup.downloaded" => "Sauvegarde téléchargée",
        "recovery_key.replaced" => "Clé de secours remplacée",
        "recovery_key.recreated_by_host" => "Clé de secours recréée sur le serveur",
        "master_key.rotated" => "Clé maîtresse changée",
        "master_key.recovered" => "Clé maîtresse récupérée avec la clé de secours",
        other => other,
    }
}

/// Point de départ de la chaîne : numéro et empreinte de la dernière entrée purgée
/// (« 12:ab34… »), ou (0, "") si rien n'a encore été purgé. La première entrée du journal
/// doit porter le numéro suivant : supprimer les plus anciennes casse donc aussi la chaîne.
fn parse_anchor(anchor: Option<&str>) -> (i64, String) {
    anchor
        .and_then(|a| a.split_once(':'))
        .and_then(|(seq, chain)| Some((seq.parse().ok()?, chain.to_string())))
        .unwrap_or((0, String::new()))
}

/// Contenu d'une entrée tel qu'enregistré (valeurs chiffrées), qui entre dans l'empreinte.
#[derive(Clone, Copy)]
struct Stored<'a> {
    seq: i64,
    id: Uuid,
    user_id: Option<Uuid>,
    resource_id: Option<Uuid>,
    action: &'a str,
    resource_type: Option<&'a str>,
    created_at: &'a str,
}

/// Empreinte d'une entrée, liée à celle de l'entrée précédente (`prev`, vide au départ).
fn link(key: &keys::OrgKey, prev: &str, e: &Stored) -> String {
    let opt = |id: Option<Uuid>| id.map(|u| u.to_string()).unwrap_or_default();
    let message = format!(
        "{prev}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        e.seq,
        e.id,
        opt(e.user_id),
        opt(e.resource_id),
        e.action,
        e.resource_type.unwrap_or_default(),
        e.created_at
    );
    fields::index(key, CHAIN_PURPOSE, &message)
}

/// Ajoute une entrée en fin de chaîne. La ligne de l'organisation est verrouillée : deux
/// entrées ne peuvent pas prendre le même numéro.
async fn append(
    conn: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
) -> Result<(), AppError> {
    let anchor: Option<String> =
        sqlx::query_scalar("SELECT audit_chain_anchor FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(org_id)
            .fetch_one(&mut *conn)
            .await?;
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, chain FROM audit_logs
         WHERE organization_id = $1 AND seq IS NOT NULL
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(&mut *conn)
    .await?;
    let (prev_seq, prev_chain) = match last {
        Some((seq, chain)) => (seq, chain),
        None => parse_anchor(anchor.as_deref()),
    };

    let id = Uuid::new_v4();
    let action = fields::seal(key, id, &fields::AUDIT_ACTION, action)?;
    let resource_type = resource_type
        .map(|r| fields::seal(key, id, &fields::AUDIT_RESOURCE_TYPE, r))
        .transpose()?;
    let created_at = fields::seal(key, id, &fields::AUDIT_CREATED_AT, &fields::now_text())?;
    let seq = prev_seq + 1;
    let chain = link(
        key,
        &prev_chain,
        &Stored {
            seq,
            id,
            user_id,
            resource_id,
            action: &action,
            resource_type: resource_type.as_deref(),
            created_at: &created_at,
        },
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, organization_id, user_id, action, resource_type, resource_id,
                                 created_at, seq, chain)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(org_id)
    .bind(user_id)
    .bind(&action)
    .bind(&resource_type)
    .bind(resource_id)
    .bind(&created_at)
    .bind(seq)
    .bind(&chain)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn log(
    state: &AppState,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
) {
    let result = async {
        let key = keys::org_key(state, org_id).await?;
        let mut tx = state.db.begin().await?;
        append(
            &mut tx,
            &key,
            org_id,
            user_id,
            action,
            resource_type,
            resource_id,
        )
        .await?;
        tx.commit().await?;
        Ok::<_, AppError>(())
    }
    .await;
    // Ne jamais bloquer l'action principale, mais ne pas échouer sans rien dire non plus
    if let Err(e) = result {
        tracing::warn!("Écriture du journal d'audit échouée : {e:?}");
    }
}

/// Comme `log`, mais écrite en arrière-plan : la réponse n'attend pas. Pour les échecs de
/// connexion, dont le temps de réponse ne doit pas révéler qu'un compte existe.
pub fn log_in_background(state: &AppState, org_id: Uuid, user_id: Uuid, action: &'static str) {
    let state = state.clone();
    tokio::spawn(async move {
        log(&state, org_id, Some(user_id), action, None, None).await;
    });
}

/// Échec de connexion avec un email qui ne correspond à aucun compte. Rien de ce qui a été
/// tapé n'est noté (on tape parfois son mot de passe dans le champ email) : seulement le
/// fait, dans le journal de l'organisation de l'instance. S'il y en a plusieurs, on ne sait
/// pas laquelle prévenir : l'échec va seulement dans les journaux techniques du serveur.
pub fn log_unknown_login(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let orgs: Vec<Uuid> = match sqlx::query_scalar("SELECT id FROM organizations LIMIT 2")
            .fetch_all(&state.db)
            .await
        {
            Ok(orgs) => orgs,
            Err(e) => {
                tracing::warn!("Écriture du journal d'audit échouée : {e}");
                return;
            }
        };
        match orgs.as_slice() {
            [org_id] => log(&state, *org_id, None, "auth.login_unknown", None, None).await,
            _ => tracing::info!("Échec de connexion : compte inconnu"),
        }
    });
}

/// Entrée écrite dans la même transaction qu'un changement (clé de sauvegarde, clé de
/// secours, commandes du serveur) : pas de changement sans sa trace.
pub async fn log_in_tx(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
) -> Result<(), AppError> {
    append(tx, key, org_id, user_id, action, None, None).await
}

mod maintenance;
mod read;
#[cfg(test)]
mod tests;

pub use maintenance::{chain_existing, purge, retention_months};
pub use read::{acknowledge_break, read, read_org, Filter, Person};
