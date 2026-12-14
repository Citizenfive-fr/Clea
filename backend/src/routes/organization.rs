//! Page Administration : réglages de l'organisation.
//!
//! Propriétaire : modifie les réglages. Admin : les consulte. Membre : rien.
//! Les réglages du serveur (variables d'environnement) servent de valeurs par défaut.

use axum::{extract::State, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    audit,
    config::{INVITATION_HOURS, SESSION_HOURS},
    error::AppError,
    fields, keys, org_settings, password,
    ratelimit::ban_error,
    session::AuthSession,
    state::AppState,
    validation,
};

/// Durée choisie par l'organisation (champ chiffré), si elle est dans les bornes.
async fn stored_hours(
    state: &AppState,
    org_id: Uuid,
    field: &str,
    range: &std::ops::RangeInclusive<i64>,
) -> Result<Option<i64>, AppError> {
    // Safe : `field` vient des constantes de org_settings, jamais d'une saisie
    let stored: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {field} FROM organizations WHERE id = $1"
    )))
    .bind(org_id)
    .fetch_one(&state.db)
    .await?;
    let key = keys::org_key(state, org_id).await?;
    Ok(
        org_settings::open_hours(&key, org_id, field, stored.as_deref())?
            .filter(|h| range.contains(h)),
    )
}

/// Durée des nouvelles sessions de l'organisation : son réglage, sinon celui du serveur.
pub async fn session_hours(state: &AppState, org_id: Uuid) -> Result<i64, AppError> {
    Ok(
        stored_hours(state, org_id, org_settings::SESSION_HOURS, &SESSION_HOURS)
            .await?
            .unwrap_or(state.config.session_duration_hours),
    )
}

/// Durée des nouvelles invitations de l'organisation : son réglage, sinon celui du serveur.
pub async fn invitation_hours(state: &AppState, org_id: Uuid) -> Result<i64, AppError> {
    Ok(stored_hours(
        state,
        org_id,
        org_settings::INVITATION_HOURS,
        &INVITATION_HOURS,
    )
    .await?
    .unwrap_or(state.config.invitation_duration_hours))
}

/// GET /api/organization
pub async fn get(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    if session.role == "member" {
        return Err(AppError::Forbidden("Accès refusé".into()));
    }

    let org = sqlx::query(
        "SELECT name, require_2fa, session_hours, invitation_hours, recovery_created_at,
                audit_retention_months
         FROM organizations WHERE id = $1",
    )
    .bind(session.org_id)
    .fetch_one(&state.db)
    .await?;

    let key = keys::org_key(&state, session.org_id).await?;
    let org_id = session.org_id;

    // État de la 2FA chiffré : compté après déchiffrement
    let accounts = sqlx::query("SELECT id, totp_enabled FROM users WHERE organization_id = $1")
        .bind(org_id)
        .fetch_all(&state.db)
        .await?;
    let mut with_2fa = 0;
    let mut my_2fa = false;
    for account in &accounts {
        let id: Uuid = account.get("id");
        let enabled = fields::open_bool(
            &key,
            id,
            &fields::USER_TOTP_ENABLED,
            &account.get::<String, _>("totp_enabled"),
        )?;
        with_2fa += usize::from(enabled);
        if id == session.user_id {
            my_2fa = enabled;
        }
    }
    let require_2fa = fields::open_bool(
        &key,
        org_id,
        &fields::ORG_REQUIRE_2FA,
        &org.get::<String, _>("require_2fa"),
    )?;
    let name = org_settings::open(
        &key,
        org_id,
        org_settings::NAME,
        &org.get::<String, _>("name"),
    )?;
    let session_hours = org_settings::open_hours(
        &key,
        org_id,
        org_settings::SESSION_HOURS,
        org.get::<Option<String>, _>("session_hours").as_deref(),
    )?;
    let invitation_hours = org_settings::open_hours(
        &key,
        org_id,
        org_settings::INVITATION_HOURS,
        org.get::<Option<String>, _>("invitation_hours").as_deref(),
    )?;

    let audit_retention_months = audit::retention_months(
        &key,
        org_id,
        org.get::<Option<String>, _>("audit_retention_months")
            .as_deref(),
    )?;

    Ok(Json(json!({
        "can_edit": session.role == "owner",
        "audit_retention_months": audit_retention_months,
        "my_2fa": my_2fa,
        "name": name,
        "require_2fa": require_2fa,
        "session_hours": session_hours,
        "invitation_hours": invitation_hours,
        "server": {
            "session_hours": state.config.session_duration_hours,
            "invitation_hours": state.config.invitation_duration_hours,
        },
        "limits": {
            "session_hours": [SESSION_HOURS.start(), SESSION_HOURS.end()],
            "invitation_hours": [INVITATION_HOURS.start(), INVITATION_HOURS.end()],
            "audit_retention_months": [audit::RETENTION_MONTHS.start(), audit::RETENTION_MONTHS.end()],
        },
        "audit_retention_default": audit::RETENTION_DEFAULT_MONTHS,
        "team": {
            "total": accounts.len(),
            "with_2fa": with_2fa,
        },
        "recovery_created_at": fields::open_opt(
            &key,
            org_id,
            &fields::ORG_RECOVERY_CREATED_AT,
            org.get::<Option<String>, _>("recovery_created_at").as_deref(),
        )?,
    })))
}

#[derive(Deserialize)]
pub struct SettingsPayload {
    pub name: String,
    pub require_2fa: bool,
    /// `null` : la valeur du serveur s'applique
    pub session_hours: Option<i64>,
    pub invitation_hours: Option<i64>,
    /// Conservation du journal d'audit, en mois
    pub audit_retention_months: u32,
}

fn check_hours(
    value: Option<i64>,
    range: &std::ops::RangeInclusive<i64>,
    what: &str,
) -> Result<Option<i64>, AppError> {
    match value {
        None => Ok(None),
        Some(h) if range.contains(&h) => Ok(Some(h)),
        Some(_) => Err(AppError::BadRequest(format!(
            "{what} : entre {} et {} heures",
            range.start(),
            range.end()
        ))),
    }
}

/// PUT /api/organization (propriétaire seulement)
pub async fn update(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<SettingsPayload>,
) -> Result<StatusCode, AppError> {
    if session.role != "owner" {
        return Err(AppError::Forbidden(
            "Réservé au propriétaire de l'organisation".into(),
        ));
    }
    let name = validation::org_name(&payload.name)?;
    let session_hours = check_hours(payload.session_hours, &SESSION_HOURS, "Durée des sessions")?;
    let invitation_hours = check_hours(
        payload.invitation_hours,
        &INVITATION_HOURS,
        "Durée des invitations",
    )?;
    if !audit::RETENTION_MONTHS.contains(&payload.audit_retention_months) {
        return Err(AppError::BadRequest(format!(
            "Conservation du journal : entre {} et {} mois",
            audit::RETENTION_MONTHS.start(),
            audit::RETENTION_MONTHS.end()
        )));
    }

    // Sans sa propre 2FA, la propriétaire se bloquerait elle-même
    if payload.require_2fa && !fields::totp_enabled(&state, session.org_id, session.user_id).await?
    {
        return Err(AppError::BadRequest(
            "Active d'abord ta propre 2FA dans Mon profil, puis rends-la obligatoire.".into(),
        ));
    }

    // Nom et durées chiffrés avec la clé de l'organisation
    let org_id = session.org_id;
    let key = keys::org_key(&state, org_id).await?;
    let seal_hours = |field: &str, hours: Option<i64>| {
        hours
            .map(|h| org_settings::seal(&key, org_id, field, &h.to_string()))
            .transpose()
    };
    let name = org_settings::seal(&key, org_id, org_settings::NAME, &name)?;
    let session_hours = seal_hours(org_settings::SESSION_HOURS, session_hours)?;
    let invitation_hours = seal_hours(org_settings::INVITATION_HOURS, invitation_hours)?;
    let require_2fa =
        fields::seal_bool(&key, org_id, &fields::ORG_REQUIRE_2FA, payload.require_2fa)?;
    let audit_retention = fields::seal(
        &key,
        org_id,
        &fields::ORG_AUDIT_RETENTION,
        &payload.audit_retention_months.to_string(),
    )?;

    sqlx::query(
        "UPDATE organizations
         SET name = $2, require_2fa = $3, session_hours = $4, invitation_hours = $5,
             audit_retention_months = $6
         WHERE id = $1",
    )
    .bind(org_id)
    .bind(&name)
    .bind(require_2fa)
    .bind(session_hours)
    .bind(invitation_hours)
    .bind(audit_retention)
    .execute(&state.db)
    .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "organization.settings_update",
        Some("organization"),
        Some(session.org_id),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Entrées du journal par page (page Journal d'audit), et au plus dans une demande
const AUDIT_PAGE_DEFAULT: usize = 50;
const AUDIT_PAGE_MAX: usize = 200;

#[derive(Deserialize)]
pub struct AuditQuery {
    /// Entrées plus anciennes que ce numéro (page suivante)
    pub before: Option<i64>,
    pub limit: Option<usize>,
    /// Dates (AAAA-MM-JJ) et heures (0 à 23) dans le fuseau de la personne qui lit
    pub from: Option<String>,
    pub to: Option<String>,
    pub hour_from: Option<u32>,
    pub hour_to: Option<u32>,
    /// Identifiant d'un compte, « unknown » (personne inconnue) ou « server »
    pub person: Option<String>,
    /// Décalage horaire du navigateur, en minutes (Date.getTimezoneOffset())
    pub tz: Option<i32>,
    /// Empreinte cherchée, ou son début (8 caractères au moins)
    pub hash: Option<String>,
}

/// Transforme les paramètres reçus en filtre, en refusant les valeurs impossibles.
fn audit_filter(q: &AuditQuery) -> Result<audit::Filter, AppError> {
    let bad = |what: &str| AppError::BadRequest(format!("Filtre invalide : {what}"));
    let date = |value: &Option<String>, what: &str| {
        value
            .as_deref()
            .filter(|v| !v.is_empty())
            .map(|v| {
                time::Date::parse(v, time::macros::format_description!("[year]-[month]-[day]"))
                    .map_err(|_| bad(what))
            })
            .transpose()
    };
    let hour = |value: Option<u32>, what: &str| match value {
        Some(h) if h > 23 => Err(bad(what)),
        other => Ok(other),
    };
    let person = match q.person.as_deref().filter(|p| !p.is_empty()) {
        None => None,
        Some("unknown") => Some(audit::Person::Unknown),
        Some("server") => Some(audit::Person::Server),
        Some(id) => Some(audit::Person::Account(
            Uuid::parse_str(id).map_err(|_| bad("personne"))?,
        )),
    };
    let utc_offset_minutes = q.tz.unwrap_or(0);
    if !(-14 * 60..=14 * 60).contains(&utc_offset_minutes) {
        return Err(bad("fuseau horaire"));
    }
    // Empreinte : hexadécimal, 8 à 64 caractères, espaces autour ignorés
    let chain_prefix = match q.hash.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        None => None,
        Some(h) if (8..=64).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(h.to_ascii_lowercase())
        }
        Some(_) => return Err(bad("empreinte (8 à 64 caractères hexadécimaux)")),
    };
    Ok(audit::Filter {
        chain_prefix,
        before: q.before,
        date_from: date(&q.from, "date de début")?,
        date_to: date(&q.to, "date de fin")?,
        hour_from: hour(q.hour_from, "heure de début")?,
        hour_to: hour(q.hour_to, "heure de fin")?,
        person,
        utc_offset_minutes,
    })
}

/// GET /api/organization/audit (propriétaire seulement) : une page du journal d'audit
/// déchiffré, du plus récent au plus ancien, et l'état de toute la chaîne.
pub async fn audit_log(
    session: AuthSession,
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> Result<Json<Value>, AppError> {
    if session.role != "owner" {
        return Err(AppError::Forbidden(
            "Réservé au propriétaire de l'organisation".into(),
        ));
    }
    let limit = q
        .limit
        .unwrap_or(AUDIT_PAGE_DEFAULT)
        .clamp(1, AUDIT_PAGE_MAX);
    let filter = audit_filter(&q)?;
    let key = keys::org_key(&state, session.org_id).await?;
    // Une entrée de plus que demandé : pour savoir s'il en reste après cette page
    let (mut entries, integrity) =
        audit::read_org(&state.db, &key, session.org_id, limit + 1, &filter).await?;

    // Personnes proposées dans le filtre : les comptes actuels de l'organisation
    let accounts = sqlx::query("SELECT id, username, email FROM users WHERE organization_id = $1")
        .bind(session.org_id)
        .fetch_all(&state.db)
        .await?;
    let mut people = Vec::with_capacity(accounts.len());
    for a in &accounts {
        let id: Uuid = a.get("id");
        let name = match fields::open_opt(
            &key,
            id,
            &fields::USER_USERNAME,
            a.get::<Option<String>, _>("username").as_deref(),
        )? {
            Some(name) => name,
            None => fields::open(&key, id, &fields::USER_EMAIL, &a.get::<String, _>("email"))?,
        };
        people.push((name, id));
    }
    people.sort_by_key(|p| p.0.to_lowercase());
    let has_more = entries.len() > limit;
    entries.truncate(limit);
    Ok(Json(json!({
        "intact": integrity.broken_at.is_none(),
        "broken_at": integrity.broken_at,
        "last_chain": integrity.last_chain,
        "acknowledged": integrity.acknowledged.as_ref().map(|a| json!({
            "broken_seq": a.broken_seq,
            "at": a.at,
            "by": a.by.as_deref().unwrap_or(audit::SERVER),
        })),
        "has_more": has_more,
        "people": people
            .iter()
            .map(|(name, id)| json!({ "id": id, "name": name }))
            .collect::<Vec<_>>(),
        "entries": entries
            .iter()
            .map(|e| json!({
                "seq": e.seq,
                "chain": e.chain,
                "intact": e.intact,
                "at": e.created_at,
                "label": audit::label(&e.action),
                "user": e.user.as_deref().unwrap_or(audit::SERVER),
            }))
            .collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct AcknowledgePayload {
    pub password: String,
}

/// POST /api/organization/audit/acknowledge (propriétaire seulement, avec son mot de passe) :
/// constate la rupture de la chaîne du journal. Le constat est lui-même une entrée chaînée.
pub async fn acknowledge_audit_break(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<AcknowledgePayload>,
) -> Result<Json<Value>, AppError> {
    if session.role != "owner" {
        return Err(AppError::Forbidden(
            "Réservé au propriétaire de l'organisation".into(),
        ));
    }
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;
    if !password::verify(&state, payload.password.clone(), Some(hash)).await? {
        state.reauth_limiter.record_failure(&limit_key);
        return Err(AppError::Unauthorized("Mot de passe incorrect".into()));
    }
    state.reauth_limiter.clear_failures(&limit_key);

    let broken_seq = audit::acknowledge_break(&state, session.org_id, session.user_id).await?;
    Ok(Json(json!({ "broken_seq": broken_seq })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_must_stay_in_bounds() {
        assert_eq!(check_hours(None, &SESSION_HOURS, "x").unwrap(), None);
        assert_eq!(check_hours(Some(1), &SESSION_HOURS, "x").unwrap(), Some(1));
        assert_eq!(
            check_hours(Some(168), &SESSION_HOURS, "x").unwrap(),
            Some(168)
        );
        assert!(check_hours(Some(0), &SESSION_HOURS, "x").is_err());
        assert!(check_hours(Some(169), &SESSION_HOURS, "x").is_err());
        assert!(check_hours(Some(-1), &INVITATION_HOURS, "x").is_err());
        assert!(check_hours(Some(i64::MAX), &INVITATION_HOURS, "x").is_err());
    }
}
