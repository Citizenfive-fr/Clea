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
    fields, keys, org_settings,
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
        "SELECT name, require_2fa, session_hours, invitation_hours, recovery_created_at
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

    Ok(Json(json!({
        "can_edit": session.role == "owner",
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
        },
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

    sqlx::query(
        "UPDATE organizations
         SET name = $2, require_2fa = $3, session_hours = $4, invitation_hours = $5
         WHERE id = $1",
    )
    .bind(org_id)
    .bind(&name)
    .bind(require_2fa)
    .bind(session_hours)
    .bind(invitation_hours)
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
