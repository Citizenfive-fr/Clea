use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::{audit, error::AppError, fields, keys, session::AuthSession, state::AppState};

#[derive(Serialize)]
pub struct UserEntry {
    pub id: Uuid,
    pub email: String,
    pub username: Option<String>,
    pub role: String,
}

pub async fn list(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Vec<UserEntry>>, AppError> {
    if session.role == "member" {
        return Err(AppError::Forbidden("Accès refusé".into()));
    }

    let rows = sqlx::query(
        "SELECT id, email, username, role, created_at FROM users WHERE organization_id = $1",
    )
    .bind(session.org_id)
    .fetch_all(&state.db)
    .await?;

    // Valeurs chiffrées, déchiffrées ici ; tri par date d'arrivée après déchiffrement
    let key = keys::org_key(&state, session.org_id).await?;
    let mut users = rows
        .iter()
        .map(|r| {
            let id: Uuid = r.get("id");
            let created_at = fields::open(
                &key,
                id,
                &fields::USER_CREATED_AT,
                &r.get::<String, _>("created_at"),
            )?;
            let entry = UserEntry {
                id,
                email: fields::open(&key, id, &fields::USER_EMAIL, &r.get::<String, _>("email"))?,
                username: fields::open_opt(
                    &key,
                    id,
                    &fields::USER_USERNAME,
                    r.get::<Option<String>, _>("username").as_deref(),
                )?,
                role: fields::open_role(&key, id, &fields::USER_ROLE, &r.get::<String, _>("role"))?,
            };
            Ok((created_at, entry))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    users.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Json(users.into_iter().map(|(_, entry)| entry).collect()))
}

pub async fn delete(
    session: AuthSession,
    State(state): State<AppState>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    if session.role == "member" {
        return Err(AppError::Forbidden("Accès refusé".into()));
    }
    if session.user_id == user_id {
        return Err(AppError::BadRequest(
            "Impossible de supprimer ton propre compte".into(),
        ));
    }

    let row = sqlx::query("SELECT role FROM users WHERE id = $1 AND organization_id = $2")
        .bind(user_id)
        .bind(session.org_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("Utilisateur introuvable".into()))?;

    let target_role = fields::open_role(
        &keys::org_key(&state, session.org_id).await?,
        user_id,
        &fields::USER_ROLE,
        &row.get::<String, _>("role"),
    )?;

    // Un admin ne peut supprimer que des membres
    if session.role == "admin" && target_role != "member" {
        return Err(AppError::Forbidden(
            "Un admin ne peut supprimer que des membres".into(),
        ));
    }

    sqlx::query("DELETE FROM users WHERE id = $1 AND organization_id = $2")
        .bind(user_id)
        .bind(session.org_id)
        .execute(&state.db)
        .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "user.delete",
        Some("user"),
        Some(user_id),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn logout_sessions(
    session: AuthSession,
    State(state): State<AppState>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    if session.user_id == user_id {
        return Err(AppError::BadRequest(
            "Pour te déconnecter toi-même, utilise la déconnexion habituelle".into(),
        ));
    }

    let row = sqlx::query("SELECT role FROM users WHERE id = $1 AND organization_id = $2")
        .bind(user_id)
        .bind(session.org_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("Utilisateur introuvable".into()))?;

    let target_role = fields::open_role(
        &keys::org_key(&state, session.org_id).await?,
        user_id,
        &fields::USER_ROLE,
        &row.get::<String, _>("role"),
    )?;

    match session.role.as_str() {
        "owner" => {}
        "admin" if target_role == "member" => {}
        _ => return Err(AppError::Forbidden("Accès refusé".into())),
    }

    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "user.logout_sessions",
        Some("user"),
        Some(user_id),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
