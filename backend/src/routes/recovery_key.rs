//! Clé de secours dans Mon profil (propriétaire seulement) : état, vérification, remplacement.
//!
//! Remplacer la clé demande la clé de secours actuelle en plus du mot de passe : un mot de passe
//! volé ne doit jamais suffire pour obtenir une clé de secours. Une clé perdue est recréée par
//! l'hébergeur avec `clea new-recovery-key`, qui demande la clé maîtresse.

use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::{
    error::AppError,
    password,
    ratelimit::ban_error,
    recovery::{self, RecoverySecret},
    session::AuthSession,
    state::AppState,
};

fn require_owner(session: &AuthSession) -> Result<(), AppError> {
    if session.role != "owner" {
        return Err(AppError::Forbidden(
            "Réservé au propriétaire de l'organisation".into(),
        ));
    }
    Ok(())
}

/// GET /api/recovery-key
pub async fn status(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    require_owner(&session)?;
    let row = sqlx::query(
        "SELECT recovery_created_at, recovery_source, recovery_notice_pending
         FROM organizations WHERE id = $1",
    )
    .bind(session.org_id)
    .fetch_one(&state.db)
    .await?;
    // Infos chiffrées avec la clé de l'organisation
    let org_id = session.org_id;
    let key = crate::keys::org_key(&state, org_id).await?;
    let created_at = crate::fields::open_opt(
        &key,
        org_id,
        &crate::fields::ORG_RECOVERY_CREATED_AT,
        row.get::<Option<String>, _>("recovery_created_at")
            .as_deref(),
    )?;
    let source = crate::fields::open_opt(
        &key,
        org_id,
        &crate::fields::ORG_RECOVERY_SOURCE,
        row.get::<Option<String>, _>("recovery_source").as_deref(),
    )?
    .filter(|s| crate::fields::RECOVERY_SOURCES.contains(&s.as_str()));
    let notice = crate::fields::open_bool(
        &key,
        org_id,
        &crate::fields::ORG_RECOVERY_NOTICE,
        &row.get::<String, _>("recovery_notice_pending"),
    )?;
    Ok(Json(
        json!({ "created_at": created_at, "source": source, "notice": notice }),
    ))
}

#[derive(Deserialize)]
pub struct VerifyPayload {
    pub recovery_key: String,
}

/// POST /api/recovery-key/verify
/// Dit si la clé tapée est la clé actuelle. Ne change rien.
pub async fn verify(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<VerifyPayload>,
) -> Result<Json<Value>, AppError> {
    require_owner(&session)?;
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;

    let secret = RecoverySecret::parse(&payload.recovery_key)?;
    let valid = secret.public_key() == current_public_key(&state, session.org_id).await?;
    if valid {
        state.reauth_limiter.clear_failures(&limit_key);
        // Le propriétaire a la clé actuelle : l'avertissement sur une clé recréée ne sert plus
        clear_notice(&state, session.org_id).await?;
    } else {
        state.reauth_limiter.record_failure(&limit_key);
    }
    Ok(Json(json!({ "valid": valid })))
}

#[derive(Deserialize)]
pub struct ReplacePayload {
    pub recovery_key: String,
    pub password: String,
}

/// POST /api/recovery-key/replace
/// Demande le mot de passe et la clé de secours actuelle. Renvoie la nouvelle clé, montrée une fois.
pub async fn replace(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<ReplacePayload>,
) -> Result<Json<Value>, AppError> {
    require_owner(&session)?;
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

    let secret = RecoverySecret::parse(&payload.recovery_key)?;

    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT recovery_public_key, recovery_locked_key FROM organizations
         WHERE id = $1 FOR UPDATE",
    )
    .bind(session.org_id)
    .fetch_one(&mut *tx)
    .await?;
    let public_key: Option<String> = row.get("recovery_public_key");
    let locked: Option<String> = row.get("recovery_locked_key");
    let (Some(public_key), Some(locked)) = (public_key, locked) else {
        return Err(AppError::Internal(
            "Organisation sans clé de secours".into(),
        ));
    };
    if secret.public_key() != public_key {
        state.reauth_limiter.record_failure(&limit_key);
        return Err(wrong_key());
    }

    let org_key = recovery::unlock_with_recovery(&secret, session.org_id, &locked)?;
    let new_recovery = recovery::generate();
    let new_locked =
        recovery::lock_for_recovery(&new_recovery.public_key, session.org_id, &org_key)?;
    let (recovery_at, recovery_source, recovery_notice) =
        crate::fields::seal_recovery_info(&org_key, session.org_id, "profile", false)?;
    sqlx::query(
        "UPDATE organizations
         SET recovery_locked_key = $1, recovery_public_key = $2, recovery_created_at = $4,
             recovery_source = $5, recovery_notice_pending = $6
         WHERE id = $3",
    )
    .bind(&new_locked)
    .bind(&new_recovery.public_key)
    .bind(session.org_id)
    .bind(recovery_at)
    .bind(recovery_source)
    .bind(recovery_notice)
    .execute(&mut *tx)
    .await?;
    // Même transaction que le changement : pas de remplacement sans sa trace
    crate::audit::log_in_tx(
        &mut tx,
        &org_key,
        session.org_id,
        Some(session.user_id),
        "recovery_key.replaced",
    )
    .await?;
    tx.commit().await?;

    state.reauth_limiter.clear_failures(&limit_key);

    Ok(Json(
        json!({ "recovery_key": new_recovery.secret_display.as_str() }),
    ))
}

/// POST /api/recovery-key/notice/dismiss
/// Le propriétaire ferme l'avertissement (encadré de Mon profil ou notification).
pub async fn dismiss_notice(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<axum::http::StatusCode, AppError> {
    require_owner(&session)?;
    clear_notice(&state, session.org_id).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

async fn clear_notice(state: &AppState, org_id: uuid::Uuid) -> Result<(), AppError> {
    let key = crate::keys::org_key(state, org_id).await?;
    sqlx::query("UPDATE organizations SET recovery_notice_pending = $2 WHERE id = $1")
        .bind(org_id)
        .bind(crate::fields::seal_bool(
            &key,
            org_id,
            &crate::fields::ORG_RECOVERY_NOTICE,
            false,
        )?)
        .execute(&state.db)
        .await?;
    Ok(())
}

async fn current_public_key(state: &AppState, org_id: uuid::Uuid) -> Result<String, AppError> {
    let key: Option<String> =
        sqlx::query_scalar("SELECT recovery_public_key FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_one(&state.db)
            .await?;
    key.ok_or_else(|| AppError::Internal("Organisation sans clé de secours".into()))
}

fn wrong_key() -> AppError {
    AppError::Unauthorized(
        "Cette clé de secours n'est pas celle de ton organisation. \
         Si elle est perdue, la personne qui gère ou maintient le serveur peut en créer une nouvelle (clea new-recovery-key)."
            .into(),
    )
}
