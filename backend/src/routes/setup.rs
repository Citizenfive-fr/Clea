use axum::{extract::State, http::StatusCode, response::Response, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    error::AppError, fields, keys, org_settings, password, recovery, state::AppState, validation,
};

pub async fn page() -> Response {
    crate::routes::app::html_page("setup.html", false).await
}

#[derive(Serialize)]
pub struct SetupStatus {
    pub completed: bool,
}

pub async fn status(State(state): State<AppState>) -> Result<Json<SetupStatus>, AppError> {
    let row = sqlx::query("SELECT completed FROM setup_state WHERE id = 1")
        .fetch_one(&state.db)
        .await?;

    Ok(Json(SetupStatus {
        completed: row.get("completed"),
    }))
}

#[derive(Deserialize)]
pub struct SetupPayload {
    pub org_name: String,
    pub username: String,
    pub email: String,
    pub password: String,
}

pub async fn complete(
    State(state): State<AppState>,
    Json(payload): Json<SetupPayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let row = sqlx::query("SELECT completed FROM setup_state WHERE id = 1")
        .fetch_one(&state.db)
        .await?;

    if row.get::<bool, _>("completed") {
        return Err(AppError::Conflict("Setup déjà effectué".into()));
    }

    let org_name = validation::org_name(&payload.org_name)?;
    let username = validation::username(&payload.username)?;
    let email = validation::email(&payload.email)?;
    validation::password(&payload.password)?;

    let password_hash = password::hash(&state, payload.password.clone()).await?;

    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let mut tx = state.db.begin().await?;

    // Chaque organisation a sa propre clé de données, enregistrée verrouillée par la clé maîtresse
    let org_key = keys::OrgKey::generate();
    let locked_key = keys::lock_org_key(&state.config.master_key, org_id, &org_key)?;
    // Paire de clés de secours : la clé de l'organisation est aussi verrouillée pour sa partie
    // publique, la partie secrète est renvoyée une fois au propriétaire et jamais enregistrée
    let recovery_key = recovery::generate();
    let recovery_locked_key =
        recovery::lock_for_recovery(&recovery_key.public_key, org_id, &org_key)?;

    let (recovery_at, recovery_source, recovery_notice) =
        fields::seal_recovery_info(&org_key, org_id, "setup", false)?;
    sqlx::query(
        "INSERT INTO organizations
            (id, name, locked_key, recovery_locked_key, recovery_public_key,
             recovery_created_at, recovery_source, recovery_notice_pending, require_2fa)
         VALUES ($1, $2, $3, $4, $5, $7, $8, $9, $6)",
    )
    .bind(org_id)
    .bind(org_settings::seal(
        &org_key,
        org_id,
        org_settings::NAME,
        &org_name,
    )?)
    .bind(&locked_key)
    .bind(&recovery_locked_key)
    .bind(&recovery_key.public_key)
    .bind(fields::seal_bool(
        &org_key,
        org_id,
        &fields::ORG_REQUIRE_2FA,
        false,
    )?)
    .bind(recovery_at)
    .bind(recovery_source)
    .bind(recovery_notice)
    .execute(&mut *tx)
    .await?;

    // Email et nom chiffrés, avec leurs empreintes pour la connexion et l'unicité
    sqlx::query(
        "INSERT INTO users (id, organization_id, email, password_hash, role, username,
                            email_hash, username_hash, totp_enabled, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(user_id)
    .bind(org_id)
    .bind(fields::seal(
        &org_key,
        user_id,
        &fields::USER_EMAIL,
        &email,
    )?)
    .bind(password_hash)
    .bind(fields::seal(
        &org_key,
        user_id,
        &fields::USER_ROLE,
        "owner",
    )?)
    .bind(fields::seal(
        &org_key,
        user_id,
        &fields::USER_USERNAME,
        &username,
    )?)
    .bind(fields::index(&org_key, fields::INDEX_EMAIL, &email))
    .bind(fields::index(&org_key, fields::INDEX_USERNAME, &username))
    .bind(fields::seal_bool(
        &org_key,
        user_id,
        &fields::USER_TOTP_ENABLED,
        false,
    )?)
    .bind(fields::seal(
        &org_key,
        user_id,
        &fields::USER_CREATED_AT,
        &fields::now_text(),
    )?)
    .execute(&mut *tx)
    .await?;

    // Une seule requête concurrente peut passer `completed` de FALSE à TRUE (en une seule requête SQL)
    let claimed = sqlx::query(
        "UPDATE setup_state SET completed = TRUE
         WHERE id = 1 AND completed = FALSE",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Err(AppError::Conflict("Setup déjà effectué".into()));
    }

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "recovery_key": recovery_key.secret_display.as_str() })),
    ))
}
