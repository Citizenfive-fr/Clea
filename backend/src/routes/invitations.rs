use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    audit,
    error::AppError,
    fields, keys, password,
    session::{hash_token, random_token, AuthSession},
    state::AppState,
    validation,
};

#[derive(Deserialize)]
pub struct CheckQuery {
    pub token: String,
}

pub async fn check(
    State(state): State<AppState>,
    Query(q): Query<CheckQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let token_hash = hash_token(&q.token);
    let org = sqlx::query(
        "SELECT o.id, o.audit_retention_months FROM invitations i
         JOIN organizations o ON o.id = i.organization_id
         WHERE i.token_hash = $1 AND i.expires_at > now()",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::BadRequest("Invitation invalide ou expirée".into()))?;

    // Durée de conservation du journal d'audit, pour l'information affichée avant de créer
    // le compte
    let org_id: Uuid = org.get("id");
    let months = crate::audit::retention_months(
        &keys::org_key(&state, org_id).await?,
        org_id,
        org.get::<Option<String>, _>("audit_retention_months")
            .as_deref(),
    )?;
    Ok(Json(
        serde_json::json!({ "audit_retention_months": months }),
    ))
}

#[derive(Deserialize)]
pub struct InvitePayload {
    pub email: String,
    pub role: String,
    pub username: String,
}

#[derive(Serialize)]
pub struct InviteResponse {
    pub token: String,
    /// Durée de validité du lien, en heures (réglage de l'organisation)
    pub hours: i64,
}

pub async fn create(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<InvitePayload>,
) -> Result<Json<InviteResponse>, AppError> {
    if session.role == "member" {
        return Err(AppError::Forbidden("Accès refusé".into()));
    }
    if !["admin", "member"].contains(&payload.role.as_str()) {
        return Err(AppError::BadRequest("Rôle invalide".into()));
    }
    // Moindre privilège : seul le propriétaire peut créer des admins
    if payload.role == "admin" && session.role != "owner" {
        return Err(AppError::Forbidden(
            "Seul le propriétaire peut inviter un admin".into(),
        ));
    }
    let email = validation::email(&payload.email)?;
    let username = validation::username(&payload.username)?;
    // Nom et email chiffrés : l'unicité se vérifie sur leurs empreintes
    let key = keys::org_key(&state, session.org_id).await?;
    let username_taken: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE organization_id = $1 AND username_hash = $2)",
    )
    .bind(session.org_id)
    .bind(fields::index(&key, fields::INDEX_USERNAME, &username))
    .fetch_one(&state.db)
    .await?;
    if username_taken {
        return Err(AppError::Conflict(
            "Ce nom d'utilisateur est déjà pris".into(),
        ));
    }

    // Vérifie que l'utilisateur n'existe pas déjà (dans toute organisation : l'email sert d'identifiant)
    if crate::routes::auth::find_user_by_email(&state, &email)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict("Cet email est déjà utilisé".into()));
    }

    // Une invitation encore valable existe déjà pour cet email : on n'en crée pas une
    // deuxième (l'email est chiffré, on compare son empreinte)
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM invitations
                       WHERE organization_id = $1 AND email_hash = $2 AND expires_at > now())",
    )
    .bind(session.org_id)
    .bind(fields::index(&key, fields::INDEX_EMAIL, &email))
    .fetch_one(&state.db)
    .await?;
    if pending {
        return Err(AppError::Conflict(
            "Une invitation est déjà en cours pour cet email".into(),
        ));
    }

    let token = random_token();
    let token_hash = hash_token(&token);

    let hours = crate::routes::organization::invitation_hours(&state, session.org_id).await?;
    let expires_at = OffsetDateTime::now_utc() + time::Duration::hours(hours);

    let invitation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO invitations (id, organization_id, invited_by, email, role, token_hash, expires_at,
                                  username, email_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(invitation_id)
    .bind(session.org_id)
    .bind(session.user_id)
    .bind(fields::seal(&key, invitation_id, &fields::INVITATION_EMAIL, &email)?)
    .bind(fields::seal(&key, invitation_id, &fields::INVITATION_ROLE, &payload.role)?)
    .bind(&token_hash)
    .bind(expires_at)
    .bind(fields::seal(&key, invitation_id, &fields::INVITATION_USERNAME, &username)?)
    .bind(fields::index(&key, fields::INDEX_EMAIL, &email))
    .execute(&state.db)
    .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "invitation.create",
        Some("invitation"),
        None,
    )
    .await;

    Ok(Json(InviteResponse { token, hours }))
}

#[derive(Deserialize)]
pub struct AcceptPayload {
    pub token: String,
    pub password: String,
}

pub async fn accept(
    State(state): State<AppState>,
    Json(payload): Json<AcceptPayload>,
) -> Result<StatusCode, AppError> {
    validation::password(&payload.password)?;

    let token_hash = hash_token(&payload.token);

    let row = sqlx::query(
        "SELECT id, organization_id, email, role, username FROM invitations
         WHERE token_hash = $1
           AND expires_at > now()",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::BadRequest("Invitation invalide ou expirée".into()))?;

    let inv_id: Uuid = row.get("id");
    let org_id: Uuid = row.get("organization_id");
    // Déchiffrés avec l'aad de l'invitation, rechiffrés avec celle du nouveau compte
    let key = keys::org_key(&state, org_id).await?;
    let email = fields::open(
        &key,
        inv_id,
        &fields::INVITATION_EMAIL,
        &row.get::<String, _>("email"),
    )?;
    let username = fields::open_opt(
        &key,
        inv_id,
        &fields::INVITATION_USERNAME,
        row.get::<Option<String>, _>("username").as_deref(),
    )?;
    let role = fields::open_role(
        &key,
        inv_id,
        &fields::INVITATION_ROLE,
        &row.get::<String, _>("role"),
    )?;
    // Un rôle d'invitation ne peut être que admin ou member
    if role == "owner" {
        return Err(AppError::BadRequest(
            "Invitation invalide ou expirée".into(),
        ));
    }
    let user_id = Uuid::new_v4();

    let password_hash = password::hash(&state, payload.password.clone()).await?;

    let mut tx = state.db.begin().await?;

    sqlx::query(
        "INSERT INTO users (id, organization_id, email, password_hash, role, username,
                            email_hash, username_hash, totp_enabled, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(user_id)
    .bind(org_id)
    .bind(fields::seal(&key, user_id, &fields::USER_EMAIL, &email)?)
    .bind(&password_hash)
    .bind(fields::seal(&key, user_id, &fields::USER_ROLE, &role)?)
    .bind(
        username
            .as_deref()
            .map(|u| fields::seal(&key, user_id, &fields::USER_USERNAME, u))
            .transpose()?,
    )
    .bind(fields::index(&key, fields::INDEX_EMAIL, &email))
    .bind(
        username
            .as_deref()
            .map(|u| fields::index(&key, fields::INDEX_USERNAME, u)),
    )
    .bind(fields::seal_bool(
        &key,
        user_id,
        &fields::USER_TOTP_ENABLED,
        false,
    )?)
    .bind(fields::seal(
        &key,
        user_id,
        &fields::USER_CREATED_AT,
        &fields::now_text(),
    )?)
    .execute(&mut *tx)
    .await?;

    // Invitation utilisée : supprimée, rien n'est gardé d'elle
    sqlx::query("DELETE FROM invitations WHERE id = $1")
        .bind(inv_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    audit::log(
        &state,
        org_id,
        Some(user_id),
        "invitation.accept",
        Some("user"),
        None,
    )
    .await;

    Ok(StatusCode::CREATED)
}
