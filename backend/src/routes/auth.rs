use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::net::SocketAddr;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    audit,
    error::AppError,
    fields, keys, password,
    ratelimit::{ban_error, client_key},
    routes::totp::create_pending_token,
    session::{cookie_headers, extract_session_token, hash_token, random_token, AuthSession},
    state::AppState,
    validation,
};

/// Avant le setup du premier lancement, il n'y a pas encore de compte : on va sur /setup.
pub async fn login_page(State(state): State<AppState>) -> Response {
    if !crate::routes::app::setup_done(&state).await {
        return Redirect::to("/setup").into_response();
    }
    crate::routes::app::html_page("login.html", false).await
}

#[derive(Deserialize)]
pub struct LoginPayload {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: String,
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Result<Response, AppError> {
    let email = payload.email.trim().to_lowercase();
    let ip_key = client_key(&headers, peer, state.config.trust_proxy);

    // Vérifie les limites de tentatives avant tout accès à la base
    let banned = state
        .login_ip_limiter
        .check(&ip_key)
        .and(state.login_email_limiter.check(&email));
    if let Err(remaining) = banned {
        return Err(ban_error(remaining));
    }

    let row = match find_user_by_email(&state, &email).await? {
        Some(id) => {
            sqlx::query(
                "SELECT id, organization_id, password_hash, role, totp_enabled
                 FROM users WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&state.db)
            .await?
        }
        None => None,
    };

    let (found, user_id, org_id, db_hash) = match &row {
        Some(r) => (
            true,
            r.get::<Uuid, _>("id"),
            r.get::<Uuid, _>("organization_id"),
            Some(r.get::<String, _>("password_hash")),
        ),
        None => (false, Uuid::nil(), Uuid::nil(), None),
    };

    // Utilisateur inconnu : vérifié contre un faux hash, pour que la durée ne révèle pas les comptes
    let password_ok = password::verify(&state, payload.password.clone(), db_hash).await?;

    if !found || !password_ok {
        state.login_ip_limiter.record_failure(&ip_key);
        state.login_email_limiter.record_failure(&email);
        // Compte existant : l'échec va dans le journal de son organisation (en arrière-plan,
        // pour que le temps de réponse soit le même qu'avec un email inconnu)
        if found {
            audit::log_in_background(&state, org_id, user_id, "auth.login_failed");
        } else {
            audit::log_unknown_login(&state);
        }
        return Err(AppError::Unauthorized(
            "Email ou mot de passe incorrect".into(),
        ));
    }

    // En cas de succès, on remet à zéro le compteur de l'email. Celui de l'IP est gardé exprès :
    // sinon un attaquant qui a un compte valide pourrait le remettre à zéro quand il veut.
    state.login_email_limiter.clear_failures(&email);

    // Rôle et état de la 2FA chiffrés : lus seulement une fois le mot de passe vérifié
    let row = row.ok_or_else(|| AppError::Internal("Compte introuvable".into()))?;
    let key = keys::org_key(&state, org_id).await?;
    let role = fields::open_role(
        &key,
        user_id,
        &fields::USER_ROLE,
        &row.get::<String, _>("role"),
    )?;
    let totp_enabled = fields::open_bool(
        &key,
        user_id,
        &fields::USER_TOTP_ENABLED,
        &row.get::<String, _>("totp_enabled"),
    )?;

    // Si la 2FA est active : renvoie un jeton en attente de courte durée au lieu d'une session
    if totp_enabled {
        let pending_token = create_pending_token(&state, user_id);
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({ "requires_2fa": true, "pending_token": pending_token })),
        )
            .into_response());
    }

    create_session(&state, user_id, org_id, role, "auth.login").await
}

pub async fn logout(State(state): State<AppState>, req_headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = extract_session_token(&req_headers) {
        let token_hash = hash_token(&token);

        // Lit les infos de l'utilisateur pour le journal d'audit avant la suppression
        if let Ok(Some(row)) = sqlx::query(
            "SELECT s.user_id, u.organization_id
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1",
        )
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await
        {
            let user_id: Uuid = row.get("user_id");
            let org_id: Uuid = row.get("organization_id");
            let _ = sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
                .bind(&token_hash)
                .execute(&state.db)
                .await;
            audit::log(&state, org_id, Some(user_id), "auth.logout", None, None).await;
        } else {
            let _ = sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
                .bind(&token_hash)
                .execute(&state.db)
                .await;
        }
    }

    let headers = cookie_headers(state.config.secure_cookies, "", 0);
    (StatusCode::NO_CONTENT, headers)
}

pub async fn me(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AppError> {
    let totp_enabled = fields::totp_enabled(&state, session.org_id, session.user_id).await?;

    Ok(Json(json!({
        "email": session.email,
        "username": session.username,
        "role": session.role,
        "totp_enabled": totp_enabled,
        "needs_2fa": session.needs_2fa,
    })))
}

#[derive(Deserialize)]
pub struct PasswordChangePayload {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<PasswordChangePayload>,
) -> Result<StatusCode, AppError> {
    validation::password(&payload.new_password)?;
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;

    let row = sqlx::query("SELECT password_hash FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;

    let current_hash: String = row.get("password_hash");

    if !password::verify(&state, payload.current_password.clone(), Some(current_hash)).await? {
        state.reauth_limiter.record_failure(&limit_key);
        return Err(AppError::Unauthorized(
            "Mot de passe actuel incorrect".into(),
        ));
    }

    let new_hash = password::hash(&state, payload.new_password.clone()).await?;

    let mut tx = state.db.begin().await?;

    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&new_hash)
        .bind(session.user_id)
        .execute(&mut *tx)
        .await?;

    // Supprime toutes les sessions (reconnexion obligatoire sur tous les appareils)
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(session.user_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "auth.password_change",
        None,
        None,
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Création de session commune à la connexion et à la vérification 2FA.
pub async fn create_session(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    role: String,
    audit_action: &str,
) -> Result<Response, AppError> {
    let token = random_token();
    let token_hash = hash_token(&token);

    let hours = crate::routes::organization::session_hours(state, org_id).await?;
    let expires_at = OffsetDateTime::now_utc() + time::Duration::hours(hours);

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&token_hash)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    audit::log(state, org_id, Some(user_id), audit_action, None, None).await;

    let headers = cookie_headers(state.config.secure_cookies, &token, hours * 3600);

    Ok((
        StatusCode::OK,
        headers,
        Json(LoginResponse {
            user_id,
            org_id,
            role,
        }),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct UsernamePayload {
    pub username: String,
}

/// Compte qui a cet email (déjà normalisé), toutes organisations confondues. L'email est
/// chiffré : on cherche son empreinte dans chaque organisation (une seule en pratique).
pub async fn find_user_by_email(state: &AppState, email: &str) -> Result<Option<Uuid>, AppError> {
    let orgs: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM organizations")
        .fetch_all(&state.db)
        .await?;
    for org_id in orgs {
        let key = keys::org_key(state, org_id).await?;
        let found: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE organization_id = $1 AND email_hash = $2",
        )
        .bind(org_id)
        .bind(fields::index(&key, fields::INDEX_EMAIL, email))
        .fetch_optional(&state.db)
        .await?;
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

pub async fn update_username(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<UsernamePayload>,
) -> Result<StatusCode, AppError> {
    let username = validation::username(&payload.username)?;

    let key = keys::org_key(&state, session.org_id).await?;
    let username_hash = fields::index(&key, fields::INDEX_USERNAME, &username);
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users
                       WHERE organization_id = $1 AND username_hash = $2 AND id != $3)",
    )
    .bind(session.org_id)
    .bind(&username_hash)
    .bind(session.user_id)
    .fetch_one(&state.db)
    .await?;

    if exists {
        return Err(AppError::Conflict(
            "Ce nom d'utilisateur est déjà pris".into(),
        ));
    }

    sqlx::query("UPDATE users SET username = $1, username_hash = $2 WHERE id = $3")
        .bind(fields::seal(
            &key,
            session.user_id,
            &fields::USER_USERNAME,
            &username,
        )?)
        .bind(&username_hash)
        .bind(session.user_id)
        .execute(&state.db)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}
