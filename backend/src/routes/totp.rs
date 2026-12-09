use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::net::SocketAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::{
    audit,
    error::AppError,
    keys, password,
    ratelimit::{ban_error, client_key},
    routes::auth::create_session,
    session::{hash_token, random_token, AuthSession},
    state::AppState,
};

/// POST /api/auth/2fa/setup
/// Generates a TOTP secret, saves it (not yet enabled), returns QR + secret for the UI.
pub async fn setup(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    // Long-term secret: taken from the OS random source. 32 bytes, the output size of
    // SHA-256 (RFC 6238 uses keys as long as the hash for HMAC-SHA256)
    let mut raw = [0u8; 32];
    keys::fill_random(&mut raw);

    let secret_b32 = encode_secret(&raw)?;
    let totp = new_totp(raw.to_vec(), &session.email)?;

    let url = totp
        .to_url()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let qr = totp
        .to_qr_base64()
        .map_err(|e| AppError::Internal(e.to_string()))?;

    // Encrypted with the organization key, bound to the user
    let key = keys::org_key(&state, session.org_id).await?;
    let stored_secret = key.encrypt(session.user_id.as_bytes(), &secret_b32)?;

    // Never replace the secret of an account whose 2FA is already active:
    // the user must disable it first (which requires the password).
    // L'état est chiffré : on le lit, puis la mise à jour ne passe que s'il n'a pas changé
    // entre-temps (même valeur chiffrée en base).
    let enabled_stored: String = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;
    let enabled = crate::fields::open_bool(
        &key,
        session.user_id,
        &crate::fields::USER_TOTP_ENABLED,
        &enabled_stored,
    )?;
    let updated = if enabled {
        0
    } else {
        sqlx::query(
            "UPDATE users SET totp_secret = $1, totp_last_step = NULL
             WHERE id = $2 AND totp_enabled = $3",
        )
        .bind(&stored_secret)
        .bind(session.user_id)
        .bind(&enabled_stored)
        .execute(&state.db)
        .await?
        .rows_affected()
    };
    if updated == 0 {
        return Err(AppError::Conflict(
            "Le 2FA est déjà activé. Désactive-le d'abord avec ton mot de passe.".into(),
        ));
    }

    Ok(Json(json!({ "secret": secret_b32, "qr": qr, "url": url })))
}

#[derive(Deserialize)]
pub struct ConfirmPayload {
    pub code: String,
}

/// POST /api/auth/2fa/confirm
/// Verifies a TOTP code and activates 2FA for the user.
pub async fn confirm(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<ConfirmPayload>,
) -> Result<StatusCode, AppError> {
    let row = sqlx::query("SELECT totp_secret FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;

    let secret_b32: Option<String> = row.try_get("totp_secret").ok().flatten();
    let secret_b32 = secret_b32.ok_or_else(|| AppError::BadRequest("2FA non initialisé".into()))?;
    let secret_b32 = keys::org_key(&state, session.org_id)
        .await?
        .decrypt(session.user_id.as_bytes(), &secret_b32)?;

    let step = matching_step(&secret_b32, &session.email, &payload.code)?
        .ok_or_else(|| AppError::Unauthorized("Code incorrect".into()))?;

    // Store the step so this same code cannot be reused at the next login
    let enabled = crate::fields::seal_bool(
        &keys::org_key(&state, session.org_id).await?,
        session.user_id,
        &crate::fields::USER_TOTP_ENABLED,
        true,
    )?;
    sqlx::query("UPDATE users SET totp_enabled = $3, totp_last_step = $2 WHERE id = $1")
        .bind(session.user_id)
        .bind(step)
        .bind(enabled)
        .execute(&state.db)
        .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "auth.2fa_enabled",
        None,
        None,
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DisablePayload {
    pub password: String,
}

/// POST /api/auth/2fa/disable
/// Requires current password. Clears secret and disables 2FA.
pub async fn disable(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<DisablePayload>,
) -> Result<StatusCode, AppError> {
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;

    if crate::fields::require_2fa(&state, session.org_id).await? {
        return Err(AppError::BadRequest(
            "La 2FA est obligatoire dans ton organisation : tu ne peux pas la désactiver.".into(),
        ));
    }

    let row = sqlx::query("SELECT password_hash FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;

    let hash: String = row.get("password_hash");
    if !password::verify(&state, payload.password.clone(), Some(hash)).await? {
        state.reauth_limiter.record_failure(&limit_key);
        return Err(AppError::Unauthorized("Mot de passe incorrect".into()));
    }

    let disabled = crate::fields::seal_bool(
        &keys::org_key(&state, session.org_id).await?,
        session.user_id,
        &crate::fields::USER_TOTP_ENABLED,
        false,
    )?;
    sqlx::query(
        "UPDATE users SET totp_enabled = $2, totp_secret = NULL, totp_last_step = NULL
         WHERE id = $1",
    )
    .bind(session.user_id)
    .bind(disabled)
    .execute(&state.db)
    .await?;

    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "auth.2fa_disabled",
        None,
        None,
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct VerifyPayload {
    pub pending_token: String,
    pub code: String,
}

/// POST /api/auth/2fa/verify
/// Second step of login: validates TOTP code against a pending token, then creates a session.
pub async fn verify(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req_headers: HeaderMap,
    Json(payload): Json<VerifyPayload>,
) -> Result<Response, AppError> {
    // Same IP limiter as the login: failed codes here count towards the IP ban
    let ip_key = client_key(&req_headers, peer, state.config.trust_proxy);
    state.login_ip_limiter.check(&ip_key).map_err(ban_error)?;

    let token_hash = hash_token(&payload.pending_token);

    let user_id = {
        let mut pending = state.pending_2fa.lock().unwrap();
        match pending.get_mut(&token_hash) {
            None => {
                drop(pending);
                state.login_ip_limiter.record_failure(&ip_key);
                return Err(AppError::Unauthorized("Token expiré ou invalide".into()));
            }
            Some((_, created, _)) if created.elapsed() >= std::time::Duration::from_secs(300) => {
                pending.remove(&token_hash);
                return Err(AppError::Unauthorized("Token expiré".into()));
            }
            Some((_, _, attempts)) if *attempts >= 5 => {
                pending.remove(&token_hash);
                return Err(AppError::TooManyRequests("Trop de tentatives.".into()));
            }
            Some((uid, _, attempts)) => {
                *attempts += 1;
                *uid
            }
        }
    };

    let row = sqlx::query(
        "SELECT email, organization_id, role, totp_secret
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Unauthorized("Utilisateur introuvable".into()))?;

    let org_id: Uuid = row.get("organization_id");
    let key = keys::org_key(&state, org_id).await?;
    let role = crate::fields::open_role(
        &key,
        user_id,
        &crate::fields::USER_ROLE,
        &row.get::<String, _>("role"),
    )?;
    let email = crate::fields::open(
        &key,
        user_id,
        &crate::fields::USER_EMAIL,
        &row.get::<String, _>("email"),
    )?;
    let secret_b32: Option<String> = row.try_get("totp_secret").ok().flatten();
    let secret_b32 = secret_b32.ok_or_else(|| AppError::Internal("2FA secret manquant".into()))?;
    let secret_b32 = key.decrypt(user_id.as_bytes(), &secret_b32)?;

    // Per-user ban: applies across logins and pending tokens, and grows on repeat
    let user_key = user_id.to_string();
    state
        .totp_user_limiter
        .check(&user_key)
        .map_err(ban_error)?;

    let Some(step) = matching_step(&secret_b32, &email, &payload.code)? else {
        state.totp_user_limiter.record_failure(&user_key);
        state.login_ip_limiter.record_failure(&ip_key);
        crate::audit::log_in_background(&state, org_id, user_id, "auth.2fa_failed");
        return Err(AppError::Unauthorized("Code 2FA incorrect".into()));
    };

    // Atomic anti-replay: only accept a step newer than the last one used
    let accepted = sqlx::query(
        "UPDATE users SET totp_last_step = $2
         WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(user_id)
    .bind(step)
    .execute(&state.db)
    .await?
    .rows_affected();
    if accepted == 0 {
        crate::audit::log_in_background(&state, org_id, user_id, "auth.2fa_replayed");
        return Err(AppError::Unauthorized("Code 2FA déjà utilisé".into()));
    }

    // Consume the pending token — one-time use
    state.pending_2fa.lock().unwrap().remove(&token_hash);
    state.totp_user_limiter.clear_failures(&user_key);

    create_session(&state, user_id, org_id, role, "auth.login_2fa").await
}

/// Stores a pending 2FA token in memory. Returns the plaintext token to send to the client.
pub fn create_pending_token(state: &AppState, user_id: Uuid) -> String {
    let token = random_token();
    let token_hash = hash_token(&token);
    state
        .pending_2fa
        .lock()
        .unwrap()
        .insert(token_hash, (user_id, Instant::now(), 0u8));
    token
}

/// Returns the time step (30 s units) matching the code, tolerating ±1 step of clock skew.
/// The step is returned so callers can reject replays of an already used code.
fn matching_step(secret_b32: &str, email: &str, code: &str) -> Result<Option<i64>, AppError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }

    let totp = new_totp(decode_secret(secret_b32)?, email)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .as_secs() as i64;
    let current_step = now / 30;

    // Check every candidate (no early exit) to keep timing independent of the match
    let mut found = None;
    for step in (current_step - 1)..=(current_step + 1) {
        let expected = totp.generate((step * 30) as u64).to_string();
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    Ok(found)
}

/// Base32 form of the secret: what is stored (encrypted) and shown to the user.
fn encode_secret(raw: &[u8]) -> Result<String, AppError> {
    Ok(totp_rs::Secret::from(raw).to_base32())
}

fn decode_secret(secret_b32: &str) -> Result<Vec<u8>, AppError> {
    totp_rs::Secret::try_from_base32(secret_b32)
        .map(|s| s.to_vec())
        .map_err(|e| AppError::Internal(e.to_string()))
}

/// The one TOTP setting used everywhere: HMAC-SHA256, 6 digits, 30 s, issuer "Cléa".
/// SHA-256 and not SHA-1: the ANSSI guide (ANSSI-PG-083 v3.00, RègleMAC.1) does not accept
/// a MAC built on SHA-1. Changing these breaks every enrolled account.
fn new_totp(secret: Vec<u8>, email: &str) -> Result<totp_rs::Totp, AppError> {
    // Every setting written out, so a change of library defaults cannot slip in
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA256)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("Cléa"))
        .with_account_name(email)
        .build()
        .map_err(|e| AppError::Internal(e.to_string()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codes from the SHA-256 test vectors of RFC 6238 (appendix B, last 6 digits): a library
    /// update must give the same secret encoding, the same codes and the same otpauth link,
    /// or every enrolled authenticator app stops working.
    #[test]
    fn codes_and_link_stay_compatible_with_enrolled_apps() {
        let raw = b"12345678901234567890123456789012".to_vec();
        let b32 = encode_secret(&raw).unwrap();
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA");
        assert_eq!(decode_secret(&b32).unwrap(), raw);

        let totp = new_totp(raw, "owner@test.local").unwrap();
        assert_eq!(totp.generate(59).to_string(), "119246");
        assert_eq!(totp.generate(1_111_111_109).to_string(), "084774");
        assert_eq!(totp.generate(2_000_000_000).to_string(), "698825");
        assert_eq!(
            totp.to_url().unwrap(),
            "otpauth://totp/Cl%C3%A9a:owner%40test.local?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&issuer=Cl%C3%A9a"
        );
        assert!(totp.to_qr_base64().is_ok());
    }
}
