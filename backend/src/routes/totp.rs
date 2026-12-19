use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use hkdf::Hkdf;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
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
/// Crée un secret 2FA, l'enregistre (pas encore activé), renvoie le QR code et le secret à la page.
pub async fn setup(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    // Secret de longue durée, tiré de l'aléa du système. 32 octets, la taille d'un SHA-256
    // (la RFC 6238 prend des clés aussi longues que le hachage pour HMAC-SHA256)
    let mut raw = [0u8; 32];
    keys::fill_random(&mut raw);

    let secret_b32 = encode_secret(&raw);
    let url = otpauth_url(&secret_b32, &session.email);
    let qr = qr_svg(&url)?;

    // Chiffré avec la clé de l'organisation, lié à l'utilisateur
    let key = keys::org_key(&state, session.org_id).await?;
    let stored_secret = key.encrypt(session.user_id.as_bytes(), &secret_b32)?;

    // Ne jamais remplacer le secret d'un compte dont la 2FA est déjà active : il faut d'abord
    // la désactiver (ce qui demande le mot de passe).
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
/// Vérifie un code 2FA et active la 2FA de l'utilisateur.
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

    let step = matching_step(&secret_b32, &payload.code)?
        .ok_or_else(|| AppError::Unauthorized("Code incorrect".into()))?;

    // Garde le pas pour que ce code ne puisse pas resservir à la prochaine connexion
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
/// Demande le mot de passe actuel. Efface le secret et désactive la 2FA.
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
/// Deuxième étape de la connexion : vérifie le code avec le jeton en attente, puis crée la session.
pub async fn verify(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req_headers: HeaderMap,
    Json(payload): Json<VerifyPayload>,
) -> Result<Response, AppError> {
    // Même limiteur par IP que la connexion : les codes faux comptent pour le ban de l'IP
    let ip_key = client_key(&req_headers, peer, state.config.trust_proxy);
    state.login_ip_limiter.check(&ip_key).map_err(ban_error)?;

    let token_hash = hash_token(&payload.pending_token);

    let user_id = {
        let mut pending = state.pending_2fa.lock().unwrap_or_else(|p| p.into_inner());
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
        "SELECT organization_id, role, totp_secret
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
    let secret_b32: Option<String> = row.try_get("totp_secret").ok().flatten();
    let secret_b32 = secret_b32.ok_or_else(|| AppError::Internal("2FA secret manquant".into()))?;
    let secret_b32 = key.decrypt(user_id.as_bytes(), &secret_b32)?;

    // Ban par utilisateur : vaut pour toutes les connexions et tous les jetons, et s'allonge à chaque récidive
    let user_key = user_id.to_string();
    state
        .totp_user_limiter
        .check(&user_key)
        .map_err(ban_error)?;

    let Some(step) = matching_step(&secret_b32, &payload.code)? else {
        state.totp_user_limiter.record_failure(&user_key);
        state.login_ip_limiter.record_failure(&ip_key);
        crate::audit::log_in_background(&state, org_id, user_id, "auth.2fa_failed");
        return Err(AppError::Unauthorized("Code 2FA incorrect".into()));
    };

    // Anti-rejeu en une seule requête : seul un pas plus récent que le dernier utilisé est accepté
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

    // Le jeton en attente ne sert qu'une fois
    state
        .pending_2fa
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&token_hash);
    state.totp_user_limiter.clear_failures(&user_key);

    create_session(&state, user_id, org_id, role, "auth.login_2fa").await
}

/// Garde un jeton 2FA en attente en mémoire. Renvoie le jeton en clair, à envoyer au client.
pub fn create_pending_token(state: &AppState, user_id: Uuid) -> String {
    let token = random_token();
    let token_hash = hash_token(&token);
    state
        .pending_2fa
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(token_hash, (user_id, Instant::now(), 0u8));
    token
}

/// Renvoie le pas (tranche de 30 s) qui correspond au code, avec une tolérance de ±1 pas pour
/// les horloges décalées. Le pas est renvoyé pour refuser un code déjà utilisé.
fn matching_step(secret_b32: &str, code: &str) -> Result<Option<i64>, AppError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }

    let secret = decode_secret(secret_b32)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .as_secs() as i64;
    let current_step = now / 30;

    // Teste tous les pas (sans sortir avant) : la durée ne dépend pas du résultat
    let mut found = None;
    for step in (current_step - 1)..=(current_step + 1) {
        let expected = totp_code(&secret, step as u64);
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    Ok(found)
}

// Réglages de la 2FA, les mêmes partout : HMAC-SHA256, 6 chiffres, pas de 30 secondes.
// SHA-256 et pas SHA-1 : le guide de l'ANSSI (ANSSI-PG-083 v3.00, RègleMAC.1) refuse un MAC
// construit sur SHA-1. Les changer casserait tous les comptes qui ont activé la 2FA.
const TOTP_ISSUER: &str = "Cléa";

/// Alphabet base32 de la RFC 4648, celui des applications d'authentification.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Code à 6 chiffres pour un pas de 30 secondes (RFC 6238, calcul de la RFC 4226).
fn totp_code(secret: &[u8], step: u64) -> String {
    // L'étape « extract » de HKDF est exactement HMAC-SHA256(clé = sel, message), comme dans
    // `fields::index`. Ici la clé est le secret et le message le numéro du pas.
    let (mac, _) = Hkdf::<Sha256>::extract(Some(secret), &step.to_be_bytes());
    // Troncature de la RFC 4226 : 4 octets lus à une position donnée par le dernier octet
    let offset = usize::from(mac[31] & 0x0f);
    let number = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    format!("{:06}", number % 1_000_000)
}

/// Secret en base32 (sans `=`) : ce qui est enregistré (chiffré) et montré à l'utilisateur.
fn encode_secret(raw: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in raw {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn decode_secret(secret_b32: &str) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in secret_b32.trim_end_matches('=').bytes() {
        let value = BASE32
            .iter()
            .position(|&a| a == c.to_ascii_uppercase())
            .ok_or_else(|| AppError::Internal("Secret 2FA illisible".into()))?;
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

/// Lien `otpauth://` lu par les applications d'authentification (mis dans le QR code).
fn otpauth_url(secret_b32: &str, email: &str) -> String {
    let issuer = percent_encode(TOTP_ISSUER);
    format!(
        "otpauth://totp/{issuer}:{}?secret={secret_b32}&algorithm=SHA256&issuer={issuer}",
        percent_encode(email)
    )
}

/// Encode tout sauf les caractères sûrs dans une URL (lettres, chiffres, `-._~`).
fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// QR code du lien `otpauth://`, en SVG (noir sur fond blanc, marge de 4 modules).
fn qr_svg(text: &str) -> Result<String, AppError> {
    use std::fmt::Write;
    let qr = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium)
        .map_err(|e| AppError::Internal(format!("QR code : {e:?}")))?;
    const BORDER: i32 = 4;
    let size = qr.size() + 2 * BORDER;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                let _ = write!(path, "M{},{}h1v1h-1z", x + BORDER, y + BORDER);
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" \
         shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#fff\"/>\
         <path d=\"{path}\" fill=\"#000\"/></svg>"
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codes des vecteurs de test SHA-256 de la RFC 6238 (annexe B, 6 derniers chiffres) : le
    /// code doit garder le même encodage du secret, les mêmes codes et le même lien otpauth,
    /// sinon toutes les applications d'authentification déjà configurées cessent de marcher.
    #[test]
    fn codes_and_link_stay_compatible_with_enrolled_apps() {
        let raw = b"12345678901234567890123456789012".to_vec();
        let b32 = encode_secret(&raw);
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA");
        assert_eq!(decode_secret(&b32).unwrap(), raw);

        // Heures de la RFC (59 s, etc.) divisées par le pas de 30 s
        assert_eq!(totp_code(&raw, 59 / 30), "119246");
        assert_eq!(totp_code(&raw, 1_111_111_109 / 30), "084774");
        assert_eq!(totp_code(&raw, 2_000_000_000 / 30), "698825");
        let url = otpauth_url(&b32, "owner@test.local");
        assert_eq!(
            url,
            "otpauth://totp/Cl%C3%A9a:owner%40test.local?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&issuer=Cl%C3%A9a"
        );
        let svg = qr_svg(&url).unwrap();
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
    }

    /// Base32 : vecteurs de la RFC 4648 (sans `=`), aller-retour, minuscules et `=` acceptés,
    /// caractère inconnu refusé.
    #[test]
    fn base32_follows_rfc_4648() {
        for (raw, b32) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(encode_secret(raw.as_bytes()), b32);
            assert_eq!(decode_secret(b32).unwrap(), raw.as_bytes());
        }
        assert_eq!(decode_secret("mzxw6ytboi======").unwrap(), b"foobar");
        assert!(decode_secret("MZXW1").is_err());
    }
}
