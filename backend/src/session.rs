use axum::{
    extract::{FromRef, FromRequestParts, OriginalUri},
    http::{
        header::{COOKIE, SET_COOKIE},
        request::Parts,
        HeaderMap, HeaderValue,
    },
};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::{error::AppError, fields, state::AppState};

pub struct AuthSession {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub email: String,
    pub role: String,
    pub username: Option<String>,
    /// La 2FA est obligatoire dans l'organisation et cette personne ne l'a pas encore activée
    pub needs_2fa: bool,
}

/// Seules routes ouvertes à une personne qui doit encore activer sa 2FA : de quoi
/// afficher Mon profil et activer la 2FA. Tout le reste est refusé.
const ALLOWED_WITHOUT_2FA: &[&str] = &[
    "/api/auth/me",
    "/api/auth/2fa/setup",
    "/api/auth/2fa/confirm",
];

/// Refuse une requête quand la 2FA obligatoire n'est pas encore activée.
fn check_2fa(needs_2fa: bool, path: &str) -> Result<(), AppError> {
    if needs_2fa && !ALLOWED_WITHOUT_2FA.contains(&path) {
        return Err(AppError::Forbidden(
            "La 2FA est obligatoire dans ton organisation : active-la dans Mon profil.".into(),
        ));
    }
    Ok(())
}

impl<S> FromRequestParts<S> for AuthSession
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);

        let token = extract_session_token(&parts.headers)
            .ok_or_else(|| AppError::Unauthorized("Non authentifié".into()))?;

        let token_hash = hash_token(&token);

        let row = sqlx::query(
            "SELECT s.user_id, u.organization_id, u.email, u.role, u.username, u.totp_enabled,
                    o.require_2fa
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             JOIN organizations o ON o.id = u.organization_id
             WHERE s.token_hash = $1
               AND s.expires_at > now()",
        )
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Session invalide ou expirée".into()))?;

        // Valeurs chiffrées : la clé de l'organisation est en cache après le premier usage
        let user_id: Uuid = row.get("user_id");
        let org_id: Uuid = row.get("organization_id");
        let key = crate::keys::org_key(&state, org_id).await?;
        let needs_2fa = fields::open_bool(
            &key,
            org_id,
            &fields::ORG_REQUIRE_2FA,
            &row.get::<String, _>("require_2fa"),
        )? && !fields::open_bool(
            &key,
            user_id,
            &fields::USER_TOTP_ENABLED,
            &row.get::<String, _>("totp_enabled"),
        )?;

        // Chemin complet (/api/...) : dans un routeur imbriqué, parts.uri a perdu son préfixe
        let path = parts
            .extensions
            .get::<OriginalUri>()
            .map(|uri| uri.path().to_owned())
            .unwrap_or_else(|| parts.uri.path().to_owned());
        check_2fa(needs_2fa, &path)?;

        let email = fields::open(
            &key,
            user_id,
            &fields::USER_EMAIL,
            &row.get::<String, _>("email"),
        )?;
        let username = fields::open_opt(
            &key,
            user_id,
            &fields::USER_USERNAME,
            row.get::<Option<String>, _>("username").as_deref(),
        )?;
        let role = fields::open_role(
            &key,
            user_id,
            &fields::USER_ROLE,
            &row.get::<String, _>("role"),
        )?;

        Ok(AuthSession {
            user_id,
            org_id,
            email,
            role,
            username,
            needs_2fa,
        })
    }
}

/// En-tête Set-Cookie du cookie de session (`max_age_secs = 0` avec un jeton vide l'efface).
pub fn cookie_headers(secure_cookies: bool, token: &str, max_age_secs: i64) -> HeaderMap {
    let secure = if secure_cookies { "; Secure" } else { "" };
    let cookie = format!(
        "session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{secure}"
    );
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        headers.insert(SET_COOKIE, value);
    }
    headers
}

/// 256 bits aléatoires en hex : jetons de session, d'invitation et de 2FA en attente, nonces CSP.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    crate::keys::fill_random(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn extract_session_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
    cookie_header.split(';').find_map(|kv| {
        let kv = kv.trim();
        kv.strip_prefix("session=").map(|v| v.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les jetons de session et d'invitation sont enregistrés hachés : le format ne doit jamais
    /// changer, sinon aucune session enregistrée ne correspondrait plus.
    #[test]
    fn required_2fa_blocks_everything_but_its_activation() {
        assert!(check_2fa(false, "/api/users").is_ok());
        assert!(check_2fa(true, "/api/auth/2fa/setup").is_ok());
        assert!(check_2fa(true, "/api/auth/2fa/confirm").is_ok());
        assert!(check_2fa(true, "/api/auth/me").is_ok());
        for path in [
            "/api/users",
            "/api/auth/2fa/disable",
            "/api/organization",
            "/api/auth/me/",
            "",
        ] {
            assert!(check_2fa(true, path).is_err(), "{path}");
        }
    }

    #[test]
    fn token_hash_format_is_stable() {
        assert_eq!(
            hash_token("jeton-de-reference"),
            "3305060dbfb3563498019ac63b51fded4a96ed71bc01853861d6b8d1da5788b2"
        );
    }
}
