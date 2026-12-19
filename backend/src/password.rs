//! Seul endroit où les mots de passe sont hachés et vérifiés (Argon2id).
//!
//! Argon2 demande beaucoup de calcul et de mémoire (environ 19 Mio par hachage) : il tourne sur
//! les threads bloquants, et un sémaphore limite le nombre en parallèle (voir `AppState`).

use argon2::{
    password_hash::PasswordHasher, Algorithm, Argon2, Params, PasswordHash, PasswordVerifier,
    Version,
};

use crate::{error::AppError, state::AppState};

// Minimum de l'OWASP pour Argon2id : 19 Mio, 2 itérations, 1 voie
const MEMORY_KIB: u32 = 19456;
const ITERATIONS: u32 = 2;
const LANES: u32 = 1;

fn internal(e: impl ToString) -> AppError {
    AppError::Internal(e.to_string())
}

pub fn hash_sync(password: &str) -> Result<String, AppError> {
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, None).map_err(internal)?;
    // Le sel (16 octets) est tiré par la bibliothèque dans l'aléa du système (getrandom)
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(internal)
}

fn verify_sync(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).ok().is_some_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
}

pub async fn hash(state: &AppState, password: String) -> Result<String, AppError> {
    let _permit = state.hash_permits.acquire().await.map_err(internal)?;
    tokio::task::spawn_blocking(move || hash_sync(&password))
        .await
        .map_err(internal)?
}

/// Vérifie un mot de passe. Avec `hash = None` (utilisateur inconnu), vérifie contre un faux hash
/// pour que la durée de réponse ne révèle pas si le compte existe. Toujours faux dans ce cas.
pub async fn verify(
    state: &AppState,
    password: String,
    hash: Option<String>,
) -> Result<bool, AppError> {
    let known = hash.is_some();
    let hash = hash.unwrap_or_else(|| state.dummy_hash.to_string());
    let _permit = state.hash_permits.acquire().await.map_err(internal)?;
    let ok = tokio::task::spawn_blocking(move || verify_sync(&password, &hash))
        .await
        .map_err(internal)?;
    Ok(ok && known)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hash fait avec argon2 0.5 : une mise à jour de la bibliothèque doit relire les mots de passe existants.
    const HASH_FROM_ARGON2_0_5: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$75PPYKcCH/xGsm8hWm7qSA$+YDFy1pPJtJsWNtevr9O1CC0P3f1ZMwLaj5TBAP6sME";

    #[test]
    fn existing_hashes_still_verify_after_updates() {
        assert!(verify_sync(
            "mot de passe de référence 1",
            HASH_FROM_ARGON2_0_5
        ));
        assert!(!verify_sync("autre mot de passe", HASH_FROM_ARGON2_0_5));
    }

    #[test]
    fn new_hashes_keep_the_same_settings() {
        let hash = hash_sync("un mot de passe").unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
        assert!(verify_sync("un mot de passe", &hash));
    }

    #[test]
    fn hash_then_verify() {
        let h = hash_sync("un mot de passe solide").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_sync("un mot de passe solide", &h));
        assert!(!verify_sync("autre", &h));
        assert!(!verify_sync("x", "not-a-hash"));
    }
}
