use std::{env, ops::RangeInclusive};

/// Durée d'une session, en heures : d'une heure à 7 jours. Même borne dans la base
/// (migration organization_settings) et dans la page Administration.
pub const SESSION_HOURS: RangeInclusive<i64> = 1..=168;
/// Durée d'une invitation, en heures : d'une heure à 14 jours.
pub const INVITATION_HOURS: RangeInclusive<i64> = 1..=336;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    /// Clé maîtresse choisie par l'hébergeur (APP_KEY_FILE ou APP_SECRET_KEY). Jamais enregistrée en base.
    pub master_key: String,
    pub session_duration_hours: i64,
    pub invitation_duration_hours: i64,
    pub secure_cookies: bool,
    /// Lire l'IP du client dans X-Forwarded-For (seulement derrière notre propre reverse proxy)
    pub trust_proxy: bool,
    /// Dossier des sauvegardes chiffrées (BACKUP_DIR). Sans lui, les sauvegardes sont désactivées.
    pub backup_dir: Option<std::path::PathBuf>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let master_key = resolve_master_key(
            env::var("APP_KEY_FILE").ok().as_deref(),
            env::var("APP_SECRET_KEY").ok().as_deref(),
        )?;
        Ok(Self {
            database_url: require("DATABASE_URL")?,
            master_key,
            session_duration_hours: bounded_hours("SESSION_DURATION_HOURS", 24, SESSION_HOURS)?,
            invitation_duration_hours: bounded_hours(
                "INVITATION_DURATION_HOURS",
                72,
                INVITATION_HOURS,
            )?,
            secure_cookies: std::env::var("SECURE_COOKIES").as_deref() == Ok("true"),
            trust_proxy: std::env::var("TRUST_PROXY").as_deref() == Ok("true"),
            backup_dir: env::var("BACKUP_DIR")
                .ok()
                .filter(|d| !d.trim().is_empty())
                .map(std::path::PathBuf::from),
        })
    }
}

/// 64 caractères hex = 256 bits aléatoires : le minimum est `openssl rand -hex 32`, et
/// `openssl rand -hex 64` (128 caractères), conseillé, laisse de la marge
const MASTER_KEY_MIN_HEX: usize = 64;

/// APP_KEY_FILE (un fichier qui contient la clé, ex. un secret Docker) passe avant APP_SECRET_KEY.
/// Les erreurs ne contiennent jamais la clé.
fn resolve_master_key(file: Option<&str>, env_key: Option<&str>) -> Result<String, String> {
    match (file, env_key) {
        (Some(path), _) => read_master_key_file(path, "APP_KEY_FILE"),
        (None, Some(key)) => check_master_key(key.to_string(), "APP_SECRET_KEY"),
        (None, None) => {
            Err("Clé maîtresse manquante : définir APP_SECRET_KEY ou APP_KEY_FILE".into())
        }
    }
}

/// Lit une clé maîtresse dans un fichier (espaces et retours à la ligne autour ignorés) et la vérifie.
pub fn read_master_key_file(path: &str, source: &str) -> Result<String, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Lecture de {source} impossible ({path}) : {e}"))?;
    check_master_key(content.trim().to_string(), source)
}

pub fn check_master_key(key: String, source: &str) -> Result<String, String> {
    // Hex seulement : une clé aléatoire, pas une phrase (HKDF est rapide, une phrase faible se devinerait)
    if key.len() < MASTER_KEY_MIN_HEX || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "Clé maîtresse invalide dans {source} : il faut au moins {MASTER_KEY_MIN_HEX} \
             caractères hexadécimaux (minimum : openssl rand -hex 32, conseillé : openssl rand -hex 64)"
        ));
    }
    Ok(key)
}

fn require(key: &str) -> Result<String, String> {
    env::var(key).map_err(|_| format!("Variable d'environnement manquante : {key}"))
}

/// Durée en heures lue dans l'environnement. Absente : la valeur par défaut. Illisible ou
/// hors bornes : Cléa refuse de démarrer, plutôt que de prendre une valeur au hasard.
fn bounded_hours(key: &str, default: i64, range: RangeInclusive<i64>) -> Result<i64, String> {
    check_hours(key, env::var(key).ok().as_deref(), default, range)
}

fn check_hours(
    key: &str,
    value: Option<&str>,
    default: i64,
    range: RangeInclusive<i64>,
) -> Result<i64, String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    match value.parse::<i64>() {
        Ok(hours) if range.contains(&hours) => Ok(hours),
        _ => Err(format!(
            "{key} invalide : un nombre d'heures entre {} et {} est attendu",
            range.start(),
            range.end()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn temp_file(name: &str, content: &str) -> String {
        let path = std::env::temp_dir().join(format!("clea-test-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn hours_are_bounded() {
        assert_eq!(check_hours("H", None, 24, SESSION_HOURS), Ok(24));
        assert_eq!(check_hours("H", Some(" "), 24, SESSION_HOURS), Ok(24));
        assert_eq!(check_hours("H", Some("12"), 24, SESSION_HOURS), Ok(12));
        assert_eq!(check_hours("H", Some("168"), 24, SESSION_HOURS), Ok(168));
        for bad in ["0", "-5", "169", "abc", "9999999999999999999999"] {
            assert!(
                check_hours("H", Some(bad), 24, SESSION_HOURS).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn reads_the_environment_key() {
        assert_eq!(resolve_master_key(None, Some(KEY)).unwrap(), KEY);
    }

    #[test]
    fn file_wins_over_environment_and_is_trimmed() {
        let path = temp_file("trim", &format!("{KEY}\n"));
        let other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_eq!(resolve_master_key(Some(&path), Some(other)).unwrap(), KEY);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn refuses_missing_short_or_unreadable_keys_without_leaking_them() {
        assert!(resolve_master_key(None, None).is_err());
        let err = resolve_master_key(None, Some("short-secret")).unwrap_err();
        assert!(err.contains("64") && !err.contains("short-secret"));
        // Assez longue mais pas en hex : une phrase est refusée
        let phrase = "correct horse battery staple correct horse battery staple 1234";
        assert!(resolve_master_key(None, Some(phrase)).is_err());
        let path = temp_file("short", "tiny\n");
        assert!(resolve_master_key(Some(&path), None).is_err());
        std::fs::remove_file(path).ok();
        assert!(resolve_master_key(Some("/nonexistent/clea-key"), None).is_err());
    }
}
