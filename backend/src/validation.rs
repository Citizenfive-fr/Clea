//! Validation des saisies, partagée par les routes (longueurs comptées en caractères, pas en octets).

use crate::error::AppError;

const PASSWORD_MIN: usize = 12;
// Limite haute : le coût d'Argon2 ne grandit pas avec la longueur, mais une saisie énorme ne sert à rien
const PASSWORD_MAX: usize = 128;
const USERNAME_MAX: usize = 50;
const EMAIL_MAX: usize = 254;
const ORG_NAME_MAX: usize = 100;

pub fn password(password: &str) -> Result<(), AppError> {
    let len = password.chars().count();
    if len < PASSWORD_MIN {
        return Err(AppError::BadRequest(format!(
            "Mot de passe trop court ({PASSWORD_MIN} caractères minimum)"
        )));
    }
    if len > PASSWORD_MAX {
        return Err(AppError::BadRequest(format!(
            "Mot de passe trop long ({PASSWORD_MAX} caractères maximum)"
        )));
    }
    Ok(())
}

/// Noms que Cléa affiche elle-même dans le journal d'audit : refusés comme nom
/// d'utilisateur, pour qu'on ne puisse pas se faire passer pour eux.
const RESERVED_USERNAMES: &[&str] = &["personne inconnue", "serveur", "compte supprimé"];

/// Renvoie le nom d'utilisateur sans espaces autour.
pub fn username(raw: &str) -> Result<String, AppError> {
    let username = raw.trim();
    let len = username.chars().count();
    if len == 0 || len > USERNAME_MAX || username.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "Le nom d'utilisateur doit contenir entre 1 et {USERNAME_MAX} caractères"
        )));
    }
    // Comparaison sans majuscules, espaces en trop ni parenthèses autour
    let bare: String = username
        .trim_matches(|c: char| c == '(' || c == ')' || c.is_whitespace())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if RESERVED_USERNAMES.contains(&bare.as_str()) {
        return Err(AppError::BadRequest(
            "Ce nom est réservé par Cléa, choisis-en un autre".into(),
        ));
    }
    Ok(username.to_string())
}

/// Renvoie le nom de l'organisation, sans espaces autour.
pub fn org_name(raw: &str) -> Result<String, AppError> {
    let name = raw.trim();
    let len = name.chars().count();
    if len == 0 || len > ORG_NAME_MAX || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "Le nom de l'organisation doit contenir entre 1 et {ORG_NAME_MAX} caractères"
        )));
    }
    Ok(name.to_string())
}

/// Renvoie l'email sans espaces autour, en minuscules.
pub fn email(raw: &str) -> Result<String, AppError> {
    let email = raw.trim().to_lowercase();
    let valid = email.len() <= EMAIL_MAX
        && !email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\"\\(),;:[]".contains(c))
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        });
    if valid {
        Ok(email)
    } else {
        Err(AppError::BadRequest("Email invalide".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_rules() {
        assert_eq!(email("  Jean@Example.FR ").unwrap(), "jean@example.fr");
        assert!(email("o'brien@example.ie").is_ok());
        for bad in [
            "",
            "a@b",
            "@x.fr",
            "a@@x.fr",
            "a b@x.fr",
            "a@.fr",
            "a@x.",
            "a@x\n.fr",
            "<a>@x.fr",
            "a\"b@x.fr",
        ] {
            assert!(email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn password_and_username_rules() {
        assert!(password("short").is_err());
        assert!(password(&"é".repeat(12)).is_ok());
        assert!(password(&"a".repeat(129)).is_err());
        assert_eq!(username("  Léa ").unwrap(), "Léa");
        assert!(username("   ").is_err());
        assert!(username(&"a".repeat(51)).is_err());
        assert!(username("a\u{0}b").is_err());
        for reserved in [
            "Personne inconnue",
            " (serveur) ",
            "COMPTE  SUPPRIMÉ",
            "(personne inconnue)",
        ] {
            assert!(username(reserved).is_err(), "{reserved}");
        }
        assert!(username("Serveuse").is_ok());
        assert_eq!(org_name("  Ma Boîte ").unwrap(), "Ma Boîte");
        assert!(org_name(" ").is_err());
        assert!(org_name(&"a".repeat(101)).is_err());
        assert!(org_name("a\nb").is_err());
    }
}
