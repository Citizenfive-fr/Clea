//! Champs chiffrés de la table `organizations` : nom et durées choisies (issue #13).
//!
//! Chaque valeur est chiffrée avec la clé de l'organisation. L'aad lie la valeur à son
//! organisation et à son champ : on ne peut ni la copier dans une autre organisation, ni
//! l'échanger avec un autre champ. Les bases d'avant ce chiffrement sont converties au
//! démarrage par `encrypt_plain_fields`.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{error::AppError, keys};

pub const NAME: &str = "name";
pub const SESSION_HOURS: &str = "session_hours";
pub const INVITATION_HOURS: &str = "invitation_hours";

/// Préfixe des valeurs chiffrées (format `v2:` de keys.rs)
const SEALED_PREFIX: &str = "v2:";

fn aad(org_id: Uuid, field: &str) -> Vec<u8> {
    let mut aad = org_id.as_bytes().to_vec();
    aad.extend_from_slice(b"organizations.");
    aad.extend_from_slice(field.as_bytes());
    aad
}

pub fn seal(
    key: &keys::OrgKey,
    org_id: Uuid,
    field: &str,
    value: &str,
) -> Result<String, AppError> {
    key.encrypt(&aad(org_id, field), value)
}

/// Valeur lisible d'un champ. Une valeur d'avant le chiffrement (sans préfixe) est rendue
/// telle quelle : elle sera chiffrée au prochain démarrage.
pub fn open(
    key: &keys::OrgKey,
    org_id: Uuid,
    field: &str,
    stored: &str,
) -> Result<String, AppError> {
    if stored.starts_with(SEALED_PREFIX) {
        key.decrypt(&aad(org_id, field), stored)
    } else {
        Ok(stored.to_string())
    }
}

/// Durée choisie par l'organisation, ou `None` (valeur du serveur).
pub fn open_hours(
    key: &keys::OrgKey,
    org_id: Uuid,
    field: &str,
    stored: Option<&str>,
) -> Result<Option<i64>, AppError> {
    let Some(stored) = stored else {
        return Ok(None);
    };
    let value = open(key, org_id, field, stored)?;
    value
        .parse()
        .map(Some)
        .map_err(|_| AppError::Internal(format!("Durée illisible ({field})")))
}

/// Déjà chiffrée pour ce champ ? (un texte qui commence par hasard par `v2:` ne s'ouvre pas)
fn is_sealed(key: &keys::OrgKey, org_id: Uuid, field: &str, stored: &str) -> bool {
    stored.starts_with(SEALED_PREFIX) && key.decrypt(&aad(org_id, field), stored).is_ok()
}

/// Au démarrage : chiffre les champs encore en clair (base d'une version précédente, ou
/// sauvegarde ancienne restaurée). Sans effet quand tout est déjà chiffré.
pub async fn encrypt_plain_fields(db: &PgPool, master_key: &str) -> Result<(), String> {
    let mut tx = db
        .begin()
        .await
        .map_err(|e| format!("Base inaccessible : {e}"))?;
    let rows = sqlx::query(
        "SELECT id, locked_key, name, session_hours, invitation_hours
         FROM organizations FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| format!("Lecture des organisations impossible : {e}"))?;

    let mut converted = 0;
    for row in rows {
        let id: Uuid = row.get("id");
        // check_org_keys a déjà vérifié que chaque organisation a une clé qui s'ouvre
        let Some(locked) = row.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, id, &locked).map_err(crate::cli::message)?;

        let mut changed = false;
        let mut sealed = |field: &str, value: Option<String>| -> Result<Option<String>, String> {
            match value {
                Some(v) if !is_sealed(&key, id, field, &v) => {
                    changed = true;
                    seal(&key, id, field, &v)
                        .map(Some)
                        .map_err(crate::cli::message)
                }
                other => Ok(other),
            }
        };
        let name = sealed(NAME, row.get("name"))?;
        let session = sealed(SESSION_HOURS, row.get("session_hours"))?;
        let invitation = sealed(INVITATION_HOURS, row.get("invitation_hours"))?;
        if !changed {
            continue;
        }
        sqlx::query(
            "UPDATE organizations SET name = $2, session_hours = $3, invitation_hours = $4
             WHERE id = $1",
        )
        .bind(id)
        .bind(name)
        .bind(session)
        .bind(invitation)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("Chiffrement des réglages impossible : {e}"))?;
        converted += 1;
    }
    tx.commit()
        .await
        .map_err(|e| format!("Chiffrement des réglages impossible : {e}"))?;
    if converted > 0 {
        tracing::info!("Réglages chiffrés pour {converted} organisation(s)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_bound_to_their_organization_and_field() {
        let key = keys::OrgKey::generate();
        let org = Uuid::new_v4();
        let sealed = seal(&key, org, NAME, "Ma Boîte").unwrap();
        assert!(sealed.starts_with(SEALED_PREFIX));
        assert_eq!(open(&key, org, NAME, &sealed).unwrap(), "Ma Boîte");
        // Copiée dans un autre champ ou une autre organisation : ne s'ouvre pas
        assert!(open(&key, org, SESSION_HOURS, &sealed).is_err());
        assert!(open(&key, Uuid::new_v4(), NAME, &sealed).is_err());
    }

    #[test]
    fn plain_values_are_read_and_detected() {
        let key = keys::OrgKey::generate();
        let org = Uuid::new_v4();
        assert_eq!(open(&key, org, NAME, "Ancien nom").unwrap(), "Ancien nom");
        assert!(!is_sealed(&key, org, NAME, "Ancien nom"));
        // Un nom en clair qui commence par « v2: » n'est pas pris pour une valeur chiffrée
        assert!(!is_sealed(&key, org, NAME, "v2:abc"));
        let sealed = seal(&key, org, NAME, "Ancien nom").unwrap();
        assert!(is_sealed(&key, org, NAME, &sealed));
    }

    #[test]
    fn hours_round_trip() {
        let key = keys::OrgKey::generate();
        let org = Uuid::new_v4();
        let sealed = seal(&key, org, SESSION_HOURS, "12").unwrap();
        assert_eq!(
            open_hours(&key, org, SESSION_HOURS, Some(&sealed)).unwrap(),
            Some(12)
        );
        assert_eq!(
            open_hours(&key, org, SESSION_HOURS, Some("48")).unwrap(),
            Some(48)
        );
        assert_eq!(open_hours(&key, org, SESSION_HOURS, None).unwrap(), None);
    }
}
