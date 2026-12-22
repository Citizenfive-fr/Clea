//! Hiérarchie des clés : clé maîtresse (choisie par l'hébergeur) -> clé de l'organisation -> données.
//!
//! - La clé maîtresse ne va jamais en base. Elle sert seulement à verrouiller les clés des
//!   organisations.
//! - Chaque organisation a sa propre clé aléatoire de 256 bits, enregistrée verrouillée
//!   (format `k1:`). C'est elle qui chiffre les données (format `v2:`).
//! - L'id de l'organisation est lié comme donnée associée : une clé verrouillée ou une valeur
//!   copiée dans une autre organisation ne s'ouvre pas.
//!
//! Formats : `k1:` / `v2:` + hex(nonce[12] || texte chiffré + tag), AES-256-GCM.
//! Les clés viennent de l'aléa du système et sont effacées de la mémoire à la fin.

use aes_gcm::{
    aead::{Aead, Generate, KeyInit, Nonce, Payload},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{error::AppError, state::AppState};
use sqlx::{PgPool, Row};

const LOCKED_KEY_PREFIX: &str = "k1:";
const VALUE_PREFIX: &str = "v2:";
const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Une clé d'organisation ouverte. Pas de Debug ni de Display exprès : elle ne peut pas finir dans les logs.
#[derive(Clone)]
pub struct OrgKey(Zeroizing<[u8; KEY_LEN]>);

impl OrgKey {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(bytes.as_mut());
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Reconstruit une clé à partir de ses octets (après l'avoir ouverte avec la clé maîtresse ou de secours).
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        if bytes.len() != KEY_LEN {
            return Err(internal("Clé de l'organisation invalide"));
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// Chiffre une valeur pour cette organisation (`aad` la lie à sa ligne, ex. un id d'utilisateur).
    pub fn encrypt(&self, aad: &[u8], plaintext: &str) -> Result<String, AppError> {
        seal(&self.0, VALUE_PREFIX, aad, plaintext.as_bytes())
    }

    pub fn decrypt(&self, aad: &[u8], stored: &str) -> Result<String, AppError> {
        let bytes = Zeroizing::new(open(&self.0, VALUE_PREFIX, aad, stored)?);
        String::from_utf8(bytes.to_vec()).map_err(|_| internal("Valeur déchiffrée invalide"))
    }
}

/// Verrouille une clé d'organisation avec la clé maîtresse, pour l'enregistrer en base.
pub fn lock_org_key(master_key: &str, org_id: Uuid, key: &OrgKey) -> Result<String, AppError> {
    seal(
        &master_cipher_key(master_key),
        LOCKED_KEY_PREFIX,
        org_id.as_bytes(),
        key.as_bytes(),
    )
}

/// Ouvre une clé d'organisation enregistrée en base.
pub fn unlock_org_key(master_key: &str, org_id: Uuid, locked: &str) -> Result<OrgKey, AppError> {
    let bytes = open(
        &master_cipher_key(master_key),
        LOCKED_KEY_PREFIX,
        org_id.as_bytes(),
        locked,
    )
    .map_err(|_| {
        internal("Ouverture de la clé de l'organisation impossible (clé maîtresse modifiée ?)")
    })?;
    OrgKey::from_key_bytes(&Zeroizing::new(bytes))
}

/// Renvoie la clé ouverte d'une organisation, depuis le cache en mémoire ou la base.
pub async fn org_key(state: &AppState, org_id: Uuid) -> Result<OrgKey, AppError> {
    if let Some(key) = state
        .org_keys
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&org_id)
    {
        return Ok(key.clone());
    }

    let locked: Option<String> =
        sqlx::query_scalar("SELECT locked_key FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&state.db)
            .await?
            .flatten();
    let locked = locked.ok_or_else(|| internal("Organisation sans clé de chiffrement"))?;
    let key = unlock_org_key(&state.config.master_key, org_id, &locked)?;

    state
        .org_keys
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(org_id, key.clone());
    Ok(key)
}

/// Vérification au démarrage : chaque organisation doit avoir une clé, et la clé maîtresse doit
/// l'ouvrir. Repère une clé maîtresse changée ou une base d'une ancienne bêta avant toute requête.
pub async fn check_org_keys(db: &PgPool, master_key: &str) -> Result<(), String> {
    let rows = sqlx::query("SELECT id, locked_key, recovery_locked_key FROM organizations")
        .fetch_all(db)
        .await
        .map_err(|e| format!("Lecture des organisations impossible : {e}"))?;

    for row in rows {
        let id: Uuid = row.get("id");
        let locked: Option<String> = row.get("locked_key");
        let has_recovery = row
            .get::<Option<String>, _>("recovery_locked_key")
            .is_some();
        let Some(locked) = locked else {
            return Err("Base créée avec une version précédente de Cléa (bêta) : \
                 l'organisation n'a pas de clé de chiffrement. Repars d'une base neuve."
                .into());
        };
        if !has_recovery {
            return Err("Base créée avec une version précédente de Cléa (bêta) : \
                 l'organisation n'a pas de clé de secours. Repars d'une base neuve."
                .into());
        }
        unlock_org_key(master_key, id, &locked).map_err(|_| {
            "La clé maîtresse ne permet pas d'ouvrir la clé de l'organisation : \
             APP_SECRET_KEY ou APP_KEY_FILE a changé ?"
                .to_string()
        })?;
    }
    Ok(())
}

/// Tire de la clé maîtresse la clé AES qui verrouille les clés des organisations, avec
/// HKDF-SHA256 (RFC 5869). La clé maîtresse doit être aléatoire (64 caractères hex ou plus, vérifié dans config.rs).
fn master_cipher_key(master_key: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"clea/master-key"), master_key.as_bytes());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"clea/organization-key-wrapping/v1", okm.as_mut())
        .expect("32 bytes is always a valid HKDF-SHA256 output length");
    okm
}

/// Remplit un tampon avec l'aléa du système (pour les clés et les secrets).
pub fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random source must be available");
}

fn seal(
    key: &[u8; KEY_LEN],
    prefix: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, AppError> {
    Ok(format!(
        "{prefix}{}",
        to_hex(&seal_bytes(key, aad, plaintext)?)
    ))
}

fn open(key: &[u8; KEY_LEN], prefix: &str, aad: &[u8], stored: &str) -> Result<Vec<u8>, AppError> {
    let hex = stored
        .strip_prefix(prefix)
        .ok_or_else(|| internal("Format chiffré inattendu"))?;
    let data = from_hex(hex).ok_or_else(|| internal("Valeur chiffrée invalide"))?;
    open_bytes(key, aad, &data)
}

/// AES-256-GCM avec un nonce aléatoire : renvoie nonce[12] || texte chiffré + tag (octets bruts).
pub(crate) fn seal_bytes(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AppError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| internal("Clé invalide"))?;
    // Nonce aléatoire de 96 bits, tiré de l'aléa du système (getrandom)
    let nonce = Nonce::<Aes256Gcm>::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| internal("Chiffrement échoué"))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Ouvre ce que `seal_bytes` a fait.
pub(crate) fn open_bytes(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, AppError> {
    if data.len() <= NONCE_LEN {
        return Err(internal("Valeur chiffrée invalide"));
    }
    let (nonce, ciphertext) = data.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| internal("Clé invalide"))?;
    cipher
        .decrypt(
            &Nonce::<Aes256Gcm>::try_from(nonce)
                .map_err(|_| internal("Valeur chiffrée invalide"))?,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| internal("Déchiffrement échoué"))
}

pub(crate) fn internal(msg: &str) -> AppError {
    AppError::Internal(msg.into())
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fait avec aes-gcm 0.10 et hkdf 0.12 : les mises à jour doivent continuer d'ouvrir les données existantes.
    const REF_MASTER: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const REF_ORG: &str = "11111111-2222-3333-4444-555555555555";
    const REF_LOCKED: &str = "k1:4abf1ecc62f0819ddfbc6a87d1ab391537fcea00dc0990e9c80f10715c76904e11361b91cfbeae48efc0b60ef29b0e6650edf74d274c1792b8cb6335";
    const REF_VALUE: &str = "v2:3ff658c7615bdb05778502961048438b75665302197f0f54aed188521316d0770a9a60f2173ec09c295a5507";

    #[test]
    fn existing_locked_keys_and_values_still_open_after_updates() {
        let org = Uuid::parse_str(REF_ORG).unwrap();
        let key = unlock_org_key(REF_MASTER, org, REF_LOCKED).unwrap();
        assert_eq!(key.as_bytes(), &[7u8; 32]);
        assert_eq!(
            key.decrypt(b"user-ref", REF_VALUE).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
    }

    const MASTER: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_MASTER: &str = "another-master-key-another-master-key";

    #[test]
    fn org_key_lock_and_unlock() {
        let org = Uuid::new_v4();
        let key = OrgKey::generate();
        let locked = lock_org_key(MASTER, org, &key).unwrap();
        assert!(locked.starts_with("k1:"));
        let opened = unlock_org_key(MASTER, org, &locked).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }

    #[test]
    fn locked_key_needs_the_right_master_key_and_organization() {
        let org = Uuid::new_v4();
        let locked = lock_org_key(MASTER, org, &OrgKey::generate()).unwrap();
        assert!(unlock_org_key(OTHER_MASTER, org, &locked).is_err());
        assert!(unlock_org_key(MASTER, Uuid::new_v4(), &locked).is_err());
    }

    #[test]
    fn data_roundtrip_and_isolation_between_organizations() {
        let key_a = OrgKey::generate();
        let key_b = OrgKey::generate();
        let enc = key_a
            .encrypt(b"user-1", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
            .unwrap();
        assert!(enc.starts_with("v2:"));
        assert_eq!(
            key_a.decrypt(b"user-1", &enc).unwrap(),
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        );
        assert!(key_b.decrypt(b"user-1", &enc).is_err());
        assert!(key_a.decrypt(b"user-2", &enc).is_err());
    }

    #[test]
    fn rejects_tampering_and_wrong_formats() {
        let key = OrgKey::generate();
        let enc = key.encrypt(b"x", "secret").unwrap();
        let mut tampered = enc.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(key.decrypt(b"x", &tampered).is_err());
        assert!(key.decrypt(b"x", "plaintext").is_err());
        assert!(key.decrypt(b"x", "v1:00").is_err());
        // Une clé verrouillée n'est pas une valeur, et inversement
        let locked = lock_org_key(MASTER, Uuid::nil(), &key).unwrap();
        assert!(key.decrypt(b"x", &locked).is_err());
    }

    #[test]
    fn each_encryption_uses_a_fresh_nonce() {
        let key = OrgKey::generate();
        assert_ne!(
            key.encrypt(b"x", "same").unwrap(),
            key.encrypt(b"x", "same").unwrap()
        );
    }
}
