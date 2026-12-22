//! Sauvegardes chiffrées de toute l'instance, dans BACKUP_DIR.
//!
//! - Clé de sauvegarde : une paire de clés HPKE (comme la clé de secours). La partie publique
//!   est en base, la partie privée est montrée une fois au propriétaire. Le serveur peut faire
//!   des sauvegardes mais ne peut pas les relire.
//! - Une sauvegarde = un fichier `clea-<date>-<id>.backup`, chiffré pour la clé publique de
//!   sauvegarde (HPKE, voir `recovery.rs` : hybride post-quantique ML-KEM-1024 + P-384), et son
//!   empreinte à côté dans `<fichier>.sha512`, au format `sha512sum` : une copie se vérifie
//!   avec `sha512sum -c`, sans Cléa et sans la clé.
//! - Les sessions ne sont pas sauvegardées : après une restauration, tout le monde se reconnecte.

use std::io::Write;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha512};
use sqlx::{AssertSqlSafe, PgPool, Row};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    error::AppError,
    keys::{self, to_hex},
    recovery::{self, Secret},
};

const DISPLAY_PREFIX: &str = "CLEA-BACKUP-KEY-";
const CHECKSUM_DOMAIN: &[u8] = b"clea/backup-checksum/v1\0";
const PUBLIC_LETTER: char = 'b';
const HPKE_INFO: &[u8] = b"clea/backup/v1";
/// En-tête du fichier : marque (finit par la version du format) || id de la sauvegarde || clé
/// publique utilisée. Il est lié au contenu (AAD).
const FILE_MAGIC: &[u8] = b"CLEA-BACKUP\x02";
const ID_LEN: usize = 16;
const EXPORT_FORMAT: &str = "clea-export/1";
const FINGERPRINT_EXT: &str = ".sha512";

/// Tables sauvegardées, dans l'ordre de restauration (les parents d'abord).
const TABLES: &[&str] = &[
    "organizations",
    "setup_state",
    "users",
    "invitations",
    "audit_logs",
    "news_favorites",
    "backup_settings",
];
/// Tables laissées de côté exprès. Toute autre table fait échouer la sauvegarde : une nouvelle
/// migration doit dire ici si sa table est sauvegardée, pour que rien ne soit oublié sans bruit.
const SKIPPED: &[&str] = &["sessions", "_sqlx_migrations"];

// --- Clé de sauvegarde ---

/// Nouvelle paire de clés de sauvegarde : la partie publique va en base, le secret au propriétaire.
pub struct NewBackupKey {
    pub public_key: String,
    pub secret_display: Zeroizing<String>,
}

pub fn generate_key() -> NewBackupKey {
    let (public_key, secret) = recovery::new_pair();
    NewBackupKey {
        public_key: recovery::to_text(PUBLIC_LETTER, &public_key),
        secret_display: recovery::display_with(DISPLAY_PREFIX, CHECKSUM_DOMAIN, &secret),
    }
}

/// Un secret de sauvegarde retapé (effacé de la mémoire à la fin).
pub struct BackupSecret(Secret);

impl BackupSecret {
    pub fn parse(input: &str) -> Result<Self, AppError> {
        recovery::parse_displayed(input, DISPLAY_PREFIX, CHECKSUM_DOMAIN, bad_secret).map(Self)
    }

    pub fn public_key(&self) -> String {
        recovery::to_text(PUBLIC_LETTER, &self.0.public())
    }
}

fn bad_secret(reason: &str) -> AppError {
    AppError::BadRequest(format!("Clé de sauvegarde mal recopiée ({reason})"))
}

// --- Fichiers de sauvegarde ---

fn header_len() -> usize {
    FILE_MAGIC.len() + ID_LEN + recovery::public_len()
}

fn encrypt_file(public_key: &str, id: Uuid, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let public = recovery::public_from_text(PUBLIC_LETTER, public_key)
        .ok_or("Clé publique de sauvegarde invalide")?;
    let mut out = FILE_MAGIC.to_vec();
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&public);
    let sealed = recovery::seal(&public, HPKE_INFO, &out, plaintext)
        .map_err(|_| "Chiffrement de la sauvegarde échoué".to_string())?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Clé publique pour laquelle un fichier a été fait (forme `b2:`), lue dans son en-tête.
fn file_public_key(data: &[u8]) -> Option<String> {
    let header = data.get(..header_len())?.strip_prefix(FILE_MAGIC)?;
    Some(recovery::to_text(PUBLIC_LETTER, &header[ID_LEN..]))
}

fn decrypt_file(secret: &BackupSecret, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let public_key = file_public_key(data).ok_or("Ce fichier n'est pas une sauvegarde Cléa.")?;
    if public_key != secret.public_key() {
        return Err(
            "Cette sauvegarde a été faite avec une autre clé de sauvegarde \
                    (une ancienne clé, remplacée depuis ?)."
                .into(),
        );
    }
    let (header, sealed) = data.split_at(header_len());
    recovery::open(&secret.0, HPKE_INFO, header, sealed)
        .map(Zeroizing::new)
        .map_err(|_| "Déchiffrement impossible : le fichier est abîmé.".into())
}

// --- Export et import de la base ---

/// Chaque table du schéma doit être sauvegardée ou écartée exprès.
async fn check_tables(tx: &mut sqlx::PgConnection) -> Result<(), String> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
    )
    .fetch_all(tx)
    .await
    .map_err(db_error)?;
    let unknown: Vec<&String> = names
        .iter()
        .filter(|n| !TABLES.contains(&n.as_str()) && !SKIPPED.contains(&n.as_str()))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "Table(s) non prise(s) en charge par la sauvegarde : {unknown:?}. \
             Mets à jour TABLES ou SKIPPED dans backup.rs."
        ));
    }
    Ok(())
}

async fn migration_version(conn: &mut sqlx::PgConnection) -> Result<i64, String> {
    sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success")
        .fetch_one(conn)
        .await
        .map_err(db_error)
}

/// Export JSON des tables sauvegardées, lu dans la transaction de l'appelant (un seul instantané).
async fn export(conn: &mut sqlx::PgConnection) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut tables = serde_json::Map::new();
    for table in TABLES {
        // Sans risque : les noms de tables viennent de la constante TABLES, jamais d'une saisie
        let rows: String = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT COALESCE(json_agg(t), '[]'::json)::text FROM {table} t"
        )))
        .fetch_one(&mut *conn)
        .await
        .map_err(db_error)?;
        let rows: Value = serde_json::from_str(&rows).map_err(|e| e.to_string())?;
        tables.insert(table.to_string(), rows);
    }
    let doc = serde_json::json!({
        "format": EXPORT_FORMAT,
        "migration": migration_version(conn).await?,
        "tables": tables,
    });
    serde_json::to_vec(&doc)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

// --- Operations ---

pub struct Made {
    pub file: String,
    pub size: u64,
}

/// Fait une sauvegarde maintenant : le fichier chiffré, puis son empreinte.
pub async fn run(db: &PgPool, master_key: &str, dir: &Path) -> Result<Made, String> {
    let mut tx = db.begin().await.map_err(db_error)?;
    // Un seul instantané pour tout l'export
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    // Verrou de ligne : deux sauvegardes ne tournent jamais en même temps (serveur et ligne de commande)
    let public_key: Option<String> =
        sqlx::query_scalar("SELECT public_key FROM backup_settings WHERE id = 1 FOR UPDATE")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    let public_key = public_key.ok_or(
        "Sauvegardes pas encore activées : il faut d'abord créer la clé de sauvegarde \
         (page Sauvegardes).",
    )?;
    check_tables(&mut tx).await?;
    let plaintext = export(&mut tx).await?;

    let id = Uuid::new_v4();
    let data = encrypt_file(&public_key, id, &plaintext)?;
    let stamp = OffsetDateTime::now_utc()
        .format(STAMP)
        .map_err(|e| format!("Date du fichier : {e}"))?;
    let file = format!("clea-{}-{}.backup", stamp, &id.simple().to_string()[..8]);
    std::fs::create_dir_all(dir).map_err(|e| format!("Dossier {} : {e}", dir.display()))?;
    write_atomic(&dir.join(&file), &data)?;
    write_atomic(
        &dir.join(fingerprint_name(&file)),
        fingerprint_line(&file, &data).as_bytes(),
    )?;

    // Date de la dernière sauvegarde, chiffrée avec les autres réglages
    let mut loaded = load_settings(&mut tx, master_key).await?;
    loaded.settings.last_backup_at = Some(OffsetDateTime::now_utc());
    if let Some(org_id) = loaded.org_id {
        save_settings(&mut tx, master_key, org_id, &loaded.settings).await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(Made {
        file,
        size: data.len() as u64,
    })
}

/// Supprime les sauvegardes plus vieilles que la durée de conservation, avec leur empreinte.
pub async fn purge(db: &PgPool, master_key: &str, dir: &Path) -> Result<usize, String> {
    let mut conn = db.acquire().await.map_err(db_error)?;
    let retention_days = load_settings(&mut conn, master_key)
        .await?
        .settings
        .retention_days
        .clamp(1, 3650);
    let limit = OffsetDateTime::now_utc() - Duration::days(retention_days.into());
    delete_older_than(dir, limit)
}

fn delete_older_than(dir: &Path, limit: OffsetDateTime) -> Result<usize, String> {
    let expired: Vec<BackupFile> = list(dir)?.into_iter().filter(|b| b.at < limit).collect();
    for b in &expired {
        for name in [b.file.clone(), fingerprint_name(&b.file)] {
            match std::fs::remove_file(dir.join(&name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Suppression de {name} impossible : {e}")),
            }
        }
    }
    Ok(expired.len())
}

fn message(e: AppError) -> String {
    match e {
        AppError::BadRequest(m)
        | AppError::Unauthorized(m)
        | AppError::Forbidden(m)
        | AppError::Conflict(m)
        | AppError::NotFound(m)
        | AppError::TooManyRequests(m)
        | AppError::Internal(m) => m,
    }
}

fn db_error(e: sqlx::Error) -> String {
    format!("Erreur de base de données : {e}")
}

mod files;
mod restore;
mod schedule;
mod settings;
#[cfg(test)]
mod tests;

pub use files::{backups_using_key, is_backup_file_name, list, problems, Fingerprint};
use files::{
    fingerprint_line, fingerprint_name, parse_fingerprint, read_optional, sha512_hex, write_atomic,
    BackupFile, STAMP,
};
pub use restore::restore;
pub use schedule::scheduled;
pub use settings::{load_settings, save_settings, seal_settings, Loaded};
