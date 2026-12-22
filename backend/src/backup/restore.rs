//! `clea restore` : import d'une sauvegarde dans une instance vide.

use super::*;

pub struct Restored {
    pub file: String,
    /// Le fichier `.sha512` était à côté de la sauvegarde et correspondait
    pub fingerprint_checked: bool,
    /// La clé maîtresse actuelle ouvre la clé d'organisation de la sauvegarde
    pub master_key_opens: bool,
}

/// `clea restore` : vérifie l'empreinte, déchiffre avec la clé de sauvegarde, puis importe dans
/// une instance vide (les tables sont créées par les migrations, lancées avant la commande).
pub async fn restore(
    db: &PgPool,
    master_key: &str,
    backup_path: &Path,
    secret_input: &str,
) -> Result<Restored, String> {
    let file = backup_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_backup_file_name(n))
        .ok_or("Nom de fichier inattendu : il faut un fichier clea-….backup.")?
        .to_string();
    let data = std::fs::read(backup_path).map_err(|e| format!("Lecture de {file} : {e}"))?;
    let fingerprint_path = backup_path.with_file_name(fingerprint_name(&file));
    let fingerprint_checked = match read_optional(&fingerprint_path)? {
        None => false,
        Some(content) => {
            if parse_fingerprint(&String::from_utf8_lossy(&content)) != Some(sha512_hex(&data)) {
                return Err(
                    "Le fichier a été modifié depuis sa création (l'empreinte ne \
                            correspond plus) : restauration refusée."
                        .into(),
                );
            }
            true
        }
    };

    let secret = BackupSecret::parse(secret_input).map_err(message)?;
    let plaintext = decrypt_file(&secret, &data)?;
    let doc: Value = serde_json::from_slice(&plaintext).map_err(|_| "Contenu illisible.")?;
    if doc["format"] != EXPORT_FORMAT {
        return Err("Format de sauvegarde inconnu.".into());
    }
    // Cléa ne démarre que si la clé maîtresse ouvre les clés d'organisation de la sauvegarde
    let master_key_opens = doc["tables"]["organizations"]
        .as_array()
        .is_some_and(|orgs| {
            orgs.iter().all(|o| {
                let id = o["id"].as_str().and_then(|s| Uuid::parse_str(s).ok());
                let locked = o["locked_key"].as_str();
                matches!((id, locked), (Some(id), Some(locked))
                    if keys::unlock_org_key(master_key, id, locked).is_ok())
            })
        });

    let mut tx = db.begin().await.map_err(db_error)?;
    let version = migration_version(&mut tx).await?;
    if doc["migration"].as_i64() != Some(version) {
        return Err(
            "Cette sauvegarde vient d'une autre version de Cléa : restaure-la avec \
                    la version qui l'a faite, puis mets à jour."
                .into(),
        );
    }
    let orgs: i64 = sqlx::query_scalar("SELECT count(*) FROM organizations")
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
    if orgs > 0 {
        return Err(
            "La base n'est pas vide : la restauration se fait dans une base neuve, \
                    sans faire le setup."
                .into(),
        );
    }
    for table in TABLES.iter().rev() {
        sqlx::query(AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    for table in TABLES {
        let rows = doc["tables"][*table].to_string();
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table}, $1::json)"
        )))
        .bind(rows)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(Restored {
        file,
        fingerprint_checked,
        master_key_opens,
    })
}
