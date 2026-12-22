//! Commandes d'administration, lancées en ligne de commande par l'hébergeur (jamais par
//! l'interface web).
//!
//! Les clés sont toujours lues dans un fichier ou sur l'entrée standard (`-`), jamais passées
//! en argument : les arguments sont visibles des autres utilisateurs dans `ps` et restent dans
//! l'historique du shell. L'entrée standard marche avec Docker, où l'utilisateur du conteneur
//! ne peut pas lire un fichier de l'hôte protégé par `chmod 600`.

use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    config,
    error::AppError,
    keys,
    recovery::{self, RecoverySecret},
};

pub const USAGE: &str = "\
Utilisation :
  clea                          lance le serveur
  clea console                  console d'administration : toutes les commandes
                                ci-dessous, expliquées, dans un menu
  clea recover <fichier>        clé maîtresse perdue : rouvre la clé de l'organisation
                                avec la clé de secours rangée dans <fichier>, puis
                                l'enferme avec la nouvelle clé maîtresse
                                (APP_SECRET_KEY ou APP_KEY_FILE). Une nouvelle clé
                                de secours est créée et affichée une seule fois
  clea rotate-key <fichier>     change de clé maîtresse : la nouvelle clé est lue
                                dans <fichier>, l'actuelle dans APP_SECRET_KEY ou
                                APP_KEY_FILE
  clea new-recovery-key         clé de secours perdue : en crée une nouvelle avec la
                                clé maîtresse et l'affiche une seule fois. L'ancienne
                                ne marche plus
  clea backup                   fait une sauvegarde chiffrée dans BACKUP_DIR
  clea backup-verify            vérifie les empreintes des sauvegardes de BACKUP_DIR
  clea restore <fichier> <clé>  restaure la sauvegarde <fichier> (clea-….backup, avec
                                son .sha512 à côté) dans une base neuve, sans setup.
                                La clé de sauvegarde est lue dans le fichier <clé>
  clea update-check             désactivé pour l'instant (changement d'hébergement du
                                projet) : indique où voir les nouvelles versions
  clea audit                    affiche les 50 dernières actions du journal d'audit,
                                déchiffré avec la clé maîtresse
  clea help                     affiche cette aide

Les clés se donnent toujours dans un fichier, jamais tapées dans la commande.

Sans Docker, Cléa lit le fichier toute seule :
  clea recover /root/secours.txt
  clea restore /srv/backups/clea-….backup /root/cle-sauvegarde.txt

Avec Docker, le conteneur ne voit pas les fichiers de ta machine. Remplace le
chemin de la clé par un tiret (-), puis ajoute le signe inférieur (<) et le
fichier. Ton terminal lit le fichier sur ta machine et passe son contenu à la
commande. La clé ne s'affiche pas et ne reste pas dans l'historique. Exemples :
  docker compose run --rm -T app recover - < /root/secours.txt
  docker compose run --rm -T app restore /app/backups/clea-….backup - < cle.txt

Arrête Cléa avant de lancer recover, rotate-key ou restore.";

pub enum Command {
    Serve,
    Help,
    Recover(String),
    RotateKey(String),
    NewRecoveryKey,
    Backup,
    BackupVerify,
    Restore(String, String),
    Console,
    UpdateCheck,
    Audit,
}

/// Lit les arguments après le nom du programme. Une saisie inconnue renvoie l'aide comme erreur.
pub fn parse(args: &[String]) -> Result<Command, String> {
    match args {
        [] => Ok(Command::Serve),
        [cmd] if matches!(cmd.as_str(), "help" | "--help" | "-h") => Ok(Command::Help),
        [cmd, file] if cmd == "recover" => Ok(Command::Recover(file.clone())),
        [cmd, file] if cmd == "rotate-key" => Ok(Command::RotateKey(file.clone())),
        [cmd] if cmd == "new-recovery-key" => Ok(Command::NewRecoveryKey),
        [cmd] if cmd == "backup" => Ok(Command::Backup),
        [cmd] if cmd == "console" => Ok(Command::Console),
        [cmd] if cmd == "update-check" => Ok(Command::UpdateCheck),
        [cmd] if cmd == "backup-verify" => Ok(Command::BackupVerify),
        [cmd] if cmd == "audit" => Ok(Command::Audit),
        [cmd, backup, file] if cmd == "restore" => {
            Ok(Command::Restore(backup.clone(), file.clone()))
        }
        _ => Err(USAGE.into()),
    }
}

/// Une organisation et sa nouvelle clé de secours (montrée une fois, jamais enregistrée).
pub struct Renewed {
    pub name: String,
    pub new_recovery_key: Zeroizing<String>,
}

/// Nom de l'organisation à afficher : déchiffré avec sa clé (ou tel quel, s'il date
/// d'avant le chiffrement).
fn readable_name(key: &keys::OrgKey, id: Uuid, stored: String) -> String {
    crate::org_settings::open(key, id, crate::org_settings::NAME, &stored)
        .unwrap_or_else(|_| "(nom illisible)".to_string())
}

/// `clea recover` : rouvre la clé de l'organisation avec la clé de secours et la reverrouille
/// avec la clé maîtresse de la configuration (la nouvelle).
///
/// La clé de secours utilisée est remplacée : elle est passée par un fichier sur le serveur,
/// elle a donc pu fuiter. L'ancienne copie de secours et l'ancienne clé publique sont écrasées
/// dans la même transaction : l'ancienne clé n'ouvre plus rien dans cette base.
pub async fn recover(
    db: &PgPool,
    master_key: &str,
    secret_file: &str,
) -> Result<Vec<Renewed>, String> {
    let content = read_key_input(secret_file, "la clé de secours")?;
    let secret = RecoverySecret::parse(&content).map_err(message)?;

    let mut tx = db.begin().await.map_err(db_error)?;
    let rows = sqlx::query(
        "SELECT id, name, recovery_locked_key FROM organizations
         WHERE recovery_public_key = $1 FOR UPDATE",
    )
    .bind(secret.public_key())
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    if rows.is_empty() {
        return Err(
            "Aucune organisation ne correspond à cette clé de secours. \
                    Si elle a déjà servi à un clea recover, elle a été remplacée par une nouvelle."
                .into(),
        );
    }

    let mut recovered = Vec::new();
    for row in rows {
        let id: Uuid = row.get("id");
        let locked: Option<String> = row.get("recovery_locked_key");
        let locked = locked.ok_or("Organisation sans copie de secours de sa clé.")?;
        let key = recovery::unlock_with_recovery(&secret, id, &locked).map_err(message)?;
        let relocked = keys::lock_org_key(master_key, id, &key).map_err(message)?;
        let (new_recovery, recovery_locked) = renew_recovery(id, &key)?;
        let (recovery_at, recovery_source, recovery_notice) =
            crate::fields::seal_recovery_info(&key, id, "recover", true).map_err(message)?;
        sqlx::query(
            "UPDATE organizations
             SET locked_key = $1, recovery_locked_key = $2, recovery_public_key = $3,
                 recovery_created_at = $5, recovery_source = $6, recovery_notice_pending = $7
             WHERE id = $4",
        )
        .bind(relocked)
        .bind(recovery_locked)
        .bind(&new_recovery.public_key)
        .bind(id)
        .bind(recovery_at)
        .bind(recovery_source)
        .bind(recovery_notice)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        crate::audit::log_in_tx(&mut tx, &key, id, None, "master_key.recovered")
            .await
            .map_err(message)?;
        recovered.push(Renewed {
            name: readable_name(&key, id, row.get("name")),
            new_recovery_key: new_recovery.secret_display,
        });
    }
    // Rien n'est affiché avant le commit : une clé montrée pour un changement annulé ne servirait à rien
    tx.commit().await.map_err(db_error)?;
    Ok(recovered)
}

/// `clea new-recovery-key` : remplace la clé de secours de chaque organisation, en ouvrant la
/// clé de l'organisation avec la clé maîtresse. Pour une clé de secours perdue ou jamais notée.
/// Qui a la clé maîtresse et la base peut déjà tout ouvrir : cette commande ne donne aucun
/// pouvoir en plus. Elle n'est pas proposée dans l'interface web exprès : un mot de passe volé
/// ne doit pas suffire pour créer une clé de secours.
pub async fn new_recovery_key(db: &PgPool, master_key: &str) -> Result<Vec<Renewed>, String> {
    let mut tx = db.begin().await.map_err(db_error)?;
    let rows = sqlx::query("SELECT id, name, locked_key FROM organizations FOR UPDATE")
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
    if rows.is_empty() {
        return Err("Aucune organisation en base : la clé de secours est créée au setup.".into());
    }

    let mut renewed = Vec::new();
    for row in rows {
        let id: Uuid = row.get("id");
        let locked: Option<String> = row.get("locked_key");
        let locked =
            locked.ok_or("Organisation sans clé de chiffrement (base d'une ancienne bêta).")?;
        let key = keys::unlock_org_key(master_key, id, &locked).map_err(|_| {
            "La clé maîtresse n'ouvre pas la clé de l'organisation : vérifie APP_SECRET_KEY \
             ou APP_KEY_FILE (si elle est perdue, utilise clea recover)."
                .to_string()
        })?;
        let (new_recovery, recovery_locked) = renew_recovery(id, &key)?;
        let (recovery_at, recovery_source, recovery_notice) =
            crate::fields::seal_recovery_info(&key, id, "new-recovery-key", true)
                .map_err(message)?;
        sqlx::query(
            "UPDATE organizations
             SET recovery_locked_key = $1, recovery_public_key = $2, recovery_created_at = $4,
                 recovery_source = $5, recovery_notice_pending = $6
             WHERE id = $3",
        )
        .bind(recovery_locked)
        .bind(&new_recovery.public_key)
        .bind(id)
        .bind(recovery_at)
        .bind(recovery_source)
        .bind(recovery_notice)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        crate::audit::log_in_tx(&mut tx, &key, id, None, "recovery_key.recreated_by_host")
            .await
            .map_err(message)?;
        renewed.push(Renewed {
            name: readable_name(&key, id, row.get("name")),
            new_recovery_key: new_recovery.secret_display,
        });
    }
    // Comme pour recover : les nouvelles clés ne s'affichent qu'une fois enregistrées
    tx.commit().await.map_err(db_error)?;
    Ok(renewed)
}

/// `clea rotate-key` : reverrouille chaque clé d'organisation avec une nouvelle clé maîtresse,
/// tout ou rien. Les copies de secours ne dépendent pas de la clé maîtresse et restent telles quelles.
pub async fn rotate_key(
    db: &PgPool,
    current_key: &str,
    new_key_file: &str,
) -> Result<usize, String> {
    let source = "la nouvelle clé";
    let content = read_key_input(new_key_file, source)?;
    let new_key = Zeroizing::new(config::check_master_key(
        content.trim().to_string(),
        source,
    )?);
    if new_key.as_str() == current_key {
        return Err("La nouvelle clé est identique à la clé actuelle.".into());
    }

    let mut tx = db.begin().await.map_err(db_error)?;
    let rows = sqlx::query("SELECT id, locked_key FROM organizations FOR UPDATE")
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
    if rows.is_empty() {
        return Err(
            "Aucune organisation en base, rien à changer : mets directement la nouvelle \
                    clé dans APP_SECRET_KEY ou APP_KEY_FILE."
                .into(),
        );
    }

    for row in &rows {
        let id: Uuid = row.get("id");
        let locked: Option<String> = row.get("locked_key");
        let locked =
            locked.ok_or("Organisation sans clé de chiffrement (base d'une ancienne bêta).")?;
        let key = keys::unlock_org_key(current_key, id, &locked).map_err(|_| {
            "La clé maîtresse actuelle n'ouvre pas la clé de l'organisation : \
             vérifie APP_SECRET_KEY ou APP_KEY_FILE (si elle est perdue, utilise clea recover)."
                .to_string()
        })?;
        let relocked = keys::lock_org_key(&new_key, id, &key).map_err(message)?;
        sqlx::query("UPDATE organizations SET locked_key = $1 WHERE id = $2")
            .bind(relocked)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        crate::audit::log_in_tx(&mut tx, &key, id, None, "master_key.rotated")
            .await
            .map_err(message)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(rows.len())
}

/// Nouvelle paire de clés de secours, et la clé de l'organisation verrouillée pour elle.
fn renew_recovery(
    id: Uuid,
    key: &keys::OrgKey,
) -> Result<(recovery::NewRecoveryKey, String), String> {
    let new_recovery = recovery::generate();
    let locked = recovery::lock_for_recovery(&new_recovery.public_key, id, key).map_err(message)?;
    Ok((new_recovery, locked))
}

/// Lit une clé dans un fichier, ou sur l'entrée standard quand `path` vaut `-`.
pub fn read_key_input(path: &str, what: &str) -> Result<Zeroizing<String>, String> {
    let mut content = Zeroizing::new(String::new());
    let result = if path == "-" {
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut content).map(|_| ())
    } else {
        std::fs::read_to_string(path).map(|s| *content = s)
    };
    result.map_err(|e| format!("Lecture de {what} impossible ({path}) : {e}"))?;
    Ok(content)
}

pub fn message(e: AppError) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_commands() {
        assert!(matches!(parse(&args(&[])), Ok(Command::Serve)));
        assert!(matches!(parse(&args(&["help"])), Ok(Command::Help)));
        assert!(matches!(
            parse(&args(&["new-recovery-key"])),
            Ok(Command::NewRecoveryKey)
        ));
        assert!(
            matches!(parse(&args(&["recover", "k.txt"])), Ok(Command::Recover(f)) if f == "k.txt")
        );
        assert!(
            matches!(parse(&args(&["rotate-key", "k.txt"])), Ok(Command::RotateKey(f)) if f == "k.txt")
        );
        assert!(matches!(parse(&args(&["backup"])), Ok(Command::Backup)));
        assert!(matches!(parse(&args(&["console"])), Ok(Command::Console)));
        assert!(matches!(parse(&args(&["audit"])), Ok(Command::Audit)));
        assert!(matches!(
            parse(&args(&["update-check"])),
            Ok(Command::UpdateCheck)
        ));
        assert!(matches!(
            parse(&args(&["backup-verify"])),
            Ok(Command::BackupVerify)
        ));
        assert!(matches!(
            parse(&args(&["restore", "b.backup", "-"])),
            Ok(Command::Restore(b, k)) if b == "b.backup" && k == "-"
        ));
    }

    #[test]
    fn refuses_unknown_or_incomplete_commands() {
        assert!(parse(&args(&["recover"])).is_err());
        assert!(parse(&args(&["rotate-key"])).is_err());
        assert!(parse(&args(&["recover", "a", "b"])).is_err());
        assert!(parse(&args(&["serve"])).is_err());
        assert!(parse(&args(&["new-recovery-key", "k.txt"])).is_err());
        assert!(parse(&args(&["restore", "b.backup"])).is_err());
        assert!(parse(&args(&["backup", "x"])).is_err());
    }
}
