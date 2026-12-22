//! Commandes de l'hébergeur (`clea backup`, `clea recover`...), partagées par la ligne de
//! commande et la console. Chacune affiche son résultat et renvoie un message d'erreur en cas d'échec.

use sqlx::{PgConnection, PgPool};
use std::path::{Path, PathBuf};

use crate::{backup, cli, config::Config, keys};

/// Verrou consultatif tenu par le serveur en marche (« CLEA » en ASCII).
const SERVER_LOCK: i64 = 0x434C_4541;

/// Pris par le serveur au démarrage et gardé toute sa vie (la connexion ne retourne jamais dans
/// le pool). Les commandes qui demandent Cléa arrêté le vérifient.
pub async fn hold_server_lock(db: &PgPool) -> Option<PgConnection> {
    let mut conn = db.acquire().await.ok()?.detach();
    let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SERVER_LOCK)
        .fetch_one(&mut conn)
        .await
        .ok()?;
    if !taken {
        tracing::warn!("Une autre instance de Cléa semble déjà tourner sur cette base.");
    }
    Some(conn)
}

/// Dit si un serveur Cléa tourne sur cette base.
pub async fn server_running(db: &PgPool) -> Result<bool, String> {
    let mut conn = db.acquire().await.map_err(db_error)?;
    let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SERVER_LOCK)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_error)?;
    if free {
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(SERVER_LOCK)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
    }
    Ok(!free)
}

/// recover, rotate-key et restore changent les clés ou toute la base sous les pieds du serveur.
async fn ensure_server_stopped(db: &PgPool) -> Result<(), String> {
    if server_running(db).await? {
        return Err("Cléa tourne encore sur cette base : arrête-la d'abord \
                    (docker compose stop app), puis relance la commande."
            .into());
    }
    Ok(())
}

pub fn backup_dir(config: &Config) -> Result<PathBuf, String> {
    config
        .backup_dir
        .clone()
        .ok_or_else(|| "BACKUP_DIR n'est pas défini : indique le dossier des sauvegardes.".into())
}

pub async fn recover(db: &PgPool, config: &Config, file: &str) -> Result<(), String> {
    ensure_server_stopped(db).await?;
    let recovered = cli::recover(db, &config.master_key, file).await?;
    for org in &recovered {
        say(&format!(
            "Organisation « {} » : clé récupérée et enfermée avec la nouvelle clé maîtresse.",
            org.name
        ));
        print_new_recovery_key(&org.new_recovery_key);
    }
    let shred = if file == "-" {
        "shred -u <fichier>".to_string()
    } else {
        format!("shred -u {file}")
    };
    say(&format!(
        "Supprime maintenant le fichier de l'ancienne clé de secours ({shred}), \
         puis relance Cléa."
    ));
    if let Err(e) = keys::check_org_keys(db, &config.master_key).await {
        say(&format!(
            "Attention, une autre organisation ne s'ouvre pas avec cette clé maîtresse : {e}\n\
             Son propriétaire doit lancer clea recover avec sa propre clé de secours."
        ));
    }
    Ok(())
}

pub async fn rotate_key(db: &PgPool, config: &Config, file: &str) -> Result<(), String> {
    ensure_server_stopped(db).await?;
    let count = cli::rotate_key(db, &config.master_key, file).await?;
    say(&format!(
        "Clé maîtresse changée pour {count} organisation(s).\n\
         L'ancienne clé ne marche plus : mets la nouvelle dans APP_SECRET_KEY \
         ou APP_KEY_FILE, puis relance Cléa."
    ));
    Ok(())
}

pub async fn new_recovery_key(db: &PgPool, config: &Config) -> Result<(), String> {
    for org in &cli::new_recovery_key(db, &config.master_key).await? {
        say(&format!("Organisation « {} » :", org.name));
        print_new_recovery_key(&org.new_recovery_key);
    }
    Ok(())
}

/// Nombre d'entrées affichées par `clea audit`
const AUDIT_LIMIT: usize = 50;

/// `clea audit` : les dernières actions sensibles, déchiffrées avec la clé maîtresse, et
/// l'état de la chaîne du journal.
pub async fn audit(db: &PgPool, config: &Config) -> Result<(), String> {
    let journals = crate::audit::read(db, &config.master_key, AUDIT_LIMIT).await?;
    for (entries, integrity) in &journals {
        match integrity.broken_at {
            None if integrity.acknowledged.is_some() => {
                let a = integrity
                    .acknowledged
                    .as_ref()
                    .expect("vérifié juste avant");
                say(&format!(
                    "Journal intact depuis le constat de rupture du {} UTC par {} (la chaîne \
                     cassait à l'entrée n° {}).",
                    a.at.get(..16).unwrap_or(&a.at).replace('T', " "),
                    a.by.as_deref().unwrap_or(crate::audit::SERVER),
                    a.broken_seq
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "?".into())
                ))
            }
            None => say("Journal intact : aucune entrée supprimée, déplacée ou modifiée."),
            Some(0) => {
                say("Attention : des entrées ne sont pas chaînées. Relance Cléa pour les chaîner.")
            }
            Some(seq) => say(&format!(
                "ATTENTION : le journal a été modifié. La chaîne casse à l'entrée n° {seq} : \
                 une entrée a été supprimée, déplacée ou modifiée à cet endroit."
            )),
        }
        if entries.is_empty() {
            say("Le journal d'audit est vide.");
            continue;
        }
        say(&format!(
            "{} dernière(s) action(s), de la plus récente à la plus ancienne :",
            entries.len()
        ));
        for e in entries {
            // Date lisible : « 2026-11-29 22:55 UTC »
            let date = e
                .created_at
                .get(..16)
                .unwrap_or(&e.created_at)
                .replace('T', " ");
            let who = e.user.as_deref().unwrap_or(crate::audit::SERVER);
            println!(
                "  n° {:<5} {date} UTC  {}  par {who}",
                e.seq,
                crate::audit::label(&e.action)
            );
        }
        if let Some(last) = &integrity.last_chain {
            say(&format!(
                "Empreinte de la dernière entrée : {last}\n\
                 Note-la hors du serveur : si elle ne correspond plus un jour, des entrées \
                 récentes ont été supprimées."
            ));
        }
    }
    Ok(())
}

pub async fn backup(db: &PgPool, config: &Config) -> Result<(), String> {
    let dir = backup_dir(config)?;
    let made = backup::run(db, &config.master_key, &dir).await?;
    say(&format!(
        "Sauvegarde faite : {} ({} octets).",
        made.file, made.size
    ));
    match backup::purge(db, &config.master_key, &dir).await {
        Ok(0) => {}
        Ok(n) => say(&format!("{n} sauvegarde(s) expirée(s) supprimée(s).")),
        Err(e) => say(&format!(
            "Suppression des sauvegardes expirées échouée : {e}"
        )),
    }
    Ok(())
}

pub fn backup_verify(config: &Config) -> Result<(), String> {
    let backups = backup::list(&backup_dir(config)?)?;
    let problems = backup::problems(&backups);
    if !problems.is_empty() {
        return Err(format!(
            "Problèmes trouvés :\n{}",
            problems
                .iter()
                .map(|p| format!("- {p}"))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    say(&format!(
        "{} sauvegarde(s), toutes les empreintes sont bonnes.",
        backups.len()
    ));
    Ok(())
}

pub async fn restore(
    db: &PgPool,
    config: &Config,
    file: &Path,
    key_file: &str,
) -> Result<(), String> {
    ensure_server_stopped(db).await?;
    let secret = cli::read_key_input(key_file, "la clé de sauvegarde")?;
    let restored = backup::restore(db, &config.master_key, file, &secret).await?;
    say(&format!("Sauvegarde {} restaurée.", restored.file));
    if !restored.fingerprint_checked {
        say(
            "Attention : pas de fichier d'empreinte (.sha512) à côté de la sauvegarde. \
             Le déchiffrement a tout de même vérifié que le fichier n'était pas abîmé.",
        );
    }
    if !restored.master_key_opens {
        say(
            "Attention : la clé maîtresse actuelle n'ouvre pas la clé de l'organisation de \
             cette sauvegarde, Cléa refusera de démarrer. Remets l'ancienne clé maîtresse, \
             ou si elle est perdue, lance clea recover avec la clé de secours.",
        );
    }
    say(
        "Les sessions ne sont pas sauvegardées : tout le monde devra se reconnecter. \
         Relance Cléa.",
    );
    Ok(())
}

/// Affiche une fois une nouvelle clé de secours, avec ce qu'il faut en faire.
fn print_new_recovery_key(key: &str) {
    say(&format!(
        "\nL'ancienne clé de secours ne marche plus. Voici la nouvelle, affichée une seule \
         fois. Garde-la hors de ce serveur, imprimée et rangée dans un \
         endroit sûr. Ne la transmets à personne :\n\n{key}\n"
    ));
}

/// Désactivé le temps du passage du projet sur GitHub : interroger GitHub ferait contacter
/// un tiers par les serveurs des utilisateurs, à décider avant. Le remettre à `true` réactive
/// la recherche (et mettre à jour RELEASES_API / RELEASES_PAGE).
const UPDATE_CHECK_ENABLED: bool = false;
const RELEASES_SEEN_AT: &str = "https://github.com/Citizenfive-fr/Clea/releases";

/// Dernière version stable sur la forge (ni pré-version, ni brouillon).
const RELEASES_API: &str = "https://git.citizenfive.fr/api/v1/repos/Citizenfive-fr/Clea/releases\
                            ?draft=false&pre-release=false&limit=1";
const RELEASES_PAGE: &str = "https://git.citizenfive.fr/Citizenfive-fr/Clea/releases";

/// `clea update-check` : demande à la forge la dernière version stable, seulement quand
/// l'hébergeur la lance (jamais en arrière-plan). Rien n'est téléchargé ni installé.
/// Aussi anonyme que possible : pas de version (la comparaison se fait ici), pas de User-Agent,
/// pas de cookie. La forge voit quand même l'IP : HTTPS_PROXY est respecté pour passer par un proxy.
pub async fn update_check() -> Result<(), String> {
    let current = env!("CARGO_PKG_VERSION");
    if !UPDATE_CHECK_ENABLED {
        say(&format!(
            "La recherche de mise à jour est désactivée pour l'instant, le temps que le projet\n\
             change d'hébergement. Rien n'a été contacté. Tu as la version {current}.\n\
             Les nouvelles versions sont publiées ici : {RELEASES_SEEN_AT}"
        ));
        return Ok(());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let releases: serde_json::Value = client
        .get(RELEASES_API)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| "Impossible de joindre la forge (git.citizenfive.fr) : réessaie plus tard.")?
        .bytes()
        .await
        .ok()
        .and_then(|body| serde_json::from_slice(&body).ok())
        .ok_or("Réponse de la forge illisible.")?;

    // Le tag vient du réseau : seul un simple numéro de version est accepté et affiché
    let Some(tag) = releases[0]["tag_name"].as_str() else {
        say(&format!(
            "Aucune version stable publiée pour l'instant. Tu as la version {current}."
        ));
        return Ok(());
    };
    let latest = parse_version(tag).ok_or("Numéro de version inattendu sur la forge.")?;
    match parse_version(current) {
        Some(mine) if mine >= latest => say(&format!("Tu es à jour (version {current}).")),
        _ => say(&format!(
            "Nouvelle version stable : {}.{}.{} (tu as {current}).\n\
             Notes de version : {RELEASES_PAGE}/tag/v{}.{}.{}\n\
             Pour mettre à jour : docker compose pull, puis docker compose up -d.\n\
             Vérifie d'abord la signature de l'image (cosign verify, voir le wiki).",
            latest.0, latest.1, latest.2, latest.0, latest.1, latest.2
        )),
    }
    Ok(())
}

/// `v1.2.3` ou `1.2.3` -> (1, 2, 3). Les pré-versions (`1.2.3-beta`) sont refusées.
fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.strip_prefix('v').unwrap_or(text).split('.');
    let mut next = || parts.next()?.parse::<u64>().ok();
    let version = (next()?, next()?, next()?);
    parts.next().is_none().then_some(version)
}

/// Affiche un message avec la marge de la console, ligne par ligne.
fn say(text: &str) {
    for line in text.lines() {
        if line.is_empty() {
            println!();
        } else {
            println!("  {line}");
        }
    }
}

fn db_error(e: sqlx::Error) -> String {
    format!("Erreur de base de données : {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(parse_version("v0.10.2"), Some((0, 10, 2)));
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3)));
        assert!(parse_version("v0.10.0") > parse_version("v0.9.9"));
        assert_eq!(parse_version("v1.0.0-beta"), None);
        assert_eq!(parse_version("v1.0"), None);
        assert_eq!(parse_version("v1.0.0.1"), None);
        assert_eq!(parse_version("\x1b[31mv1.0.0"), None);
    }
}
