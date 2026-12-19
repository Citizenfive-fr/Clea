mod audit;
mod backup;
mod cli;
mod commands;
mod config;
mod console;
mod error;
mod fields;
mod keys;
mod org_settings;
mod password;
mod ratelimit;
mod recovery;
mod router;
mod routes;
mod session;
mod state;
mod validation;

use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
use tracing_subscriber::{filter::Targets, prelude::*};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = cli::parse(&args).unwrap_or_else(|usage| {
        eprintln!("{usage}");
        std::process::exit(2);
    });

    // Niveau des logs : RUST_LOG s'il est valide (ex. « debug » ou « clea=debug,sqlx=warn »),
    // sinon info pour le serveur et warn pour la console (son écran reste lisible).
    let default_level = if matches!(command, cli::Command::Console) {
        tracing::Level::WARN
    } else {
        tracing::Level::INFO
    };
    let filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| v.parse::<Targets>().ok())
        .unwrap_or_else(|| Targets::new().with_default(default_level));
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(filter)
        .init();
    dotenvy::dotenv().ok();
    if let cli::Command::Help = command {
        println!("{}", cli::USAGE);
        return;
    }
    // N'a besoin ni de la base ni des clés
    if let cli::Command::UpdateCheck = command {
        if let Err(e) = commands::update_check().await {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }

    let config = config::Config::from_env().unwrap_or_else(|e| {
        tracing::error!("{}", e);
        std::process::exit(1);
    });

    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Connexion PostgreSQL échouée : {}", e);
            std::process::exit(1);
        });

    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Migrations échouées : {}", e);
            std::process::exit(1);
        });

    let result = match command {
        cli::Command::Recover(file) => commands::recover(&db, &config, &file).await,
        cli::Command::RotateKey(file) => commands::rotate_key(&db, &config, &file).await,
        cli::Command::NewRecoveryKey => commands::new_recovery_key(&db, &config).await,
        cli::Command::Backup => commands::backup(&db, &config).await,
        cli::Command::BackupVerify => commands::backup_verify(&config),
        cli::Command::Audit => commands::audit(&db, &config).await,
        cli::Command::Restore(file, key_file) => {
            commands::restore(&db, &config, std::path::Path::new(&file), &key_file).await
        }
        cli::Command::Console => {
            console::run(&db, &config).await;
            Ok(())
        }
        cli::Command::Serve | cli::Command::Help | cli::Command::UpdateCheck => {
            serve(db, config).await
        }
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

async fn serve(db: sqlx::PgPool, config: config::Config) -> Result<(), String> {
    keys::check_org_keys(&db, &config.master_key).await?;
    org_settings::encrypt_plain_fields(&db, &config.master_key).await?;
    fields::encrypt_existing(&db, &config.master_key).await?;
    backup::seal_settings(&db, &config.master_key).await?;
    audit::chain_existing(&db, &config.master_key).await?;
    // Gardé jusqu'à l'arrêt du serveur : dit aux commandes de l'hébergeur que Cléa tourne
    let _server_lock = commands::hold_server_lock(&db).await;

    tracing::info!("Base de données prête");

    // Tâche de fond : nettoie les sessions expirées et les vieilles entrées d'audit toutes les heures
    let db_cleanup = db.clone();
    let master_key_cleanup = config.master_key.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            if let Err(e) = sqlx::query("DELETE FROM invitations WHERE expires_at < now()")
                .execute(&db_cleanup)
                .await
            {
                tracing::warn!("Erreur nettoyage invitations : {}", e);
            }
            match sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
                .execute(&db_cleanup)
                .await
            {
                Ok(r) => tracing::debug!("Sessions expirées supprimées : {}", r.rows_affected()),
                Err(e) => tracing::warn!("Erreur nettoyage sessions : {}", e),
            }
            match audit::purge(&db_cleanup, &master_key_cleanup).await {
                Ok(0) => {}
                Ok(n) => {
                    tracing::info!("Journal d'audit : {n} entrée(s) trop ancienne(s) supprimée(s)")
                }
                Err(e) => tracing::warn!("Purge du journal d'audit échouée : {e}"),
            }
        }
    });

    // Tâche de fond : sauvegardes programmées et suppression de celles qui ont expiré
    if let Some(dir) = config.backup_dir.clone() {
        let db_backup = db.clone();
        let master_key = config.master_key.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(900));
            loop {
                interval.tick().await;
                backup::scheduled(&db_backup, &master_key, &dir).await;
            }
        });
    }

    let state = state::AppState::new(db, config);

    // Tâche de fond : purge les entrées expirées des limiteurs et les jetons 2FA en attente
    let purge_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            purge_state.login_ip_limiter.purge();
            purge_state.login_email_limiter.purge();
            purge_state.totp_user_limiter.purge();
            purge_state.reauth_limiter.purge();
            purge_state
                .pending_2fa
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|_, (_, created, _)| created.elapsed().as_secs() < 300);
        }
    });

    let app = router::build(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    tracing::info!("Cléa écoute sur http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Impossible d'écouter sur {addr} : {e}"))?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| format!("Arrêt du serveur sur erreur : {e}"))
}
