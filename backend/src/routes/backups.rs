//! Page Sauvegardes.
//!
//! Propriétaire : crée ou remplace la clé de sauvegarde, règle fréquence et conservation,
//! télécharge les fichiers. Admin : voit l'état et peut lancer une sauvegarde. Membre : rien.
//! La restauration ne se fait qu'en ligne de commande (`clea restore`), exprès.

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    audit, backup, error::AppError, password, ratelimit::ban_error, session::AuthSession,
    state::AppState,
};

const FREQUENCIES: &[&str] = &["daily", "weekly", "monthly", "manual"];

/// Réglages déchiffrés (voir backup::load_settings).
async fn load(state: &AppState) -> Result<backup::Loaded, AppError> {
    let mut conn = state.db.acquire().await?;
    backup::load_settings(&mut conn, &state.config.master_key)
        .await
        .map_err(|e| failed("Lecture des réglages des sauvegardes impossible", e))
}

fn require_manager(session: &AuthSession) -> Result<(), AppError> {
    if session.role == "member" {
        return Err(AppError::Forbidden("Accès refusé".into()));
    }
    Ok(())
}

fn require_owner(session: &AuthSession) -> Result<(), AppError> {
    if session.role != "owner" {
        return Err(AppError::Forbidden(
            "Réservé au propriétaire de l'organisation".into(),
        ));
    }
    Ok(())
}

fn backup_dir(state: &AppState) -> Result<&std::path::Path, AppError> {
    state.config.backup_dir.as_deref().ok_or_else(|| {
        AppError::BadRequest(
            "Les sauvegardes ne sont pas configurées sur ce serveur (BACKUP_DIR).".into(),
        )
    })
}

/// Les sauvegardes appartiennent à l'organisation qui a créé la clé de sauvegarde.
async fn check_organization(state: &AppState, session: &AuthSession) -> Result<(), AppError> {
    let org: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM backup_settings WHERE id = 1")
            .fetch_one(&state.db)
            .await?;
    match org {
        Some(id) if id != session.org_id => Err(AppError::Forbidden("Accès refusé".into())),
        _ => Ok(()),
    }
}

/// Écrit le détail dans les logs du serveur et donne un message simple à l'utilisateur.
fn failed(what: &str, detail: String) -> AppError {
    tracing::error!("{what} : {detail}");
    AppError::Conflict(format!(
        "{what}. Le détail est dans les journaux du serveur."
    ))
}

/// GET /api/backups
pub async fn status(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    require_manager(&session)?;
    check_organization(&state, &session).await?;
    let loaded = load(&state).await?;
    let settings = &loaded.settings;

    let mut body = json!({
        "configured": state.config.backup_dir.is_some(),
        "enabled": loaded.public_key.is_some(),
        "can_manage": session.role == "owner",
        "frequency": settings.frequency,
        "retention_days": settings.retention_days,
        "month_day": settings.month_day,
        "week_day": settings.week_day,
        "key_created_at": settings.key_created_at,
        "backups": [],
        "problems": [],
    });

    if let Some(dir) = state.config.backup_dir.as_deref() {
        let backups =
            backup::list(dir).map_err(|e| failed("Lecture des sauvegardes impossible", e))?;
        body["problems"] = json!(backup::problems(&backups));
        body["backups"] = json!(backups
            .iter()
            .rev()
            .map(|b| json!({
                "file": b.file,
                "at": b
                    .at
                    .format(time::macros::format_description!(
                        "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
                    ))
                    .unwrap_or_default(),
                "size": b.size,
                "fingerprint_ok": b.fingerprint == backup::Fingerprint::Valid,
            }))
            .collect::<Vec<_>>());
    }
    Ok(Json(body))
}

#[derive(Deserialize)]
pub struct KeyPayload {
    pub password: String,
}

/// POST /api/backups/key
/// Crée (ou remplace) la clé de sauvegarde. Demande le mot de passe. La clé est montrée une fois.
pub async fn create_key(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<KeyPayload>,
) -> Result<Json<Value>, AppError> {
    require_owner(&session)?;
    backup_dir(&state)?;
    check_organization(&state, &session).await?;
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;

    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(session.user_id)
        .fetch_one(&state.db)
        .await?;
    if !password::verify(&state, payload.password.clone(), Some(hash)).await? {
        state.reauth_limiter.record_failure(&limit_key);
        return Err(AppError::Unauthorized("Mot de passe incorrect".into()));
    }
    state.reauth_limiter.clear_failures(&limit_key);

    let new_key = backup::generate_key();
    let mut tx = state.db.begin().await?;
    // Ligne verrouillée : deux créations de clé ne se croisent pas
    sqlx::query("SELECT 1 FROM backup_settings WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let mut loaded = backup::load_settings(&mut tx, &state.config.master_key)
        .await
        .map_err(|e| failed("Lecture des réglages des sauvegardes impossible", e))?;
    let replaced = loaded.public_key.is_some();
    sqlx::query("UPDATE backup_settings SET public_key = $1, organization_id = $2 WHERE id = 1")
        .bind(&new_key.public_key)
        .bind(session.org_id)
        .execute(&mut *tx)
        .await?;
    // Réglages (jusque-là par défaut, en clair) chiffrés pour cette organisation
    loaded.settings.key_created_at = Some(crate::fields::now_text());
    backup::save_settings(
        &mut tx,
        &state.config.master_key,
        session.org_id,
        &loaded.settings,
    )
    .await
    .map_err(|e| failed("Enregistrement des réglages impossible", e))?;
    // Même transaction que le changement : pas de nouvelle clé sans sa trace
    crate::audit::log_in_tx(
        &mut tx,
        &crate::keys::org_key(&state, session.org_id).await?,
        session.org_id,
        Some(session.user_id),
        if replaced {
            "backup_key.replaced"
        } else {
            "backup_key.created"
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(
        json!({ "backup_key": new_key.secret_display.as_str() }),
    ))
}

#[derive(Deserialize)]
pub struct VerifyKeyPayload {
    pub backup_key: String,
}

/// POST /api/backups/key/verify
/// Dit si la clé tapée est la clé de sauvegarde actuelle, une ancienne encore utile à des
/// sauvegardes, ou ni l'une ni l'autre. Ne change rien.
pub async fn verify_key(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<VerifyKeyPayload>,
) -> Result<Json<Value>, AppError> {
    require_owner(&session)?;
    let dir = backup_dir(&state)?;
    check_organization(&state, &session).await?;
    let limit_key = session.user_id.to_string();
    state.reauth_limiter.check(&limit_key).map_err(ban_error)?;

    let typed = backup::BackupSecret::parse(&payload.backup_key)?.public_key();
    let current: Option<String> =
        sqlx::query_scalar("SELECT public_key FROM backup_settings WHERE id = 1")
            .fetch_one(&state.db)
            .await?;
    let used_by = backup::backups_using_key(dir, &typed)
        .map_err(|e| failed("Lecture des sauvegardes impossible", e))?;
    let status = if current.as_deref() == Some(typed.as_str()) {
        "current"
    } else if used_by > 0 {
        "old"
    } else {
        "unknown"
    };
    if status == "unknown" {
        state.reauth_limiter.record_failure(&limit_key);
    } else {
        state.reauth_limiter.clear_failures(&limit_key);
    }
    Ok(Json(json!({ "status": status, "backups": used_by })))
}

#[derive(Deserialize)]
pub struct SettingsPayload {
    pub frequency: String,
    pub retention_days: i32,
    pub month_day: i32,
    pub week_day: i32,
}

/// PUT /api/backups/settings
pub async fn update_settings(
    session: AuthSession,
    State(state): State<AppState>,
    Json(payload): Json<SettingsPayload>,
) -> Result<StatusCode, AppError> {
    require_owner(&session)?;
    check_organization(&state, &session).await?;
    if !FREQUENCIES.contains(&payload.frequency.as_str()) {
        return Err(AppError::BadRequest("Fréquence inconnue".into()));
    }
    if !(1..=3650).contains(&payload.retention_days) {
        return Err(AppError::BadRequest(
            "La durée de conservation va de 1 à 3650 jours".into(),
        ));
    }
    if !(1..=28).contains(&payload.month_day) {
        return Err(AppError::BadRequest("Le jour du mois va de 1 à 28".into()));
    }
    if !(1..=7).contains(&payload.week_day) {
        return Err(AppError::BadRequest("Jour de la semaine inconnu".into()));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT 1 FROM backup_settings WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let mut loaded = backup::load_settings(&mut tx, &state.config.master_key)
        .await
        .map_err(|e| failed("Lecture des réglages des sauvegardes impossible", e))?;
    // Réglages chiffrés pour l'organisation : elle devient celle des sauvegardes si aucune
    // ne l'était encore (check_organization a vérifié qu'aucune autre ne l'est)
    if loaded.org_id.is_none() {
        sqlx::query("UPDATE backup_settings SET organization_id = $1 WHERE id = 1")
            .bind(session.org_id)
            .execute(&mut *tx)
            .await?;
    }
    loaded.settings.frequency = payload.frequency;
    loaded.settings.retention_days = payload.retention_days;
    loaded.settings.month_day = payload.month_day;
    loaded.settings.week_day = payload.week_day;
    backup::save_settings(
        &mut tx,
        &state.config.master_key,
        session.org_id,
        &loaded.settings,
    )
    .await
    .map_err(|e| failed("Enregistrement des réglages impossible", e))?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/backups/run
/// Fait une sauvegarde maintenant, puis supprime celles qui ont expiré.
pub async fn run(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Value>, AppError> {
    require_manager(&session)?;
    let dir = backup_dir(&state)?;
    check_organization(&state, &session).await?;
    let loaded = load(&state).await?;
    if loaded.public_key.is_none() {
        return Err(AppError::BadRequest(
            "Les sauvegardes ne sont pas encore activées : le propriétaire doit d'abord \
             créer la clé de sauvegarde."
                .into(),
        ));
    }

    // Au plus une sauvegarde manuelle par minute
    let recent = loaded
        .settings
        .last_backup_at
        .is_some_and(|at| time::OffsetDateTime::now_utc() - at < time::Duration::minutes(1));
    if recent {
        return Err(AppError::TooManyRequests(
            "Une sauvegarde vient d'être faite. Réessaie dans une minute.".into(),
        ));
    }

    let made = backup::run(&state.db, &state.config.master_key, dir)
        .await
        .map_err(|e| failed("La sauvegarde a échoué", e))?;
    if let Err(e) = backup::purge(&state.db, &state.config.master_key, dir).await {
        tracing::error!("Suppression des sauvegardes expirées échouée : {e}");
    }
    audit::log(
        &state,
        session.org_id,
        Some(session.user_id),
        "backup.run_manual",
        None,
        None,
    )
    .await;
    Ok(Json(json!({ "file": made.file })))
}

/// GET /api/backups/files/{name}
/// Télécharge une sauvegarde ou son fichier d'empreinte (propriétaire seulement). La sauvegarde
/// reste chiffrée : pour la lire, il faut la clé de sauvegarde, qui n'est jamais sur le serveur.
pub async fn download(
    session: AuthSession,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Response, AppError> {
    require_owner(&session)?;
    let dir = backup_dir(&state)?;
    check_organization(&state, &session).await?;

    // Seulement une sauvegarde existante, ou son empreinte : jamais un autre fichier du dossier
    let backup_name = name.strip_suffix(".sha512").unwrap_or(&name);
    let exists = backup::is_backup_file_name(backup_name)
        && backup::list(dir)
            .map_err(|e| failed("Lecture des sauvegardes impossible", e))?
            .iter()
            .any(|b| b.file == backup_name);
    if !exists {
        return Err(AppError::NotFound("Sauvegarde introuvable".into()));
    }
    let data = std::fs::read(dir.join(&name))
        .map_err(|_| AppError::NotFound("Fichier introuvable".into()))?;

    if name == backup_name {
        audit::log(
            &state,
            session.org_id,
            Some(session.user_id),
            "backup.downloaded",
            None,
            None,
        )
        .await;
    }

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        data,
    )
        .into_response())
}
