//! Sauvegardes automatiques : quand en faire une, et suppression de celles qui ont expiré.

use super::*;

/// Appelé toutes les 15 minutes par le serveur : fait une sauvegarde quand c'est l'heure, puis
/// supprime celles qui ont expiré. Les erreurs vont dans les logs, jamais aux visiteurs.
pub async fn scheduled(db: &PgPool, master_key: &str, dir: &Path) {
    let loaded = match db.acquire().await.map_err(db_error) {
        Ok(mut conn) => load_settings(&mut conn, master_key).await,
        Err(e) => Err(e),
    };
    let settings = match loaded {
        Ok(Loaded {
            public_key: Some(_),
            settings,
            ..
        }) => settings,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!("Sauvegardes : lecture des réglages impossible : {e}");
            return;
        }
    };
    let (frequency, month_day, week_day, last) = (
        settings.frequency,
        settings.month_day,
        settings.week_day,
        settings.last_backup_at,
    );
    if is_due(
        &frequency,
        month_day,
        week_day,
        last,
        OffsetDateTime::now_utc(),
    ) {
        match run(db, master_key, dir).await {
            Ok(m) => tracing::info!("Sauvegarde faite : {}", m.file),
            Err(e) => tracing::error!("Sauvegarde automatique échouée : {e}"),
        }
    }
    if let Err(e) = purge(db, master_key, dir).await {
        tracing::error!("Suppression des sauvegardes expirées échouée : {e}");
    }
}

/// Dit si une sauvegarde automatique est due. Quotidienne : compte depuis la dernière.
/// Hebdomadaire et mensuelle : due dès que le jour choisi (00:00 UTC) est arrivé sans sauvegarde depuis.
pub(super) fn is_due(
    frequency: &str,
    month_day: i32,
    week_day: i32,
    last: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> bool {
    match frequency {
        "daily" => last.is_none_or(|at| now - at >= Duration::days(1)),
        "weekly" => {
            let due = last_week_day(now, week_day.clamp(1, 7) as u32);
            last.is_none_or(|at| at < due)
        }
        "monthly" => {
            let due = last_month_day(now, month_day.clamp(1, 28) as u32);
            last.is_none_or(|at| at < due)
        }
        _ => false,
    }
}

/// Dernier `day` de la semaine (1 = lundi) à 00:00 UTC, au plus tard `now`.
pub(super) fn last_week_day(now: OffsetDateTime, day: u32) -> OffsetDateTime {
    let now = now.to_offset(time::UtcOffset::UTC);
    let today = u32::from(now.weekday().number_from_monday());
    let back = (today + 7 - day) % 7;
    let date = now.date() - Duration::days(back.into());
    date.midnight().assume_utc()
}

/// Dernier `day` du mois à 00:00 UTC, au plus tard `now`.
pub(super) fn last_month_day(now: OffsetDateTime, day: u32) -> OffsetDateTime {
    let now = now.to_offset(time::UtcOffset::UTC);
    let day = u8::try_from(day.clamp(1, 28)).expect("1 to 28 fits in a u8");
    let (mut year, mut month) = (now.year(), now.month());
    if now.day() < day {
        if month == time::Month::January {
            year -= 1;
        }
        month = month.previous();
    }
    time::Date::from_calendar_date(year, month, day)
        .expect("days 1 to 28 exist in every month")
        .midnight()
        .assume_utc()
}
