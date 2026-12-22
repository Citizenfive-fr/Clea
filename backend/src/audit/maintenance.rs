//! Conservation : purge des vieilles entrées et chaînage des entrées existantes au démarrage.

use super::*;

/// Durée de conservation d'une organisation (chiffrée), ou la valeur par défaut.
pub fn retention_months(
    key: &keys::OrgKey,
    org_id: Uuid,
    stored: Option<&str>,
) -> Result<u32, AppError> {
    let Some(stored) = stored else {
        return Ok(RETENTION_DEFAULT_MONTHS);
    };
    let months = fields::open(key, org_id, &fields::ORG_AUDIT_RETENTION, stored)?
        .parse::<u32>()
        .unwrap_or(RETENTION_DEFAULT_MONTHS);
    Ok(months.clamp(*RETENTION_MONTHS.start(), *RETENTION_MONTHS.end()))
}

/// La même date et heure `months` mois plus tôt. Un jour qui n'existe pas dans le mois
/// d'arrivée devient le dernier jour de ce mois (31 mars moins un mois = 28 ou 29 février).
pub(super) fn months_before(at: time::OffsetDateTime, months: u32) -> Option<time::OffsetDateTime> {
    let index =
        at.year() * 12 + i32::from(u8::from(at.month())) - 1 - i32::try_from(months).ok()?;
    let year = index.div_euclid(12);
    let month = time::Month::try_from(u8::try_from(index.rem_euclid(12) + 1).ok()?).ok()?;
    let day = at.day().min(month.length(year));
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    Some(at.replace_date(date))
}

/// Supprime les entrées plus anciennes que la durée de conservation, en partant des plus
/// anciennes et sans trou : la dernière empreinte supprimée devient le point de départ de
/// la chaîne. Appelée toutes les heures par le serveur.
pub async fn purge(db: &PgPool, master_key: &str) -> Result<usize, String> {
    let fail = |e: AppError| crate::cli::message(e);
    let db_fail = |e: sqlx::Error| format!("Purge du journal impossible : {e}");
    let orgs: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM organizations")
        .fetch_all(db)
        .await
        .map_err(db_fail)?;
    let mut removed = 0;
    for org_id in orgs {
        let mut tx = db.begin().await.map_err(db_fail)?;
        let org = sqlx::query(
            "SELECT locked_key, audit_retention_months FROM organizations WHERE id = $1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_fail)?;
        let Some(locked) = org.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, org_id, &locked).map_err(fail)?;
        let months = retention_months(
            &key,
            org_id,
            org.get::<Option<String>, _>("audit_retention_months")
                .as_deref(),
        )
        .map_err(fail)?;
        let Some(limit) = months_before(time::OffsetDateTime::now_utc(), months) else {
            continue;
        };
        let limit = fields::date_text(limit);

        let rows = sqlx::query(
            "SELECT id, seq, chain, created_at FROM audit_logs
             WHERE organization_id = $1 AND seq IS NOT NULL ORDER BY seq",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_fail)?;
        // Les plus anciennes d'abord, jusqu'à la première entrée encore à garder
        let mut expired: Vec<Uuid> = Vec::new();
        let mut anchor: Option<String> = None;
        for row in &rows {
            let id: Uuid = row.get("id");
            // Date illisible (entrée modifiée) : on s'arrête là, rien n'est supprimé au-delà
            let Ok(at) = fields::open(
                &key,
                id,
                &fields::AUDIT_CREATED_AT,
                &row.get::<String, _>("created_at"),
            ) else {
                tracing::warn!("Journal d'audit : entrée illisible, purge arrêtée avant elle");
                break;
            };
            if at.as_str() >= limit.as_str() {
                break;
            }
            expired.push(id);
            anchor = Some(format!(
                "{}:{}",
                row.get::<i64, _>("seq"),
                row.get::<String, _>("chain")
            ));
        }
        if expired.is_empty() {
            continue;
        }
        sqlx::query("DELETE FROM audit_logs WHERE id = ANY($1)")
            .bind(&expired)
            .execute(&mut *tx)
            .await
            .map_err(db_fail)?;
        sqlx::query("UPDATE organizations SET audit_chain_anchor = $2 WHERE id = $1")
            .bind(org_id)
            .bind(anchor)
            .execute(&mut *tx)
            .await
            .map_err(db_fail)?;
        tx.commit().await.map_err(db_fail)?;
        removed += expired.len();
    }
    Ok(removed)
}

/// Au démarrage : numérote et chaîne les entrées qui ne le sont pas encore (journal d'une
/// version précédente, ou sauvegarde ancienne restaurée), dans l'ordre de leur date.
pub async fn chain_existing(db: &PgPool, master_key: &str) -> Result<(), String> {
    let fail = |e: AppError| crate::cli::message(e);
    let db_fail = |e: sqlx::Error| format!("Chaînage du journal impossible : {e}");
    let orgs = sqlx::query("SELECT id, locked_key FROM organizations")
        .fetch_all(db)
        .await
        .map_err(db_fail)?;
    for org in orgs {
        let org_id: Uuid = org.get("id");
        let Some(locked) = org.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, org_id, &locked).map_err(fail)?;
        let mut tx = db.begin().await.map_err(db_fail)?;
        let anchor: Option<String> = sqlx::query_scalar(
            "SELECT audit_chain_anchor FROM organizations WHERE id = $1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_fail)?;
        let pending = sqlx::query(
            "SELECT id, user_id, resource_id, action, resource_type, created_at FROM audit_logs
             WHERE organization_id = $1 AND seq IS NULL",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_fail)?;
        if pending.is_empty() {
            continue;
        }
        let last: Option<(i64, String)> = sqlx::query_as(
            "SELECT seq, chain FROM audit_logs
             WHERE organization_id = $1 AND seq IS NOT NULL ORDER BY seq DESC LIMIT 1",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_fail)?;
        let (mut seq, mut prev) = last.unwrap_or_else(|| parse_anchor(anchor.as_deref()));

        // Dans l'ordre de leur date (déchiffrée)
        let mut dated = Vec::with_capacity(pending.len());
        for row in &pending {
            let id: Uuid = row.get("id");
            // Date illisible (entrée modifiée) : placée en tête, la chaîne la rend quand même
            // visible ; Cléa démarre malgré tout
            let at = fields::open(
                &key,
                id,
                &fields::AUDIT_CREATED_AT,
                &row.get::<String, _>("created_at"),
            )
            .unwrap_or_default();
            dated.push((at, row));
        }
        dated.sort_by(|a, b| a.0.cmp(&b.0));

        for (_, row) in dated {
            seq += 1;
            let action: String = row.get("action");
            let resource_type: Option<String> = row.get("resource_type");
            let created_at: String = row.get("created_at");
            let id: Uuid = row.get("id");
            let chain = link(
                &key,
                &prev,
                &Stored {
                    seq,
                    id,
                    user_id: row.get("user_id"),
                    resource_id: row.get("resource_id"),
                    action: &action,
                    resource_type: resource_type.as_deref(),
                    created_at: &created_at,
                },
            );
            sqlx::query("UPDATE audit_logs SET seq = $2, chain = $3 WHERE id = $1")
                .bind(id)
                .bind(seq)
                .bind(&chain)
                .execute(&mut *tx)
                .await
                .map_err(db_fail)?;
            prev = chain;
        }
        tx.commit().await.map_err(db_fail)?;
        tracing::info!("Journal d'audit chaîné ({} entrée(s))", pending.len());
    }
    Ok(())
}
