//! Lecture du journal : filtres, vérification de la chaîne, constats de rupture.

use super::*;

/// Personne recherchée dans le journal.
#[derive(Clone, Copy)]
pub enum Person {
    /// Un compte de l'organisation
    Account(Uuid),
    /// Échecs de connexion avec un email qui ne correspond à aucun compte
    Unknown,
    /// Actions du serveur (commandes de l'hébergeur)
    Server,
}

/// Filtres de lecture du journal. Dates et heures dans le fuseau de la personne qui lit
/// (`utc_offset_minutes`, comme `Date.getTimezoneOffset()` en JavaScript : UTC = local + décalage).
#[derive(Default, Clone)]
pub struct Filter {
    /// Entrées plus anciennes que ce numéro (page suivante)
    pub before: Option<i64>,
    pub date_from: Option<time::Date>,
    pub date_to: Option<time::Date>,
    /// Heure de début, incluse, et de fin, exclue (0 à 23). « De 22 à 6 » passe minuit.
    pub hour_from: Option<u32>,
    pub hour_to: Option<u32>,
    pub person: Option<Person>,
    pub utc_offset_minutes: i32,
    /// Début de l'empreinte cherchée (hexadécimal, en minuscules)
    pub chain_prefix: Option<String>,
}

impl Filter {
    fn has_time(&self) -> bool {
        self.date_from.is_some()
            || self.date_to.is_some()
            || self.hour_from.is_some()
            || self.hour_to.is_some()
    }

    /// L'heure locale `hour` est-elle dans la plage demandée ?
    pub(super) fn hour_matches(&self, hour: u32) -> bool {
        match (self.hour_from, self.hour_to) {
            (Some(from), Some(to)) if from < to => (from..to).contains(&hour),
            (Some(from), Some(to)) if from > to => hour >= from || hour < to,
            (Some(from), None) => hour >= from,
            (None, Some(to)) => hour < to,
            _ => true,
        }
    }

    pub(super) fn time_matches(&self, created_at: &str) -> bool {
        if !self.has_time() {
            return true;
        }
        let Ok(at) =
            time::OffsetDateTime::parse(created_at, &time::format_description::well_known::Rfc3339)
        else {
            return false;
        };
        let utc = at.to_offset(time::UtcOffset::UTC);
        let Some(local) = utc.checked_sub(time::Duration::minutes(self.utc_offset_minutes.into()))
        else {
            return false;
        };
        let date = local.date();
        self.date_from.is_none_or(|d| date >= d)
            && self.date_to.is_none_or(|d| date <= d)
            && self.hour_matches(local.hour().into())
    }

    pub(super) fn chain_matches(&self, chain: Option<&str>) -> bool {
        match &self.chain_prefix {
            None => true,
            Some(prefix) => chain.is_some_and(|c| c.starts_with(prefix.as_str())),
        }
    }

    pub(super) fn person_matches(&self, user_id: Option<Uuid>, action: &str) -> bool {
        match self.person {
            None => true,
            Some(Person::Account(id)) => user_id == Some(id),
            Some(Person::Unknown) => action == "auth.login_unknown",
            Some(Person::Server) => user_id.is_none() && action != "auth.login_unknown",
        }
    }
}

/// Une entrée déchiffrée du journal.
pub struct ReadEntry {
    pub seq: i64,
    /// Empreinte chaînée de l'entrée
    pub chain: Option<String>,
    /// L'entrée est à sa place et n'a pas été modifiée
    pub intact: bool,
    pub created_at: String,
    pub action: String,
    /// Nom de la personne (ou son email) ; `None` : action du serveur ; « compte supprimé »
    /// si le compte n'existe plus
    pub user: Option<String>,
}

/// État de la chaîne d'une organisation.
pub struct Integrity {
    /// Numéro de la première entrée où la chaîne casse sans avoir été constatée
    pub broken_at: Option<i64>,
    /// Dernier constat de rupture, s'il couvre au moins une rupture
    pub acknowledged: Option<Acknowledged>,
    /// Empreinte de la dernière entrée : à noter ailleurs pour repérer plus tard une
    /// suppression des dernières entrées
    pub last_chain: Option<String>,
}

/// Constat d'une rupture par la personne propriétaire.
pub struct Acknowledged {
    /// Numéro de l'entrée où la chaîne cassait au moment du constat
    pub broken_seq: Option<i64>,
    pub at: String,
    pub by: Option<String>,
}

/// Nom affiché pour le compte d'une entrée (colonnes `user_id`, `account_id`, `username`,
/// `email` de la requête de lecture).
fn account_name(
    key: &keys::OrgKey,
    row: &sqlx::postgres::PgRow,
) -> Result<Option<String>, AppError> {
    Ok(
        match (
            row.get::<Option<Uuid>, _>("user_id"),
            row.get::<Option<Uuid>, _>("account_id"),
        ) {
            (None, _) => None,
            (Some(_), None) => Some(DELETED_ACCOUNT.to_string()),
            (Some(_), Some(account)) => Some(
                match fields::open_opt(
                    key,
                    account,
                    &fields::USER_USERNAME,
                    row.get::<Option<String>, _>("username").as_deref(),
                )? {
                    Some(name) => name,
                    None => fields::open(
                        key,
                        account,
                        &fields::USER_EMAIL,
                        &row.get::<String, _>("email"),
                    )?,
                },
            ),
        },
    )
}

/// Vérifie la chaîne dans l'ordre des numéros. Renvoie, pour chaque entrée (même ordre que
/// `rows`), si elle est intacte, et les numéros où la chaîne casse (0 = entrée non chaînée).
/// La croix se place sur l'entrée où la chaîne casse : les suivantes se vérifient à partir de
/// leur propre prédécesseur.
fn verify_chain(
    key: &keys::OrgKey,
    anchor: Option<&str>,
    rows: &[sqlx::postgres::PgRow],
) -> (Vec<bool>, Vec<i64>) {
    let mut breaks: Vec<i64> = Vec::new();
    let mut intact = vec![false; rows.len()];
    let (anchor_seq, anchor_chain) = parse_anchor(anchor);
    let mut prev = anchor_chain;
    let mut expected_seq = anchor_seq + 1;
    for (index, row) in rows.iter().enumerate() {
        let seq: Option<i64> = row.get("seq");
        let chain: Option<String> = row.get("chain");
        let (Some(seq), Some(chain)) = (seq, chain) else {
            breaks.push(0);
            continue;
        };
        let consecutive = seq == expected_seq;
        let action: String = row.get("action");
        let resource_type: Option<String> = row.get("resource_type");
        let created_at: String = row.get("created_at");
        let computed = link(
            key,
            &prev,
            &Stored {
                seq,
                id: row.get("id"),
                user_id: row.get("user_id"),
                resource_id: row.get("resource_id"),
                action: &action,
                resource_type: resource_type.as_deref(),
                created_at: &created_at,
            },
        );
        intact[index] = consecutive && computed == chain;
        if !intact[index] {
            breaks.push(seq);
        }
        prev = chain;
        expected_seq = seq + 1;
    }
    (intact, breaks)
}

/// Le journal d'une organisation, déchiffré, du plus récent au plus ancien, avec l'état de
/// sa chaîne. `limit` : nombre d'entrées rendues au plus (la vérification porte sur tout).
pub async fn read_org(
    db: &PgPool,
    key: &keys::OrgKey,
    org_id: Uuid,
    limit: usize,
    filter: &Filter,
) -> Result<(Vec<ReadEntry>, Integrity), AppError> {
    let anchor: Option<String> =
        sqlx::query_scalar("SELECT audit_chain_anchor FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_one(db)
            .await?;
    let rows = sqlx::query(
        "SELECT a.id, a.seq, a.chain, a.user_id, a.resource_id, a.action, a.resource_type,
                a.created_at, u.id AS account_id, u.username, u.email
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.user_id
         WHERE a.organization_id = $1
         ORDER BY a.seq",
    )
    .bind(org_id)
    .fetch_all(db)
    .await?;

    let (intact, breaks) = verify_chain(key, anchor.as_deref(), &rows);
    let last_chain = rows
        .last()
        .and_then(|r| r.get::<Option<String>, _>("chain"));

    // Constats de rupture : une entrée de constat intacte couvre toutes les ruptures qui la
    // précèdent. Une rupture après le dernier constat redéclenche l'alerte.
    let mut ack_seq = 0;
    let mut acknowledged = None;
    for (row, ok) in rows.iter().zip(&intact) {
        if !ok {
            continue;
        }
        let id: Uuid = row.get("id");
        let is_ack = fields::open(
            key,
            id,
            &fields::AUDIT_ACTION,
            &row.get::<String, _>("action"),
        )
        .is_ok_and(|a| a == ACK_ACTION);
        if !is_ack {
            continue;
        }
        ack_seq = row.get::<Option<i64>, _>("seq").unwrap_or(0);
        acknowledged = Some(Acknowledged {
            broken_seq: fields::open_opt(
                key,
                id,
                &fields::AUDIT_RESOURCE_TYPE,
                row.get::<Option<String>, _>("resource_type").as_deref(),
            )
            .ok()
            .flatten()
            .and_then(|s| s.parse().ok()),
            at: fields::open(
                key,
                id,
                &fields::AUDIT_CREATED_AT,
                &row.get::<String, _>("created_at"),
            )
            .unwrap_or_default(),
            by: account_name(key, row).ok().flatten(),
        });
    }
    // Entrée non chaînée (0) : jamais couverte par un constat
    let broken_at = breaks.iter().copied().find(|&s| s == 0 || s > ack_seq);
    let acknowledged = acknowledged.filter(|_| breaks.iter().any(|&s| s != 0 && s <= ack_seq));

    // Une entrée modifiée dans la base ne s'ouvre plus (valeur liée à sa ligne) : on l'affiche
    // comme illisible au lieu d'échouer, la chaîne cassée signale déjà la modification
    const UNREADABLE: &str = "(illisible : entrée modifiée)";
    let mut entries = Vec::new();
    // Page demandée : les entrées avant le numéro `before` qui passent les filtres, du plus
    // récent au plus ancien (la vérification de la chaîne porte sur tout le journal)
    let candidates = rows.iter().zip(intact).rev().filter(|(r, _)| {
        filter
            .before
            .is_none_or(|b| r.get::<Option<i64>, _>("seq").unwrap_or(0) < b)
    });
    for (row, row_intact) in candidates {
        if entries.len() >= limit {
            break;
        }
        let id: Uuid = row.get("id");
        let user = account_name(key, row).unwrap_or_else(|_| Some(UNREADABLE.to_string()));
        let open = |field: &fields::Field, column: &str| {
            fields::open(key, id, field, &row.get::<String, _>(column))
                .unwrap_or_else(|_| UNREADABLE.to_string())
        };
        let action = open(&fields::AUDIT_ACTION, "action");
        let created_at = open(&fields::AUDIT_CREATED_AT, "created_at");
        if !filter.person_matches(row.get("user_id"), &action)
            || !filter.time_matches(&created_at)
            || !filter.chain_matches(row.get::<Option<String>, _>("chain").as_deref())
        {
            continue;
        }
        // Échec avec un email inconnu : une personne a essayé, pas le serveur
        let user = if action == "auth.login_unknown" {
            Some(UNKNOWN_PERSON.to_string())
        } else {
            user
        };
        entries.push(ReadEntry {
            seq: row.get::<Option<i64>, _>("seq").unwrap_or(0),
            chain: row.get("chain"),
            intact: row_intact,
            created_at,
            action,
            user,
        });
    }
    Ok((
        entries,
        Integrity {
            broken_at,
            acknowledged,
            last_chain,
        },
    ))
}

/// Constat d'une rupture par la personne propriétaire : une entrée chaînée qui couvre toutes
/// les ruptures qui la précèdent. Renvoie le numéro de l'entrée où la chaîne cassait.
pub async fn acknowledge_break(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<i64, AppError> {
    let key = keys::org_key(state, org_id).await?;
    let (_, integrity) = read_org(&state.db, &key, org_id, 0, &Filter::default()).await?;
    let Some(broken_seq) = integrity.broken_at else {
        return Err(AppError::BadRequest(
            "Le journal est intact : il n'y a pas de rupture à constater.".into(),
        ));
    };
    let mut tx = state.db.begin().await?;
    append(
        &mut tx,
        &key,
        org_id,
        Some(user_id),
        ACK_ACTION,
        Some(&broken_seq.to_string()),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(broken_seq)
}

/// Le journal de chaque organisation, déchiffré avec la clé maîtresse (pour `clea audit`).
pub async fn read(
    db: &PgPool,
    master_key: &str,
    limit: usize,
) -> Result<Vec<(Vec<ReadEntry>, Integrity)>, String> {
    let orgs = sqlx::query("SELECT id, locked_key FROM organizations")
        .fetch_all(db)
        .await
        .map_err(|e| format!("Lecture des organisations impossible : {e}"))?;
    let mut journals = Vec::new();
    for org in orgs {
        let org_id: Uuid = org.get("id");
        let Some(locked) = org.get::<Option<String>, _>("locked_key") else {
            continue;
        };
        let key = keys::unlock_org_key(master_key, org_id, &locked).map_err(crate::cli::message)?;
        journals.push(
            read_org(db, &key, org_id, limit, &Filter::default())
                .await
                .map_err(crate::cli::message)?,
        );
    }
    Ok(journals)
}
