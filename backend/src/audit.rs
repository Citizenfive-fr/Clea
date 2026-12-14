//! Journal d'audit : les actions sensibles (comptes, clés, réglages), jamais le contenu.
//!
//! - Chiffré avec la clé de l'organisation (issue #13) : l'action, le type de ressource et
//!   la date. Restent en clair les identifiants, le numéro d'ordre et l'empreinte chaînée.
//! - Chaîné : chaque entrée porte un numéro (`seq`) et une empreinte (`chain`) calculée
//!   avec l'empreinte de l'entrée précédente. Une entrée supprimée, déplacée ou modifiée
//!   casse la chaîne, et `verify` le signale. L'empreinte est un HMAC sous une clé tirée de
//!   la clé de l'organisation : avoir accès à la base ne suffit pas pour refaire la chaîne.
//! - Purgé : les entrées plus anciennes que la durée de conservation sont supprimées ; la
//!   dernière empreinte supprimée devient le point de départ (`audit_chain_anchor`).
//! - Lu par la personne propriétaire (page Administration, clé de l'organisation) et par
//!   l'hébergeur (`clea audit`, clé maîtresse).

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{error::AppError, fields, keys, state::AppState};

/// Mentions du système dans la colonne « Personne », entre parenthèses pour ne jamais être
/// confondues avec un nom (ces noms sont d'ailleurs refusés, voir validation::username)
pub const UNKNOWN_PERSON: &str = "(personne inconnue)";
pub const SERVER: &str = "(serveur)";
pub const DELETED_ACCOUNT: &str = "(compte supprimé)";

/// Action du constat de rupture : couvre toutes les ruptures qui la précèdent dans la chaîne
const ACK_ACTION: &str = "audit.break_acknowledged";

/// Usage de l'empreinte chaînée (voir fields::index)
const CHAIN_PURPOSE: &str = "audit_logs.chain";

/// Conservation du journal, en mois : par défaut et bornes (réglable dans Administration)
pub const RETENTION_DEFAULT_MONTHS: u32 = 6;
pub const RETENTION_MONTHS: std::ops::RangeInclusive<u32> = 1..=36;

/// Libellé lisible d'une action, pour l'affichage. Une action inconnue garde son code.
pub fn label(action: &str) -> &str {
    match action {
        "auth.login" => "Connexion",
        "auth.login_2fa" => "Connexion avec double authentification",
        "auth.login_failed" => "Échec de connexion : mot de passe incorrect",
        "auth.login_unknown" => "Échec de connexion : compte inconnu",
        "audit.break_acknowledged" => "Rupture de la chaîne du journal constatée",
        "auth.2fa_failed" => "Échec de connexion : code de double authentification incorrect",
        "auth.2fa_replayed" => "Échec de connexion : code de double authentification déjà utilisé",
        "auth.logout" => "Déconnexion",
        "auth.password_change" => "Mot de passe changé",
        "auth.2fa_enabled" => "Double authentification activée",
        "auth.2fa_disabled" => "Double authentification désactivée",
        "invitation.create" => "Invitation envoyée",
        "invitation.accept" => "Invitation acceptée",
        "user.delete" => "Compte supprimé",
        "user.logout_sessions" => "Compte déconnecté de force",
        "organization.settings_update" => "Réglages de l'organisation modifiés",
        "backup_key.created" => "Clé de sauvegarde créée",
        "backup_key.replaced" => "Clé de sauvegarde remplacée",
        "backup.run_manual" => "Sauvegarde lancée à la main",
        "backup.downloaded" => "Sauvegarde téléchargée",
        "recovery_key.replaced" => "Clé de secours remplacée",
        "recovery_key.recreated_by_host" => "Clé de secours recréée sur le serveur",
        "master_key.rotated" => "Clé maîtresse changée",
        "master_key.recovered" => "Clé maîtresse récupérée avec la clé de secours",
        other => other,
    }
}

/// Point de départ de la chaîne : numéro et empreinte de la dernière entrée purgée
/// (« 12:ab34… »), ou (0, "") si rien n'a encore été purgé. La première entrée du journal
/// doit porter le numéro suivant : supprimer les plus anciennes casse donc aussi la chaîne.
fn parse_anchor(anchor: Option<&str>) -> (i64, String) {
    anchor
        .and_then(|a| a.split_once(':'))
        .and_then(|(seq, chain)| Some((seq.parse().ok()?, chain.to_string())))
        .unwrap_or((0, String::new()))
}

/// Contenu d'une entrée tel qu'enregistré (valeurs chiffrées), qui entre dans l'empreinte.
#[derive(Clone, Copy)]
struct Stored<'a> {
    seq: i64,
    id: Uuid,
    user_id: Option<Uuid>,
    resource_id: Option<Uuid>,
    action: &'a str,
    resource_type: Option<&'a str>,
    created_at: &'a str,
}

/// Empreinte d'une entrée, liée à celle de l'entrée précédente (`prev`, vide au départ).
fn link(key: &keys::OrgKey, prev: &str, e: &Stored) -> String {
    let opt = |id: Option<Uuid>| id.map(|u| u.to_string()).unwrap_or_default();
    let message = format!(
        "{prev}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        e.seq,
        e.id,
        opt(e.user_id),
        opt(e.resource_id),
        e.action,
        e.resource_type.unwrap_or_default(),
        e.created_at
    );
    fields::index(key, CHAIN_PURPOSE, &message)
}

/// Ajoute une entrée en fin de chaîne. La ligne de l'organisation est verrouillée : deux
/// entrées ne peuvent pas prendre le même numéro.
async fn append(
    conn: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
) -> Result<(), AppError> {
    let anchor: Option<String> =
        sqlx::query_scalar("SELECT audit_chain_anchor FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(org_id)
            .fetch_one(&mut *conn)
            .await?;
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, chain FROM audit_logs
         WHERE organization_id = $1 AND seq IS NOT NULL
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(&mut *conn)
    .await?;
    let (prev_seq, prev_chain) = match last {
        Some((seq, chain)) => (seq, chain),
        None => parse_anchor(anchor.as_deref()),
    };

    let id = Uuid::new_v4();
    let action = fields::seal(key, id, &fields::AUDIT_ACTION, action)?;
    let resource_type = resource_type
        .map(|r| fields::seal(key, id, &fields::AUDIT_RESOURCE_TYPE, r))
        .transpose()?;
    let created_at = fields::seal(key, id, &fields::AUDIT_CREATED_AT, &fields::now_text())?;
    let seq = prev_seq + 1;
    let chain = link(
        key,
        &prev_chain,
        &Stored {
            seq,
            id,
            user_id,
            resource_id,
            action: &action,
            resource_type: resource_type.as_deref(),
            created_at: &created_at,
        },
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, organization_id, user_id, action, resource_type, resource_id,
                                 created_at, seq, chain)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(org_id)
    .bind(user_id)
    .bind(&action)
    .bind(&resource_type)
    .bind(resource_id)
    .bind(&created_at)
    .bind(seq)
    .bind(&chain)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn log(
    state: &AppState,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
) {
    let result = async {
        let key = keys::org_key(state, org_id).await?;
        let mut tx = state.db.begin().await?;
        append(
            &mut tx,
            &key,
            org_id,
            user_id,
            action,
            resource_type,
            resource_id,
        )
        .await?;
        tx.commit().await?;
        Ok::<_, AppError>(())
    }
    .await;
    // Never block the main flow, but do not fail silently either
    if let Err(e) = result {
        tracing::warn!("Écriture du journal d'audit échouée : {e:?}");
    }
}

/// Comme `log`, mais écrite en arrière-plan : la réponse n'attend pas. Pour les échecs de
/// connexion, dont le temps de réponse ne doit pas révéler qu'un compte existe.
pub fn log_in_background(state: &AppState, org_id: Uuid, user_id: Uuid, action: &'static str) {
    let state = state.clone();
    tokio::spawn(async move {
        log(&state, org_id, Some(user_id), action, None, None).await;
    });
}

/// Échec de connexion avec un email qui ne correspond à aucun compte. Rien de ce qui a été
/// tapé n'est noté (on tape parfois son mot de passe dans le champ email) : seulement le
/// fait, dans le journal de l'organisation de l'instance. S'il y en a plusieurs, on ne sait
/// pas laquelle prévenir : l'échec va seulement dans les journaux techniques du serveur.
pub fn log_unknown_login(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let orgs: Vec<Uuid> = match sqlx::query_scalar("SELECT id FROM organizations LIMIT 2")
            .fetch_all(&state.db)
            .await
        {
            Ok(orgs) => orgs,
            Err(e) => {
                tracing::warn!("Écriture du journal d'audit échouée : {e}");
                return;
            }
        };
        match orgs.as_slice() {
            [org_id] => log(&state, *org_id, None, "auth.login_unknown", None, None).await,
            _ => tracing::info!("Échec de connexion : compte inconnu"),
        }
    });
}

/// Entrée écrite dans la même transaction qu'un changement (clé de sauvegarde, clé de
/// secours, commandes du serveur) : pas de changement sans sa trace.
pub async fn log_in_tx(
    tx: &mut sqlx::PgConnection,
    key: &keys::OrgKey,
    org_id: Uuid,
    user_id: Option<Uuid>,
    action: &str,
) -> Result<(), AppError> {
    append(tx, key, org_id, user_id, action, None, None).await
}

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
    fn hour_matches(&self, hour: u32) -> bool {
        match (self.hour_from, self.hour_to) {
            (Some(from), Some(to)) if from < to => (from..to).contains(&hour),
            (Some(from), Some(to)) if from > to => hour >= from || hour < to,
            (Some(from), None) => hour >= from,
            (None, Some(to)) => hour < to,
            _ => true,
        }
    }

    fn time_matches(&self, created_at: &str) -> bool {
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

    fn chain_matches(&self, chain: Option<&str>) -> bool {
        match &self.chain_prefix {
            None => true,
            Some(prefix) => chain.is_some_and(|c| c.starts_with(prefix.as_str())),
        }
    }

    fn person_matches(&self, user_id: Option<Uuid>, action: &str) -> bool {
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

    // Vérification de la chaîne, dans l'ordre des numéros
    // Résultat par entrée (même ordre que `rows`) : la croix se place sur l'entrée où la
    // chaîne casse, les suivantes se vérifient à partir de leur propre prédécesseur
    let mut breaks: Vec<i64> = Vec::new();
    let mut intact = vec![false; rows.len()];
    let (anchor_seq, anchor_chain) = parse_anchor(anchor.as_deref());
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
fn months_before(at: time::OffsetDateTime, months: u32) -> Option<time::OffsetDateTime> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(seq: i64, action: &str) -> (Uuid, String) {
        (Uuid::from_u128(seq as u128), action.to_string())
    }

    #[test]
    fn months_before_keeps_the_day_or_takes_the_last_one() {
        use time::macros::datetime;
        let m = |at, n| months_before(at, n).unwrap();
        assert_eq!(
            m(datetime!(2026-12-14 10:30 UTC), 1),
            datetime!(2026-11-14 10:30 UTC)
        );
        assert_eq!(
            m(datetime!(2027-01-15 00:00 UTC), 1),
            datetime!(2026-12-15 00:00 UTC)
        );
        assert_eq!(
            m(datetime!(2026-12-14 00:00 UTC), 24),
            datetime!(2024-12-14 00:00 UTC)
        );
        assert_eq!(
            m(datetime!(2027-03-31 08:00 UTC), 1),
            datetime!(2027-02-28 08:00 UTC)
        );
        assert_eq!(
            m(datetime!(2028-03-31 08:00 UTC), 1),
            datetime!(2028-02-29 08:00 UTC)
        );
        assert_eq!(
            m(datetime!(2026-12-14 00:00 UTC), 0),
            datetime!(2026-12-14 00:00 UTC)
        );
    }

    #[test]
    fn link_depends_on_previous_entry_and_content() {
        let key = keys::OrgKey::from_key_bytes(&[3u8; 32]).unwrap();
        let (id, action) = stored(1, "v2:aa");
        let e = Stored {
            seq: 1,
            id,
            user_id: None,
            resource_id: None,
            action: &action,
            resource_type: None,
            created_at: "v2:bb",
        };
        let a = link(&key, "", &e);
        assert_eq!(a, link(&key, "", &e));
        assert_eq!(a.len(), 64);
        // Autre point de départ, autre contenu, autre numéro : autre empreinte
        assert_ne!(a, link(&key, "x", &e));
        assert_ne!(
            a,
            link(
                &key,
                "",
                &Stored {
                    action: "v2:ab",
                    ..e
                }
            )
        );
        assert_ne!(a, link(&key, "", &Stored { seq: 2, ..e }));
        assert_ne!(
            a,
            link(
                &key,
                "",
                &Stored {
                    user_id: Some(Uuid::nil()),
                    ..e
                }
            )
        );
        // Une autre organisation ne peut pas refaire la même chaîne
        let other = keys::OrgKey::from_key_bytes(&[4u8; 32]).unwrap();
        assert_ne!(a, link(&other, "", &e));
    }

    #[test]
    fn filters_by_hour_date_and_person() {
        let night = Filter {
            hour_from: Some(22),
            hour_to: Some(6),
            ..Filter::default()
        };
        assert!(night.time_matches("2026-11-30T23:10:00.000000Z"));
        assert!(night.time_matches("2026-11-30T03:00:00.000000Z"));
        assert!(!night.time_matches("2026-11-30T12:00:00.000000Z"));
        assert!(!night.time_matches("2026-11-30T06:00:00.000000Z"));
        // Paris en hiver : UTC+1, getTimezoneOffset() = -60 ; 21:30 UTC = 22:30 à Paris
        let paris = Filter {
            utc_offset_minutes: -60,
            ..night
        };
        assert!(paris.time_matches("2026-11-30T21:30:00.000000Z"));
        let day = Filter {
            date_from: time::Date::from_calendar_date(2026, time::Month::November, 30).ok(),
            date_to: time::Date::from_calendar_date(2026, time::Month::November, 30).ok(),
            utc_offset_minutes: -60,
            ..Filter::default()
        };
        // 23:30 UTC le 30 = 00:30 le 1er décembre à Paris
        assert!(!day.time_matches("2026-11-30T23:30:00.000000Z"));
        assert!(day.time_matches("2026-11-30T22:30:00.000000Z"));
        assert!(!day.time_matches("(illisible : entrée modifiée)"));
        assert!(Filter::default().time_matches("(illisible : entrée modifiée)"));

        let someone = Uuid::from_u128(7);
        let only = |person| Filter {
            person: Some(person),
            ..Filter::default()
        };
        assert!(only(Person::Account(someone)).person_matches(Some(someone), "auth.login"));
        assert!(!only(Person::Account(someone)).person_matches(None, "auth.login"));
        assert!(only(Person::Unknown).person_matches(None, "auth.login_unknown"));
        assert!(!only(Person::Server).person_matches(None, "auth.login_unknown"));
        assert!(only(Person::Server).person_matches(None, "master_key.rotated"));

        let by_hash = Filter {
            chain_prefix: Some("a3f19c0b".into()),
            ..Filter::default()
        };
        assert!(by_hash.chain_matches(Some("a3f19c0b7e2d4418")));
        assert!(!by_hash.chain_matches(Some("b3f19c0b7e2d4418")));
        assert!(!by_hash.chain_matches(None));
    }

    #[test]
    fn anchor_keeps_number_and_fingerprint() {
        assert_eq!(parse_anchor(None), (0, String::new()));
        assert_eq!(parse_anchor(Some("12:abcd")), (12, "abcd".to_string()));
        assert_eq!(parse_anchor(Some("abimé")), (0, String::new()));
    }

    #[test]
    fn labels_are_readable() {
        assert_eq!(label("auth.login"), "Connexion");
        assert_eq!(label("user.delete"), "Compte supprimé");
        assert_eq!(label("inconnu.action"), "inconnu.action");
    }
}
