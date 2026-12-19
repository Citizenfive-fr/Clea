use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{error::AppError, fields, keys, session::AuthSession, state::AppState};

#[derive(Serialize, Clone)]
pub struct NewsItem {
    pub title: String,
    pub link: String,
    pub pub_date: Option<String>,
    pub source: String,
    pub labels: Vec<String>,
}

#[derive(Serialize)]
pub struct FavoriteItem {
    pub title: String,
    pub link: String,
    pub source: String,
    pub labels: Vec<String>,
    pub added_by: String,
    pub added_at: String,
}

#[derive(Deserialize)]
pub struct AddFavorite {
    pub link: String,
    pub source: String,
    pub title: String,
}

// Ajouter une source ici suffit : validation des favoris, cache et récupération suivent cette liste
const FEEDS: &[(&str, &str)] = &[
    ("CNIL", "https://www.cnil.fr/fr/rss.xml"),
    ("EDPB", "https://www.edpb.europa.eu/feed/news_en"),
];

/// Un flux est rafraîchi au plus une fois par TTL, quel que soit le nombre d'utilisateurs
const CACHE_TTL: Duration = Duration::from_secs(600);
/// Taille maximale de la réponse d'un flux
const MAX_FEED_BYTES: usize = 2 * 1024 * 1024;
/// Articles gardés par flux dans le cache (la réponse est ensuite coupée à 10 ou 25)
const FETCH_LIMIT: usize = 25;
const MAX_LINK_LEN: usize = 2048;
const MAX_TITLE_CHARS: usize = 500;
const MAX_FAVORITES_PER_ORG: i64 = 500;

/// Lien qu'on peut mettre dans un href sans risque : https avec un hôte, longueur bornée.
fn is_safe_link(link: &str) -> bool {
    link.len() <= MAX_LINK_LEN
        && reqwest::Url::parse(link).is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some())
}

const LABEL_RULES: &[(&str, &[&str])] = &[
    (
        "Sanction",
        &["sanction", "amende", "mise en demeure", "penalty", "fine"],
    ),
    (
        "Recommandation",
        &[
            "recommandation",
            "recommendation",
            "guideline",
            "lignes directrices",
        ],
    ),
    ("Fiche pratique", &["fiche pratique", "practical guide"]),
    (
        "Rapport",
        &["rapport annuel", "annual report", "bilan annuel"],
    ),
    ("Délibération", &["délibération", "deliberation"]),
    ("Avis", &["avis rendu", "avis sur", "opinion", "statement"]),
    (
        "Consultation",
        &["consultation publique", "public consultation"],
    ),
];

fn assign_labels(title: &str) -> Vec<String> {
    let lower = title.to_lowercase();
    LABEL_RULES
        .iter()
        .filter(|(_, keywords)| keywords.iter().any(|kw| lower.contains(kw)))
        .map(|(label, _)| label.to_string())
        .collect()
}

pub async fn feeds(
    _session: AuthSession,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Vec<NewsItem>>, AppError> {
    let source_filter = params.get("source").map(|s| s.as_str());
    let limit = if source_filter.is_some() { 25 } else { 10 };

    let selected: Vec<(&str, &str)> = FEEDS
        .iter()
        .filter(|(source, _)| source_filter.is_none_or(|f| f == *source))
        .copied()
        .collect();

    // Les sources sans cache ou au cache trop vieux sont récupérées en parallèle
    let to_refresh: Vec<(&str, &str)> = {
        let cache = state.news_cache.lock().unwrap_or_else(|p| p.into_inner());
        selected
            .iter()
            .filter(|(source, _)| {
                cache
                    .get(*source)
                    .is_none_or(|(fetched_at, _)| fetched_at.elapsed() >= CACHE_TTL)
            })
            .copied()
            .collect()
    };

    let handles: Vec<_> = to_refresh
        .into_iter()
        .map(|(source, url)| {
            let client = state.http.clone();
            tokio::spawn(async move { (source, fetch_feed(&client, source, url).await) })
        })
        .collect();

    for handle in handles {
        match handle.await {
            Ok((source, Ok(items))) => {
                state
                    .news_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(source.to_string(), (Instant::now(), items));
            }
            Ok((source, Err(()))) => tracing::warn!("Flux {} indisponible", source),
            Err(e) => tracing::warn!("Récupération de flux interrompue : {}", e),
        }
    }

    // Un flux qui n'a pas pu être rafraîchi sert encore ses anciens articles, s'il en a
    let mut items: Vec<NewsItem> = {
        let cache = state.news_cache.lock().unwrap_or_else(|p| p.into_inner());
        selected
            .iter()
            .filter_map(|(source, _)| cache.get(*source))
            .flat_map(|(_, feed_items)| feed_items.iter().take(limit).cloned())
            .collect()
    };

    items.sort_by(|a, b| {
        let parse = |s: &Option<String>| {
            s.as_deref().and_then(|d| {
                time::OffsetDateTime::parse(d, &time::format_description::well_known::Rfc2822).ok()
            })
        };
        parse(&b.pub_date).cmp(&parse(&a.pub_date))
    });

    Ok(Json(items))
}

pub async fn list_favorites(
    session: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<Vec<FavoriteItem>>, AppError> {
    let rows = sqlx::query(
        "SELECT f.id, f.link, f.source, f.title, f.created_at,
                u.id AS user_id, u.username, u.email
         FROM news_favorites f
         JOIN users u ON u.id = f.added_by
         WHERE f.organization_id = $1",
    )
    .bind(session.org_id)
    .fetch_all(&state.db)
    .await?;

    // Favoris, noms et emails chiffrés : déchiffrés ici pour l'affichage, puis triés du plus
    // récent au plus ancien (la date est chiffrée elle aussi)
    let key = keys::org_key(&state, session.org_id).await?;
    let mut favorites = rows
        .iter()
        .map(|r| {
            let id: uuid::Uuid = r.get("id");
            let user_id: uuid::Uuid = r.get("user_id");
            let title = fields::open(
                &key,
                id,
                &fields::FAVORITE_TITLE,
                &r.get::<String, _>("title"),
            )?;
            // Nom de la personne, sinon le début de son email
            let added_by = match fields::open_opt(
                &key,
                user_id,
                &fields::USER_USERNAME,
                r.get::<Option<String>, _>("username").as_deref(),
            )? {
                Some(name) => name,
                None => {
                    let email = fields::open(
                        &key,
                        user_id,
                        &fields::USER_EMAIL,
                        &r.get::<String, _>("email"),
                    )?;
                    email.split('@').next().unwrap_or_default().to_string()
                }
            };
            Ok(FavoriteItem {
                labels: assign_labels(&title),
                title,
                link: fields::open(
                    &key,
                    id,
                    &fields::FAVORITE_LINK,
                    &r.get::<String, _>("link"),
                )?,
                source: fields::open(
                    &key,
                    id,
                    &fields::FAVORITE_SOURCE,
                    &r.get::<String, _>("source"),
                )?,
                added_by,
                added_at: fields::open(
                    &key,
                    id,
                    &fields::FAVORITE_CREATED_AT,
                    &r.get::<String, _>("created_at"),
                )?,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    favorites.sort_by(|a, b| b.added_at.cmp(&a.added_at));
    Ok(Json(favorites))
}

pub async fn add_favorite(
    session: AuthSession,
    State(state): State<AppState>,
    Json(body): Json<AddFavorite>,
) -> Result<StatusCode, AppError> {
    let link = body.link.trim();
    if !is_safe_link(link) {
        return Err(AppError::BadRequest("Lien invalide (https requis)".into()));
    }
    let title = body.title.trim();
    if title.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest("Titre invalide".into()));
    }
    if !FEEDS.iter().any(|(source, _)| *source == body.source) {
        return Err(AppError::BadRequest("Source inconnue".into()));
    }

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM news_favorites WHERE organization_id = $1")
            .bind(session.org_id)
            .fetch_one(&state.db)
            .await?;
    if count >= MAX_FAVORITES_PER_ORG {
        return Err(AppError::Conflict(format!(
            "Limite de {MAX_FAVORITES_PER_ORG} favoris atteinte"
        )));
    }

    // Lien, titre et source chiffrés ; le doublon se repère à l'empreinte du lien
    let key = keys::org_key(&state, session.org_id).await?;
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO news_favorites
            (id, organization_id, added_by, link, source, title, link_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (organization_id, link_hash) DO NOTHING",
    )
    .bind(id)
    .bind(session.org_id)
    .bind(session.user_id)
    .bind(fields::seal(&key, id, &fields::FAVORITE_LINK, link)?)
    .bind(fields::seal(
        &key,
        id,
        &fields::FAVORITE_SOURCE,
        &body.source,
    )?)
    .bind(fields::seal(&key, id, &fields::FAVORITE_TITLE, title)?)
    .bind(fields::index(&key, fields::INDEX_LINK, link))
    .bind(fields::seal(
        &key,
        id,
        &fields::FAVORITE_CREATED_AT,
        &fields::now_text(),
    )?)
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_favorite(
    session: AuthSession,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<StatusCode, AppError> {
    let link = params
        .get("link")
        .ok_or_else(|| AppError::BadRequest("Paramètre link manquant".into()))?;

    let key = keys::org_key(&state, session.org_id).await?;
    let link_hash = fields::index(&key, fields::INDEX_LINK, link.trim());
    let row = sqlx::query(
        "SELECT added_by FROM news_favorites WHERE organization_id = $1 AND link_hash = $2",
    )
    .bind(session.org_id)
    .bind(&link_hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound("Favori introuvable".into()))?;

    let added_by: uuid::Uuid = row.get("added_by");
    if added_by != session.user_id && session.role == "member" {
        return Err(AppError::Forbidden(
            "Seul l'auteur ou un admin peut retirer ce favori".into(),
        ));
    }

    sqlx::query("DELETE FROM news_favorites WHERE organization_id = $1 AND link_hash = $2")
        .bind(session.org_id)
        .bind(&link_hash)
        .execute(&state.db)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn fetch_feed(
    client: &reqwest::Client,
    source: &str,
    url: &str,
) -> Result<Vec<NewsItem>, ()> {
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| ())?;

    // Lu par morceaux : une réponse trop grosse est abandonnée au lieu de remplir la mémoire
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if bytes.len() + chunk.len() > MAX_FEED_BYTES {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }

    let channel = rss::Channel::read_from(&bytes[..]).map_err(|_| ())?;

    Ok(channel
        .items()
        .iter()
        // Un lien venant d'un flux n'est jamais sûr : on écarte tout ce qui n'est pas https
        // (javascript:, data:, etc.), comme pour les favoris
        .filter(|item| item.link().is_some_and(|l| is_safe_link(l.trim())))
        .take(FETCH_LIMIT)
        .map(|item| {
            let title = item.title().unwrap_or("Sans titre").to_string();
            let labels = assign_labels(&title);
            NewsItem {
                title,
                link: item.link().unwrap_or("").trim().to_string(),
                pub_date: item.pub_date().map(|d| d.to_string()),
                source: source.to_string(),
                labels,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::is_safe_link;

    #[test]
    fn rss_dates_are_read() {
        use time::format_description::well_known::Rfc2822;
        for d in [
            "Mon, 14 Dec 2026 10:00:00 +0100",
            "Mon, 14 Dec 2026 10:00:00 GMT",
            "14 Dec 2026 10:00:00 +0000",
            "Mon, 14 Dec 2026 10:00 +0100",
        ] {
            assert!(time::OffsetDateTime::parse(d, &Rfc2822).is_ok(), "{d}");
        }
    }

    #[test]
    fn safe_link_accepts_only_https() {
        assert!(is_safe_link("https://www.cnil.fr/fr/actualite"));
        assert!(!is_safe_link("javascript:alert(1)"));
        assert!(!is_safe_link("JavaScript:alert(1)"));
        assert!(!is_safe_link("data:text/html,<script>alert(1)</script>"));
        assert!(!is_safe_link("http://www.cnil.fr/"));
        assert!(!is_safe_link(""));
        assert!(!is_safe_link(&format!("https://a.fr/{}", "x".repeat(2048))));
    }
}
