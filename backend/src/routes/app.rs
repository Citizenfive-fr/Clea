use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{Html, IntoResponse, Redirect, Response},
};
use sqlx::Row;

use uuid::Uuid;

use crate::{
    fields,
    session::{extract_session_token, hash_token, random_token},
    state::AppState,
};

/// Lit une page de frontend/html, ajoute un nonce neuf à ses balises <script> et <style> et pose
/// une Content-Security-Policy stricte qui n'accepte que ce nonce.
/// Les pages `private` (derrière une session) ne sont jamais mises en cache.
pub async fn html_page(file: &str, private: bool) -> Response {
    render_page(file, private, &[]).await
}

/// Comme `html_page`, avec en plus les `{{CLÉ}}` remplacées par des valeurs fixes du serveur
/// (jamais une saisie : elles ne sont pas échappées).
async fn render_page(file: &str, private: bool, vars: &[(&str, &str)]) -> Response {
    let mut html = match tokio::fs::read_to_string(format!("../frontend/html/{file}")).await {
        Ok(html) => html,
        Err(e) => {
            tracing::error!("Page {file} illisible : {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    if html.contains(SIDEBAR_MARKER) {
        html = match include_sidebar(&html).await {
            Some(html) => html,
            None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    for (key, value) in vars {
        html = html.replace(key, value);
    }

    let nonce = random_token();
    let html = html
        .replace("<script", &format!("<script nonce=\"{nonce}\""))
        .replace("<style", &format!("<style nonce=\"{nonce}\""))
        .replace("{{CLEA_VERSION}}", env!("CARGO_PKG_VERSION"));

    // style-src-attr garde les attributs style="..." en ligne : ils ne peuvent pas lancer de code.
    // Trusted Types : le navigateur refuse innerHTML, eval et consorts, et aucune politique
    // ne peut être créée pour les réautoriser. Les pages construisent leur contenu avec
    // createElement/textContent. Un navigateur qui ne connaît pas ces règles les ignore.
    let csp = format!(
        "default-src 'self'; \
         script-src 'nonce-{nonce}'; \
         style-src 'self' 'nonce-{nonce}'; \
         style-src-elem 'self' 'nonce-{nonce}'; \
         style-src-attr 'unsafe-inline'; \
         font-src 'self'; \
         img-src 'self' data:; \
         connect-src 'self'; \
         object-src 'none'; \
         base-uri 'none'; \
         form-action 'self'; \
         frame-ancestors 'none'; \
         require-trusted-types-for 'script'; \
         trusted-types 'none'"
    );

    let mut res = Html(html).into_response();
    let headers = res.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    if private {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// `{{SIDEBAR:/chemin}}` dans une page est remplacé par partials/sidebar.html, avec le lien
/// vers `/chemin` marqué comme page actuelle.
const SIDEBAR_MARKER: &str = "{{SIDEBAR:";

async fn include_sidebar(html: &str) -> Option<String> {
    let start = html.find(SIDEBAR_MARKER)?;
    let path_start = start + SIDEBAR_MARKER.len();
    let path_len = html[path_start..].find("}}")?;
    let current = &html[path_start..path_start + path_len];

    let sidebar = match tokio::fs::read_to_string("../frontend/html/partials/sidebar.html").await {
        Ok(sidebar) => sidebar,
        Err(e) => {
            tracing::error!("Barre latérale illisible : {e}");
            return None;
        }
    };
    let link = format!("href=\"{current}\" class=\"side__link\"");
    let sidebar = sidebar.replace(&link, &format!("{link} aria-current=\"page\""));

    let mut out = String::with_capacity(html.len() + sidebar.len());
    out.push_str(&html[..start]);
    out.push_str(&sidebar);
    out.push_str(&html[path_start + path_len + 2..]);
    Some(out)
}

/// Lien vers Mon profil sur l'accueil : icône de personne et nom de la personne connectée.
/// Le nom vient de la base : il est échappé avant d'être inséré.
fn account_block(name: &str) -> String {
    format!(
        r#"<a class="home__profile" href="/profile"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg><span class="sr-only">Mon profil : </span>{}</a>"#,
        escape_html(name)
    )
}

/// Neutralise les caractères spéciaux du HTML.
fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Nom montré dans le bloc compte : le nom d'utilisateur, sinon l'email.
async fn display_name(state: &AppState, user: &PageUser) -> Option<String> {
    let row =
        sqlx::query("SELECT email, username FROM users WHERE id = $1 AND organization_id = $2")
            .bind(user.user_id)
            .bind(user.org_id)
            .fetch_optional(&state.db)
            .await
            .ok()??;
    let key = crate::keys::org_key(state, user.org_id).await.ok()?;
    let username = fields::open_opt(
        &key,
        user.user_id,
        &fields::USER_USERNAME,
        row.get::<Option<String>, _>("username").as_deref(),
    )
    .ok()?;
    match username {
        Some(name) if !name.is_empty() => Some(name),
        _ => fields::open(
            &key,
            user.user_id,
            &fields::USER_EMAIL,
            &row.get::<String, _>("email"),
        )
        .ok(),
    }
}

/// Seulement dans l'app de bureau (son user agent contient `CleaDesktop`) : l'app intercepte ce
/// lien et ouvre sa fenêtre « changer de serveur ». Dans un navigateur, le lien ne ferait rien.
const CHANGE_SERVER_LINK: &str = r#"<a href="clea-app:changer-serveur"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 4 3 8l4 4"/><path d="M3 8h18"/><path d="m17 20 4-4-4-4"/><path d="M21 16H3"/></svg>Changer de serveur</a>"#;

fn is_desktop_app(headers: &HeaderMap) -> bool {
    headers
        .get(header::USER_AGENT)
        .and_then(|ua| ua.to_str().ok())
        .is_some_and(|ua| ua.contains("CleaDesktop"))
}

/// Dit si le setup du premier lancement est fait (vrai en cas d'erreur de base, pour que /setup reste fermé).
pub async fn setup_done(state: &AppState) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT completed FROM setup_state WHERE id = 1")
        .fetch_one(&state.db)
        .await
        .unwrap_or(true)
}

/// Page d'accueil de l'instance : le premier lancement va sur /setup. Le bouton principal mène
/// à /app si on est connecté, à /login sinon.
pub async fn index_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !setup_done(&state).await {
        return Redirect::to("/setup").into_response();
    }
    let user = get_user(&state, &headers).await;
    let (cta_href, cta_label) = if user.is_some() {
        ("/app", "Tableau de bord")
    } else {
        ("/login", "Se connecter")
    };
    let mut links = String::new();
    if is_desktop_app(&headers) {
        links.push_str(CHANGE_SERVER_LINK);
    }
    if let Some(user) = &user {
        if let Some(name) = display_name(&state, user).await {
            links.push_str(&account_block(&name));
        }
    }
    let nav = if links.is_empty() {
        String::new()
    } else {
        format!(r#"<nav class="home__nav" aria-label="Compte">{links}</nav>"#)
    };
    let replacements = [
        ("{{CTA_HREF}}", cta_href),
        ("{{CTA_LABEL}}", cta_label),
        ("{{HOME_NAV}}", nav.as_str()),
    ];
    // La page dépend de la session et de l'app : jamais en cache
    render_page("index.html", true, &replacements).await
}

pub async fn invite_page() -> Response {
    html_page("invite.html", false).await
}

pub async fn doc_champ_application_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    private_page(&state, &headers, "doc-champ-application.html").await
}

pub async fn doc_principes_fondamentaux_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    private_page(&state, &headers, "doc-principes-fondamentaux.html").await
}

pub async fn doc_bases_legales_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_page(&state, &headers, "doc-bases-legales.html").await
}

/// Pages des étapes du parcours du Tableau de bord (méthode CNIL en 6 étapes). Liste fermée :
/// seule une de ces pages peut être servie, une autre adresse donne 404.
pub async fn demarche_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(step): Path<String>,
) -> Response {
    let file = match step.as_str() {
        "pilote" => "demarche-pilote.html",
        "cartographier" => "demarche-cartographier.html",
        "prioriser" => "demarche-prioriser.html",
        "risques" => "demarche-risques.html",
        "processus" => "demarche-processus.html",
        "documenter" => "demarche-documenter.html",
        _ => return not_found_page().await,
    };
    private_page(&state, &headers, file).await
}

/// Toute adresse inconnue : page 404, sauf sous /api (réponse sans page).
pub async fn not_found(uri: Uri) -> Response {
    if uri.path() == "/api" || uri.path().starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    not_found_page().await
}

/// Page « Page introuvable », avec le code 404.
async fn not_found_page() -> Response {
    let mut res = html_page("erreur.html", false).await;
    if res.status() == StatusCode::OK {
        *res.status_mut() = StatusCode::NOT_FOUND;
    }
    res
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_page(&state, &headers, "app.html").await
}

pub async fn profile_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_page(&state, &headers, "profile.html").await
}

pub async fn documentation_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_page(&state, &headers, "documentation.html").await
}

pub async fn actualites_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    private_page(&state, &headers, "actualites.html").await
}

pub async fn team_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    manager_page(&state, &headers, "team.html").await
}

pub async fn backups_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    manager_page(&state, &headers, "sauvegardes.html").await
}

pub async fn administration_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    manager_page(&state, &headers, "administration.html").await
}

/// Journal d'audit : réservé à la personne propriétaire. Un admin est renvoyé vers
/// Administration, un membre vers le tableau de bord.
pub async fn journal_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match get_user(&state, &headers).await {
        Some(PageUser {
            role,
            needs_2fa: false,
            ..
        }) if role == "admin" => Redirect::to("/administration").into_response(),
        _ => manager_page(&state, &headers, "journal.html").await,
    }
}

/// Script de la notification « clé de secours recréée ». Seule la propriétaire peut lire
/// /api/recovery-key : pour les autres rôles, le serveur retire la balise de la page, ce qui
/// évite une requête refusée (403) à chaque page.
const RECOVERY_NOTICE_TAG: &str = r#"<script src="/js/recovery-notice.js"></script>"#;

/// Liens réservés à la personne propriétaire (Journal d'audit) : cachés pour les autres.
fn owner_hidden(role: &str) -> &'static str {
    if role == "owner" {
        ""
    } else {
        " hidden"
    }
}

/// Nom affiché en bas de la barre latérale, échappé (« Mon profil » s'il est illisible).
async fn sidebar_name(state: &AppState, user: &PageUser) -> String {
    display_name(state, user)
        .await
        .map(|n| escape_html(&n))
        .unwrap_or_else(|| "Mon profil".into())
}

/// Pages réservées aux propriétaires et aux admins : un membre est renvoyé au tableau de bord.
async fn manager_page(state: &AppState, headers: &HeaderMap, file: &str) -> Response {
    match get_user(state, headers).await {
        None => Redirect::to("/login").into_response(),
        Some(user) if user.needs_2fa => Redirect::to(PROFILE_FOR_2FA).into_response(),
        Some(PageUser { role, .. }) if role == "member" => Redirect::to("/app").into_response(),
        Some(user) => {
            let name = sidebar_name(state, &user).await;
            let role = user.role;
            let notice = if role == "owner" {
                RECOVERY_NOTICE_TAG
            } else {
                ""
            };
            render_page(
                file,
                true,
                &[
                    ("{{TEAM_HIDDEN}}", ""),
                    ("{{OWNER_HIDDEN}}", owner_hidden(&role)),
                    (RECOVERY_NOTICE_TAG, notice),
                    ("{{ACCOUNT_NAME}}", &name),
                ],
            )
            .await
        }
    }
}

async fn private_page(state: &AppState, headers: &HeaderMap, file: &str) -> Response {
    let Some(user) = get_user(state, headers).await else {
        return Redirect::to("/login").into_response();
    };
    let name = sidebar_name(state, &user).await;
    let PageUser {
        role, needs_2fa, ..
    } = user;
    // 2FA obligatoire pas encore activée : seule Mon profil est accessible, pour l'activer
    if needs_2fa && file != "profile.html" {
        return Redirect::to(PROFILE_FOR_2FA).into_response();
    }
    // Les membres ne gèrent pas l'équipe : le lien de la barre latérale reste caché pour eux
    let team_hidden = if role == "member" { " hidden" } else { "" };
    let notice = if role == "owner" {
        RECOVERY_NOTICE_TAG
    } else {
        ""
    };
    render_page(
        file,
        true,
        &[
            ("{{TEAM_HIDDEN}}", team_hidden),
            ("{{OWNER_HIDDEN}}", owner_hidden(&role)),
            (RECOVERY_NOTICE_TAG, notice),
            ("{{ACCOUNT_NAME}}", &name),
        ],
    )
    .await
}

/// Section 2FA de Mon profil, où l'on arrive quand la 2FA est obligatoire mais pas activée.
const PROFILE_FOR_2FA: &str = "/profile#securite";

struct PageUser {
    user_id: Uuid,
    org_id: Uuid,
    role: String,
    /// 2FA obligatoire dans l'organisation, pas encore activée par cette personne
    needs_2fa: bool,
}

async fn get_user(state: &AppState, headers: &HeaderMap) -> Option<PageUser> {
    let token = extract_session_token(headers)?;
    let token_hash = hash_token(&token);
    let row = sqlx::query(
        "SELECT s.user_id, u.organization_id, u.role, u.totp_enabled, o.require_2fa
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         JOIN organizations o ON o.id = u.organization_id
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await
    .ok()??;
    // Rôle et état de la 2FA chiffrés. Illisibles : traité comme une session invalide
    let user_id: Uuid = row.get("user_id");
    let org_id: Uuid = row.get("organization_id");
    let read = async {
        let key = crate::keys::org_key(state, org_id).await?;
        let role = fields::open_role(
            &key,
            user_id,
            &fields::USER_ROLE,
            &row.get::<String, _>("role"),
        )?;
        let required = fields::open_bool(
            &key,
            org_id,
            &fields::ORG_REQUIRE_2FA,
            &row.get::<String, _>("require_2fa"),
        )?;
        let enabled = fields::open_bool(
            &key,
            user_id,
            &fields::USER_TOTP_ENABLED,
            &row.get::<String, _>("totp_enabled"),
        )?;
        Ok::<_, crate::error::AppError>(PageUser {
            user_id,
            org_id,
            role,
            needs_2fa: required && !enabled,
        })
    };
    match read.await {
        Ok(user) => Some(user),
        Err(e) => {
            tracing::error!("Session illisible : {e:?}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un nom d'utilisateur ne doit jamais pouvoir injecter du HTML dans l'accueil.
    #[test]
    fn account_block_escapes_the_name() {
        let html = account_block("<img src=x onerror=alert(1)>");
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert_eq!(escape_html(r#"a&b"c'd"#), "a&amp;b&quot;c&#39;d");
    }
}
