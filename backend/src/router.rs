use axum::{
    extract::{Request, State},
    http::{header, HeaderValue},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use tower_http::services::{ServeDir, ServeFile};

use crate::routes;
use crate::state::AppState;

pub fn build(state: AppState) -> Router {
    Router::new()
        .route("/", get(routes::app::index_page))
        .route("/app", get(routes::app::page))
        .route("/demarche/{step}", get(routes::app::demarche_page))
        .route("/team", get(routes::app::team_page))
        .route("/sauvegardes", get(routes::app::backups_page))
        .route("/administration", get(routes::app::administration_page))
        .route("/administration/journal", get(routes::app::journal_page))
        .route("/profile", get(routes::app::profile_page))
        .route("/invite", get(routes::app::invite_page))
        .route("/documentation", get(routes::app::documentation_page))
        .route(
            "/documentation/champ-application",
            get(routes::app::doc_champ_application_page),
        )
        .route(
            "/documentation/principes-fondamentaux",
            get(routes::app::doc_principes_fondamentaux_page),
        )
        .route(
            "/documentation/bases-legales",
            get(routes::app::doc_bases_legales_page),
        )
        .route("/actualites", get(routes::app::actualites_page))
        .route("/setup", get(routes::setup::page))
        .route("/login", get(routes::auth::login_page))
        .fallback(routes::app::not_found)
        .nest("/api", routes::api_router())
        // Fichiers statiques en liste blanche : html/ ne doit jamais être servi tel quel, sinon
        // on pourrait contourner les contrôles de session faits dans routes/app.rs
        .nest_service("/css", ServeDir::new("../frontend/css"))
        .nest_service("/js", ServeDir::new("../frontend/js"))
        .nest_service("/fonts", ServeDir::new("../frontend/fonts"))
        .route_service("/icon.svg", ServeFile::new("../frontend/icon.svg"))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

/// En-têtes ajoutés à chaque réponse. La Content-Security-Policy est posée page par page dans
/// routes::app::html_page, car elle porte un nonce propre à chaque requête.
async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path.starts_with("/api");
    let is_asset =
        path.starts_with("/css/") || path.starts_with("/js/") || path.starts_with("/fonts/");
    let mut res = next.run(req).await;
    let h = res.headers_mut();

    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if state.config.secure_cookies {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    // Les réponses de l'API contiennent des données de compte : jamais en cache
    if is_api {
        h.entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
    // CSS et JS : le navigateur garde sa copie mais vérifie qu'elle est à jour (un 304 peu coûteux),
    // pour qu'une mise à jour de Cléa ne s'affiche jamais avec d'anciens styles ou scripts
    if is_asset {
        h.entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-cache"));
    }
    res
}
