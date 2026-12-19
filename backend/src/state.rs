use crate::{
    config::Config, keys::OrgKey, password, ratelimit::RateLimiter, routes::news::NewsItem,
};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use uuid::Uuid;

const FIFTEEN_MIN: Duration = Duration::from_secs(900);
const MAX_BAN: Duration = Duration::from_secs(24 * 3600);

type NewsCache = Arc<Mutex<HashMap<String, (Instant, Vec<NewsItem>)>>>;
type Pending2faStore = Arc<Mutex<HashMap<String, (Uuid, Instant, u8)>>>;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
    /// Connexions ratées par IP (tous emails confondus) : ban temporaire, plus long à chaque récidive
    pub login_ip_limiter: Arc<RateLimiter>,
    /// Connexions ratées par email, seuil plus haut : filet contre les attaques réparties sur beaucoup d'IP
    pub login_email_limiter: Arc<RateLimiter>,
    /// Codes 2FA ratés par utilisateur (5 par 15 min), bans de plus en plus longs
    pub totp_user_limiter: Arc<RateLimiter>,
    /// Mots de passe ratés d'un utilisateur connecté (changement de mot de passe, désactivation de la 2FA)
    pub reauth_limiter: Arc<RateLimiter>,
    /// Clés d'organisation ouvertes, pour ne pas les déverrouiller à chaque requête (perdues au redémarrage)
    pub org_keys: Arc<Mutex<HashMap<Uuid, OrgKey>>>,
    /// Client HTTP sortant (flux RSS seulement)
    pub http: reqwest::Client,
    /// Derniers articles récupérés par flux (nom -> heure de récupération, articles), voir routes/news.rs
    pub news_cache: NewsCache,
    /// Limite les calculs Argon2 en parallèle (lourds en mémoire et en calcul)
    pub hash_permits: Arc<Semaphore>,
    /// Hash valide d'un mot de passe aléatoire, vérifié quand l'utilisateur n'existe pas (durée de connexion)
    pub dummy_hash: Arc<String>,
    /// (user_id, created_at, nombre d'essais) par jeton en attente haché : expire après 5 min
    pub pending_2fa: Pending2faStore,
}

impl AppState {
    pub fn new(db: PgPool, config: Config) -> Self {
        let permits = std::thread::available_parallelism().map_or(2, |n| n.get());
        let dummy_hash = password::hash_sync(&Uuid::new_v4().to_string())
            .expect("Argon2 dummy hash generation failed");
        Self {
            org_keys: Arc::new(Mutex::new(HashMap::new())),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::limited(3))
                // Identifiant neutre : les flux n'apprennent ni que c'est Cléa, ni sa version.
                // Un identifiant reste envoyé, certains sites refusent les requêtes sans.
                .user_agent("Mozilla/5.0")
                .build()
                .expect("HTTP client creation failed"),
            news_cache: Arc::new(Mutex::new(HashMap::new())),
            hash_permits: Arc::new(Semaphore::new(permits)),
            dummy_hash: Arc::new(dummy_hash),
            db,
            config: Arc::new(config),
            login_ip_limiter: Arc::new(RateLimiter::new(20, FIFTEEN_MIN, FIFTEEN_MIN, MAX_BAN)),
            reauth_limiter: Arc::new(RateLimiter::new(5, FIFTEEN_MIN, FIFTEEN_MIN, MAX_BAN)),
            totp_user_limiter: Arc::new(RateLimiter::new(5, FIFTEEN_MIN, FIFTEEN_MIN, MAX_BAN)),
            login_email_limiter: Arc::new(RateLimiter::new(50, FIFTEEN_MIN, FIFTEEN_MIN, MAX_BAN)),
            pending_2fa: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}
