use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;

#[derive(Clone)]
pub struct Settings {
    pub env: String,
    pub log_level: String,
    pub bind_addr: String,
    pub database_path: PathBuf,
    pub storage_dir: PathBuf,
    pub plugins_dir: PathBuf,
    pub encryption_keys: Vec<String>,
    pub jwt_secret: String,
    pub api_key_digest_secret: String,
    pub jwt_expire_minutes: i64,
    pub auth_cookie_name: String,
    pub auth_cookie_secure: bool,
    pub cors_origins: Vec<String>,
    pub enforce_csrf_origin: bool,
    pub login_rate_limit_max: usize,
    pub login_rate_limit_window_seconds: u64,
    /// Proxy addresses (IPs or CIDRs) whose X-Forwarded-For header may
    /// be trusted to name the real client. Empty trusts nobody, so a
    /// spoofed header from a direct client is ignored.
    pub trusted_proxies: Vec<String>,
    /// Send Strict-Transport-Security on every response. Off by
    /// default; HSTS is also sent automatically when a request
    /// arrives over HTTPS (X-Forwarded-Proto: https).
    pub enable_hsts: bool,
    /// Shared secret the dashboard proxy presents when forwarding
    /// client-address headers. When set, X-Forwarded-For and
    /// X-Forwarded-Host are only honoured from a trusted proxy that
    /// also presents this secret, so a client that can reach the
    /// dashboard or API directly cannot spoof them.
    pub proxy_secret: Option<String>,
    pub max_upload_bytes: usize,
    pub default_org_name: String,
    pub default_entity_name: String,
    pub default_entity_industry: String,
    pub ai_provider: String,
    pub ai_model: String,
    pub ai_api_key: String,
    pub ai_base_url: String,
    pub ai_timeout_seconds: u64,
    pub scheduler_enabled: bool,
    /// Days of collected evidence history kept per type/resource. The
    /// latest record for a type/resource is always kept, however old.
    /// 0 keeps evidence forever (the pre-#145 behaviour).
    pub evidence_retention_days: i64,
    /// Days of finding-history rows kept. 0 keeps them forever.
    pub finding_history_retention_days: i64,
    /// Days of posture snapshots kept. 0 keeps them forever.
    pub posture_retention_days: i64,
    /// Days of finished job runs kept. 0 keeps them forever.
    pub job_retention_days: i64,
    pub marketplace_enabled: bool,
    pub marketplace_index_url: String,
    /// Trusted Ed25519 public keys (base64) for the marketplace registry
    /// signature, pinned by the operator. Pinning any key makes a valid
    /// detached registry signature mandatory.
    pub marketplace_registry_public_keys: Vec<String>,
    /// Reject a remote marketplace registry whose signature cannot be
    /// verified, even when no key is pinned yet.
    pub marketplace_require_signature: bool,
    /// Whether the demo workspace can be started on this instance.
    pub demo_mode_enabled: bool,
    /// Directory holding the demo workspace (its own database, blobs and packs).
    pub demo_dir: PathBuf,
    /// True only for the settings of the demo workspace itself. Never read from the environment.
    pub demo_workspace: bool,
    /// One-time token proving the first admin is the instance owner.
    /// Required for bootstrap and pre-setup demo mutations in staging/production.
    pub bootstrap_token: Option<String>,
}

/// Secrets must never reach logs or panic messages through `{:?}`, so
/// `Settings` formats every secret field as a fixed redaction marker and
/// only reports whether optional secrets are present.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("env", &self.env)
            .field("log_level", &self.log_level)
            .field("bind_addr", &self.bind_addr)
            .field("database_path", &self.database_path)
            .field("storage_dir", &self.storage_dir)
            .field("plugins_dir", &self.plugins_dir)
            .field("encryption_keys", &"[redacted]")
            .field("jwt_secret", &"[redacted]")
            .field("api_key_digest_secret", &"[redacted]")
            .field("jwt_expire_minutes", &self.jwt_expire_minutes)
            .field("auth_cookie_name", &self.auth_cookie_name)
            .field("auth_cookie_secure", &self.auth_cookie_secure)
            .field("cors_origins", &self.cors_origins)
            .field("enforce_csrf_origin", &self.enforce_csrf_origin)
            .field("login_rate_limit_max", &self.login_rate_limit_max)
            .field(
                "login_rate_limit_window_seconds",
                &self.login_rate_limit_window_seconds,
            )
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("default_org_name", &self.default_org_name)
            .field("default_entity_name", &self.default_entity_name)
            .field("default_entity_industry", &self.default_entity_industry)
            .field("ai_provider", &self.ai_provider)
            .field("ai_model", &self.ai_model)
            .field("ai_api_key_present", &!self.ai_api_key.is_empty())
            .field("ai_base_url", &self.ai_base_url)
            .field("ai_timeout_seconds", &self.ai_timeout_seconds)
            .field("scheduler_enabled", &self.scheduler_enabled)
            .field("marketplace_enabled", &self.marketplace_enabled)
            .field("marketplace_index_url", &self.marketplace_index_url)
            .field(
                "marketplace_registry_public_keys",
                &self.marketplace_registry_public_keys,
            )
            .field(
                "marketplace_require_signature",
                &self.marketplace_require_signature,
            )
            .field("demo_mode_enabled", &self.demo_mode_enabled)
            .field("demo_dir", &self.demo_dir)
            .field("demo_workspace", &self.demo_workspace)
            .field("bootstrap_token_present", &self.bootstrap_token.is_some())
            .finish()
    }
}

/// The demo workspace lives next to the primary database unless told otherwise, so it ends up on
/// the same volume and is never inside the primary database file.
fn default_demo_dir(database_path: &std::path::Path, storage_dir: &std::path::Path) -> PathBuf {
    let anchor = if database_path.as_os_str() == ":memory:" {
        storage_dir
    } else {
        database_path
    };
    match anchor.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("demo-workspace"),
        _ => PathBuf::from("demo-workspace"),
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key).ok().as_deref().map(str::trim) {
        Some("1" | "true" | "TRUE" | "yes" | "YES") => true,
        Some("0" | "false" | "FALSE" | "no" | "NO") => false,
        _ => default,
    }
}

/// Read a secret from `NAME`, or from the file named by `NAME_FILE`
/// (Docker/Kubernetes secret mounts). Setting both is an error rather than
/// a silent choice, and file contents are never included in error text.
fn env_secret(name: &str) -> Result<Option<String>, String> {
    let direct = std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let file_var = format!("{name}_FILE");
    let file_path = std::env::var(&file_var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match (direct, file_path) {
        (Some(_), Some(_)) => Err(format!("Set only one of {name} and {file_var}, not both")),
        (Some(value), None) => Ok(Some(value)),
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(&path).map_err(|e| {
                format!("Failed reading secret file for {name} from {file_var} path: {e}")
            })?;
            let value = raw.trim().to_string();
            if value.is_empty() {
                return Err(format!("Secret file for {name} ({file_var}) is empty"));
            }
            Ok(Some(value))
        }
        (None, None) => Ok(None),
    }
}

/// The secret part of a `version:secret` encryption-key entry, or the whole
/// entry when it carries no version prefix.
fn encryption_key_secret(entry: &str) -> &str {
    match entry.split_once(':') {
        Some((version, secret))
            if !version.is_empty()
                && version.len() <= 32
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            secret
        }
        _ => entry,
    }
}

fn generate_ephemeral_secret(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

impl Settings {
    pub fn from_env() -> Result<Self, String> {
        warn_unknown_env_vars();
        let env = env_or("SAMPATI_ENV", "development").to_lowercase();
        let is_prod = env == "production" || env == "staging";

        let raw_enc = env_secret("SAMPATI_ENCRYPTION_KEYS")?.unwrap_or_default();
        let mut encryption_keys: Vec<String> = raw_enc
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        if encryption_keys.is_empty() {
            if is_prod {
                return Err(
                    "SAMPATI_ENCRYPTION_KEYS must be set explicitly in staging/production"
                        .to_string(),
                );
            }
            encryption_keys.push(generate_ephemeral_secret(32));
        }

        let mut jwt_secret = env_secret("SAMPATI_JWT_SECRET")?.unwrap_or_default();
        if jwt_secret.is_empty() {
            if is_prod {
                return Err(
                    "SAMPATI_JWT_SECRET must be set explicitly in staging/production".to_string(),
                );
            }
            jwt_secret = generate_ephemeral_secret(48);
        }
        if is_prod && jwt_secret.len() < 32 {
            return Err("SAMPATI_JWT_SECRET must be at least 32 characters".to_string());
        }
        let mut api_key_digest_secret =
            env_secret("SAMPATI_API_KEY_DIGEST_SECRET")?.unwrap_or_default();
        if api_key_digest_secret.is_empty() {
            if is_prod {
                return Err(
                    "SAMPATI_API_KEY_DIGEST_SECRET must be set explicitly in staging/production"
                        .to_string(),
                );
            }
            api_key_digest_secret = generate_ephemeral_secret(48);
        }
        if is_prod && api_key_digest_secret.len() < 32 {
            return Err("SAMPATI_API_KEY_DIGEST_SECRET must be at least 32 characters".to_string());
        }
        if api_key_digest_secret == jwt_secret {
            return Err(
                "SAMPATI_API_KEY_DIGEST_SECRET must differ from SAMPATI_JWT_SECRET".to_string(),
            );
        }
        if is_prod
            && (encryption_keys
                .iter()
                .any(|k| k.contains("replace-with-32-byte-base64"))
                || jwt_secret.contains("replace-with-48-byte-random")
                || api_key_digest_secret.contains("replace-with-48-byte-random"))
        {
            return Err(
                "Placeholder template secrets from .env.example cannot be used in staging/production"
                    .to_string(),
            );
        }

        if is_prod
            && encryption_keys
                .iter()
                .any(|k| encryption_key_secret(k).len() < 32)
        {
            return Err(
                "Every SAMPATI_ENCRYPTION_KEYS entry must carry at least 32 characters of key material in staging/production (use a generated 32-byte base64 key)"
                    .to_string(),
            );
        }

        let auth_cookie_secure = env_bool("SAMPATI_AUTH_COOKIE_SECURE", is_prod);
        let cors_origins: Vec<String> = env_or("SAMPATI_CORS_ORIGINS", "http://localhost:3000")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let database_path = PathBuf::from(env_or("SAMPATI_DATABASE_PATH", "./data/sampati.db"));
        let storage_dir = PathBuf::from(env_or("SAMPATI_STORAGE_DIR", "./data/evidence_blobs"));
        let demo_dir = std::env::var("SAMPATI_DEMO_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_demo_dir(&database_path, &storage_dir));

        Ok(Self {
            env,
            log_level: env_or("SAMPATI_LOG_LEVEL", "info"),
            bind_addr: env_or("SAMPATI_BIND_ADDR", "0.0.0.0:8000"),
            database_path,
            storage_dir,
            plugins_dir: PathBuf::from(env_or("SAMPATI_PLUGINS_DIR", "./plugins")),
            encryption_keys,
            jwt_secret,
            api_key_digest_secret,
            jwt_expire_minutes: env_or("SAMPATI_JWT_EXPIRE_MINUTES", "480")
                .parse::<i64>()
                .unwrap_or(480)
                .clamp(5, 10080),
            auth_cookie_name: env_or("SAMPATI_AUTH_COOKIE_NAME", "sampati_session"),
            auth_cookie_secure,
            cors_origins,
            enforce_csrf_origin: env_bool("SAMPATI_ENFORCE_CSRF_ORIGIN", true),
            login_rate_limit_max: env_or("SAMPATI_LOGIN_RATE_LIMIT_MAX", "10")
                .parse::<usize>()
                .unwrap_or(10)
                .clamp(1, 1000),
            login_rate_limit_window_seconds: env_or(
                "SAMPATI_LOGIN_RATE_LIMIT_WINDOW_SECONDS",
                "60",
            )
            .parse::<u64>()
            .unwrap_or(60)
            .clamp(1, 3600),
            trusted_proxies: std::env::var("SAMPATI_TRUSTED_PROXIES")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect(),
            enable_hsts: env_bool("SAMPATI_ENABLE_HSTS", false),
            proxy_secret: std::env::var("SAMPATI_PROXY_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            max_upload_bytes: env_or("SAMPATI_MAX_UPLOAD_BYTES", "10485760")
                .parse::<usize>()
                .unwrap_or(10_485_760)
                .clamp(1024, 104_857_600),
            default_org_name: std::env::var("SAMPATI_DEFAULT_ORG_NAME").unwrap_or_default(),
            default_entity_name: std::env::var("SAMPATI_DEFAULT_ENTITY_NAME").unwrap_or_default(),
            default_entity_industry: std::env::var("SAMPATI_DEFAULT_ENTITY_INDUSTRY")
                .unwrap_or_default(),
            ai_provider: env_or("SAMPATI_AI_PROVIDER", "none").to_lowercase(),
            ai_model: std::env::var("SAMPATI_AI_MODEL").unwrap_or_default(),
            ai_api_key: env_secret("SAMPATI_AI_API_KEY")?.unwrap_or_default(),
            ai_base_url: std::env::var("SAMPATI_AI_BASE_URL").unwrap_or_default(),
            ai_timeout_seconds: env_or("SAMPATI_AI_TIMEOUT_SECONDS", "30")
                .parse::<u64>()
                .unwrap_or(30)
                .clamp(1, 120),
            scheduler_enabled: env_bool("SAMPATI_SCHEDULER_ENABLED", true),
            evidence_retention_days: env_or("SAMPATI_EVIDENCE_RETENTION_DAYS", "365")
                .parse::<i64>()
                .unwrap_or(365)
                .clamp(0, 36500),
            finding_history_retention_days: env_or("SAMPATI_FINDING_HISTORY_RETENTION_DAYS", "365")
                .parse::<i64>()
                .unwrap_or(365)
                .clamp(0, 36500),
            posture_retention_days: env_or("SAMPATI_POSTURE_RETENTION_DAYS", "730")
                .parse::<i64>()
                .unwrap_or(730)
                .clamp(0, 36500),
            job_retention_days: env_or("SAMPATI_JOB_RETENTION_DAYS", "90")
                .parse::<i64>()
                .unwrap_or(90)
                .clamp(0, 36500),
            marketplace_enabled: env_bool("SAMPATI_MARKETPLACE_ENABLED", true),
            marketplace_index_url: env_or(
                "SAMPATI_MARKETPLACE_INDEX_URL",
                "https://raw.githubusercontent.com/VayuX-Systems/sampati-plugin-sdk/main/marketplace/registry.json",
            ),
            marketplace_registry_public_keys: env_or(
                "SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS",
                "",
            )
            .split(',')
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty())
            .collect(),
            marketplace_require_signature: env_bool("SAMPATI_MARKETPLACE_REQUIRE_SIGNATURE", false),
            demo_mode_enabled: env_bool("SAMPATI_DEMO_MODE_ENABLED", true),
            demo_dir,
            demo_workspace: false,
            bootstrap_token: env_secret("SAMPATI_BOOTSTRAP_TOKEN")?,
        })
    }

    pub fn for_test(temp_dir: &std::path::Path) -> Self {
        Self {
            env: "test".to_string(),
            log_level: "warn".to_string(),
            bind_addr: "127.0.0.1:0".to_string(),
            database_path: temp_dir.join("sampati_test.db"),
            storage_dir: temp_dir.join("blobs"),
            plugins_dir: temp_dir.join("plugins"),
            encryption_keys: vec![generate_ephemeral_secret(32)],
            jwt_secret: "test-jwt-secret-key-with-at-least-32-bytes-len".to_string(),
            api_key_digest_secret: generate_ephemeral_secret(48),
            jwt_expire_minutes: 480,
            auth_cookie_name: "sampati_session".to_string(),
            auth_cookie_secure: false,
            cors_origins: vec!["http://localhost:3000".to_string()],
            enforce_csrf_origin: true,
            login_rate_limit_max: 10,
            login_rate_limit_window_seconds: 60,
            trusted_proxies: Vec::new(),
            enable_hsts: false,
            proxy_secret: None,
            max_upload_bytes: 10_485_760,
            default_org_name: String::new(),
            default_entity_name: String::new(),
            default_entity_industry: String::new(),
            ai_provider: "none".to_string(),
            ai_model: String::new(),
            ai_api_key: String::new(),
            ai_base_url: String::new(),
            ai_timeout_seconds: 30,
            scheduler_enabled: false,
            evidence_retention_days: 365,
            finding_history_retention_days: 365,
            posture_retention_days: 730,
            job_retention_days: 90,
            marketplace_enabled: true,
            marketplace_index_url: format!(
                "file://{}",
                temp_dir.join("marketplace/registry.json").display()
            ),
            marketplace_registry_public_keys: Vec::new(),
            marketplace_require_signature: false,
            demo_mode_enabled: true,
            demo_dir: temp_dir.join("demo-workspace"),
            demo_workspace: false,
            bootstrap_token: None,
        }
    }
}

/// Every `SAMPATI_*` / `NEXT_PUBLIC_*` setting the product, the installers or
/// the Compose files understand. Anything else with those prefixes is almost
/// certainly a typo that would otherwise be ignored silently, so startup
/// warns about it by name. Installer/Compose-only names are listed too: a
/// native install loads the whole `.env`, and those must not warn.
const KNOWN_ENV_VARS: &[&str] = &[
    // Core engine settings read by this crate.
    "SAMPATI_ENV",
    "SAMPATI_LOG_LEVEL",
    "SAMPATI_BIND_ADDR",
    "SAMPATI_DATABASE_PATH",
    "SAMPATI_STORAGE_DIR",
    "SAMPATI_PLUGINS_DIR",
    "SAMPATI_DEMO_DIR",
    "SAMPATI_DEMO_MODE_ENABLED",
    "SAMPATI_MARKETPLACE_ENABLED",
    "SAMPATI_MARKETPLACE_INDEX_URL",
    "SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS",
    "SAMPATI_MARKETPLACE_REQUIRE_SIGNATURE",
    "SAMPATI_ENCRYPTION_KEYS",
    "SAMPATI_JWT_SECRET",
    "SAMPATI_API_KEY_DIGEST_SECRET",
    "SAMPATI_JWT_EXPIRE_MINUTES",
    "SAMPATI_BOOTSTRAP_TOKEN",
    "SAMPATI_AUTH_COOKIE_NAME",
    "SAMPATI_AUTH_COOKIE_SECURE",
    "SAMPATI_CORS_ORIGINS",
    "SAMPATI_ENFORCE_CSRF_ORIGIN",
    "SAMPATI_LOGIN_RATE_LIMIT_MAX",
    "SAMPATI_LOGIN_RATE_LIMIT_WINDOW_SECONDS",
    "SAMPATI_MAX_UPLOAD_BYTES",
    "SAMPATI_DEFAULT_ORG_NAME",
    "SAMPATI_DEFAULT_ENTITY_NAME",
    "SAMPATI_DEFAULT_ENTITY_INDUSTRY",
    "SAMPATI_TRUSTED_PROXIES",
    "SAMPATI_PROXY_SECRET",
    "SAMPATI_METRICS_TOKEN",
    "SAMPATI_WEBHOOK_ALLOW_PRIVATE",
    "SAMPATI_WEBHOOK_ALLOW_LOCAL_HTTP",
    "SAMPATI_LOCAL_COLLECTOR_ROOT",
    "SAMPATI_SCHEDULER_ENABLED",
    "SAMPATI_EVIDENCE_RETENTION_DAYS",
    "SAMPATI_FINDING_HISTORY_RETENTION_DAYS",
    "SAMPATI_POSTURE_RETENTION_DAYS",
    "SAMPATI_JOB_RETENTION_DAYS",
    "SAMPATI_AI_PROVIDER",
    "SAMPATI_AI_MODEL",
    "SAMPATI_AI_BASE_URL",
    "SAMPATI_AI_API_KEY",
    "SAMPATI_AI_TIMEOUT_SECONDS",
    // Dashboard settings.
    "SAMPATI_INTERNAL_API_URL",
    "SAMPATI_WEB_PORT",
    "SAMPATI_ENABLE_HSTS",
    "NEXT_PUBLIC_API_URL",
    "NEXT_PUBLIC_API_BASE_URL",
    // Installer / Compose settings.
    "SAMPATI_VERSION",
    "SAMPATI_IMAGE_CORE",
    "SAMPATI_IMAGE_WEB",
    "SAMPATI_API_PORT",
    "SAMPATI_WEB_LISTEN",
    "SAMPATI_DOMAIN",
    "SAMPATI_USE_CADDY",
    "SAMPATI_MODE",
    "SAMPATI_DOCKER_SOURCE",
    "SAMPATI_INSTALL_DIR",
    "SAMPATI_REPO_URL",
    "SAMPATI_GIT_BRANCH",
    "SAMPATI_RAW_BASE_URL",
    "SAMPATI_ENCRYPTION_KEYS_FILE",
    "SAMPATI_JWT_SECRET_FILE",
    "SAMPATI_API_KEY_DIGEST_SECRET_FILE",
    "SAMPATI_BOOTSTRAP_TOKEN_FILE",
    "SAMPATI_AI_API_KEY_FILE",
    "SAMPATI_MARKETPLACE_CACHE_PATH",
    "SAMPATI_CORE_PIDS_LIMIT",
    "SAMPATI_CORE_MEMORY_LIMIT",
    "SAMPATI_CORE_CPUS",
    "SAMPATI_WEB_PIDS_LIMIT",
    "SAMPATI_WEB_MEMORY_LIMIT",
    "SAMPATI_WEB_CPUS",
    "SAMPATI_CADDY_PIDS_LIMIT",
    "SAMPATI_CADDY_MEMORY_LIMIT",
    "SAMPATI_CADDY_CPUS",
    "SAMPATI_OFFLINE",
    "SAMPATI_NO_START",
    "SAMPATI_YES",
];

fn unknown_env_vars<'a>(keys: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut unknown: Vec<&str> = keys
        .into_iter()
        .filter(|key| key.starts_with("SAMPATI_") || key.starts_with("NEXT_PUBLIC_"))
        .filter(|key| !KNOWN_ENV_VARS.contains(key))
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    unknown
}

fn warn_unknown_env_vars() {
    let keys: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .collect();
    for key in unknown_env_vars(keys.iter().map(String::as_str)) {
        eprintln!(
            "warning: {key} is not a known Sampati setting and will be ignored; check for a typo"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::unknown_env_vars;

    #[test]
    fn unknown_sampati_settings_are_reported() {
        let keys = [
            "SAMPATI_ENV",
            "SAMPATI_JWT_SECRETS",
            "SAMPATI_HOST_PLUGINS_DIR",
            "NEXT_PUBLIC_API_URL",
            "NEXT_PUBLIC_TYPO",
            "PATH",
            "SAMPATI_JWT_SECRETS",
        ];
        assert_eq!(
            unknown_env_vars(keys),
            vec![
                "NEXT_PUBLIC_TYPO",
                "SAMPATI_HOST_PLUGINS_DIR",
                "SAMPATI_JWT_SECRETS"
            ]
        );
    }

    #[test]
    fn known_settings_do_not_warn() {
        assert!(unknown_env_vars(super::KNOWN_ENV_VARS.iter().copied()).is_empty());
    }
}

#[cfg(test)]
mod secret_handling_tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_secret_values() {
        let dir = std::env::temp_dir();
        let mut settings = Settings::for_test(&dir);
        settings.encryption_keys = vec!["v1:sentinel-encryption-value".to_string()];
        settings.jwt_secret = "sentinel-jwt-value".to_string();
        settings.api_key_digest_secret = "sentinel-digest-value".to_string();
        settings.ai_api_key = "sentinel-ai-value".to_string();
        settings.bootstrap_token = Some("sentinel-bootstrap-value".to_string());
        let rendered = format!("{settings:?}");
        for sentinel in [
            "sentinel-encryption-value",
            "sentinel-jwt-value",
            "sentinel-digest-value",
            "sentinel-ai-value",
            "sentinel-bootstrap-value",
        ] {
            assert!(!rendered.contains(sentinel), "Debug leaked {sentinel}");
        }
        assert!(rendered.contains("[redacted]"));
    }

    #[test]
    fn secret_file_is_read_and_both_forms_are_rejected() {
        let name = "SAMPATI_TEST_SECRET_FILE_PROBE";
        let path =
            std::env::temp_dir().join(format!("sampati-secret-probe-{}", std::process::id()));
        std::fs::write(&path, "file-secret-value\n").unwrap();
        // SAFETY: unique variable names used only by this test.
        unsafe {
            std::env::remove_var(name);
            std::env::set_var(format!("{name}_FILE"), &path);
        }
        assert_eq!(
            env_secret(name).unwrap().as_deref(),
            Some("file-secret-value")
        );
        // SAFETY: unique variable names used only by this test.
        unsafe { std::env::set_var(name, "direct-value") };
        assert!(env_secret(name).is_err());
        // SAFETY: unique variable names used only by this test.
        unsafe {
            std::env::remove_var(name);
            std::env::remove_var(format!("{name}_FILE"));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn encryption_key_secret_strips_only_a_valid_version_prefix() {
        assert_eq!(encryption_key_secret("v2:abcdef"), "abcdef");
        assert_eq!(encryption_key_secret("plainsecret"), "plainsecret");
        assert_eq!(
            encryption_key_secret("not a version:abcdef"),
            "not a version:abcdef"
        );
    }
}
