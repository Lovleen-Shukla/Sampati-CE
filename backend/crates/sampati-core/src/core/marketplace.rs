use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::contracts::{PermissionDecl, PluginType, RuntimeKind};
use crate::core::audit::append_audit_event;
use crate::core::plugin_installer::{
    InstalledPluginRecord, PluginProvenance, install_plugin_archive_from_source,
};
use crate::core::plugin_lifecycle::{check_sdk_range_compatibility, is_downgrade};
use crate::core::plugin_loader::PluginRegistry;
use crate::db::Database;

const MAX_INDEX_BYTES: usize = 5 * 1024 * 1024;
const MAX_ARCHIVE_DOWNLOAD_BYTES: usize = 50 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Domain separator for the registry signature, so a signature made for any
/// other purpose can never be replayed as a marketplace registry signature.
/// The signed message is this prefix followed by the exact registry bytes.
const REGISTRY_SIGNATURE_DOMAIN: &[u8] = b"sampati-marketplace-registry-v1\n";

/// Ed25519 public keys (base64, 32 raw bytes) whose registry signatures this
/// build trusts out of the box. The marketplace maintainers generate the
/// keypair with `sampati-ce marketplace-keygen`, keep the private key
/// offline, publish `registry.json.sig` next to the registry, and add the
/// public key here in a release. Until a key is embedded, operators can pin
/// one with `SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS`; a remote registry
/// that cannot be verified is then shown as unsigned and installing from it
/// needs an explicit acknowledgement. Once any key is trusted (embedded or
/// pinned), a missing or invalid signature rejects the registry outright.
const TRUSTED_REGISTRY_PUBLIC_KEYS: &[&str] = &[];

/// How the registry that produced a response was authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryTrust {
    /// `"verified"` when a trusted Ed25519 signature checked out,
    /// `"unsigned"` when no trusted signature could be verified.
    pub status: String,
    /// Fingerprint of the key that signed, when verified.
    pub signing_key_id: Option<String>,
    /// SHA-256 of the exact registry bytes that were authenticated.
    pub registry_sha256: String,
    /// Human-readable explanation shown where users install plugins.
    pub detail: String,
}

/// Operator-pinned registry trust settings, from `Settings`.
#[derive(Debug, Clone, Default)]
pub struct MarketplaceTrustConfig {
    /// Extra trusted Ed25519 public keys (base64), on top of the embedded
    /// ones. Pinning any key makes a valid signature mandatory.
    pub public_keys: Vec<String>,
    /// Reject a remote registry with no verifiable signature even when no
    /// key is pinned yet.
    pub require_signature: bool,
}

/// What the user approved on screen, pinned so the install installs exactly
/// that release even if the registry changed after the page loaded.
#[derive(Debug, Clone, Default)]
pub struct MarketplaceInstallApproval {
    pub expected_artifact_sha256: Option<String>,
    pub expected_commit_sha: Option<String>,
    /// Explicit acknowledgement for installing from a remote registry whose
    /// signature could not be verified.
    pub allow_unsigned_registry: bool,
}

fn registry_key_id(public_key_bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key_bytes))[..16].to_string()
}

fn decode_public_key(raw: &str) -> Result<[u8; 32], String> {
    let bytes = BASE64_STANDARD
        .decode(raw.trim())
        .map_err(|e| format!("invalid base64 marketplace registry public key: {e}"))?;
    bytes.try_into().map_err(|_| {
        "marketplace registry public key must be 32 raw Ed25519 bytes, base64-encoded".to_string()
    })
}

fn trusted_public_keys(config: &MarketplaceTrustConfig) -> Result<Vec<[u8; 32]>, String> {
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for raw in TRUSTED_REGISTRY_PUBLIC_KEYS
        .iter()
        .map(|k| k.to_string())
        .chain(config.public_keys.iter().cloned())
    {
        if raw.trim().is_empty() {
            continue;
        }
        // A malformed pinned key is a misconfiguration: fail closed instead
        // of silently falling back to trusting an unsigned registry.
        let key = decode_public_key(&raw)?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

#[derive(Debug, Deserialize)]
struct RegistrySignatureEnvelope {
    algorithm: String,
    #[serde(default)]
    key_id: Option<String>,
    signature: String,
}

/// Authenticate exact registry bytes against the detached signature fetched
/// from `<index_url>.sig`. Returns `Err` when the registry must be rejected
/// before any listing or install is trusted; an `Ok` with status
/// `"unsigned"` means nothing could be verified and callers must surface
/// that (and, for installs, require explicit acknowledgement).
pub fn verify_registry_trust(
    raw_registry: &[u8],
    raw_signature: Option<&[u8]>,
    config: &MarketplaceTrustConfig,
    is_local_file: bool,
) -> Result<RegistryTrust, String> {
    let registry_sha256 = hex::encode(Sha256::digest(raw_registry));
    let keys = trusted_public_keys(config)?;
    let signature_required = config.require_signature || !keys.is_empty();
    let unsigned = |detail: String| RegistryTrust {
        status: "unsigned".to_string(),
        signing_key_id: None,
        registry_sha256: registry_sha256.clone(),
        detail,
    };

    let Some(raw_signature) = raw_signature else {
        if signature_required && !is_local_file {
            return Err(
                "Marketplace registry signature is missing (expected a detached Ed25519                  signature next to the registry) and a trusted registry key is pinned;                  refusing to trust the registry."
                    .to_string(),
            );
        }
        return Ok(unsigned(if is_local_file {
            "Local marketplace mirror configured by the operator; no registry signature verified."
                .to_string()
        } else {
            "Registry is not signed by a trusted key yet, so its listings are not              cryptographically authenticated."
                .to_string()
        }));
    };

    let envelope: RegistrySignatureEnvelope = serde_json::from_slice(raw_signature)
        .map_err(|e| format!("Invalid marketplace registry signature file: {e}"))?;
    if !envelope.algorithm.eq_ignore_ascii_case("ed25519") {
        return Err(format!(
            "Unsupported marketplace registry signature algorithm '{}'; refusing to trust the registry.",
            envelope.algorithm
        ));
    }
    let signature_bytes = BASE64_STANDARD
        .decode(envelope.signature.trim())
        .map_err(|e| format!("Invalid marketplace registry signature encoding: {e}"))?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        "Marketplace registry signature must be 64 raw Ed25519 bytes, base64-encoded.".to_string()
    })?;

    if keys.is_empty() {
        // A signature nobody pinned a key for proves nothing. Treat the
        // registry as unsigned (acknowledgement-gated) rather than verified,
        // and say exactly how to pin the key.
        return Ok(unsigned(
            "Registry carries an Ed25519 signature, but no trusted registry key is pinned              in this build or via SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS, so it was not verified."
                .to_string(),
        ));
    }

    let mut message = Vec::with_capacity(REGISTRY_SIGNATURE_DOMAIN.len() + raw_registry.len());
    message.extend_from_slice(REGISTRY_SIGNATURE_DOMAIN);
    message.extend_from_slice(raw_registry);
    for key_bytes in &keys {
        let key_id = registry_key_id(key_bytes);
        if let Some(claimed) = envelope.key_id.as_deref()
            && !claimed.trim().eq_ignore_ascii_case(&key_id)
        {
            continue;
        }
        let verifying_key = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
            "Pinned marketplace registry public key is not a valid Ed25519 key.".to_string()
        })?;
        if verifying_key.verify_strict(&message, &signature).is_ok() {
            return Ok(RegistryTrust {
                status: "verified".to_string(),
                signing_key_id: Some(key_id),
                registry_sha256,
                detail: "Registry signature verified against a trusted Ed25519 key.".to_string(),
            });
        }
    }
    Err(
        "Marketplace registry signature verification failed: the registry does not match          its detached signature, or it was signed by an untrusted key. Refusing to trust          any listing from it."
            .to_string(),
    )
}

/// Generate a fresh registry signing keypair. Returns
/// `(private_key_base64, public_key_base64, key_id)`. The private key is the
/// marketplace root of trust: keep it offline, never commit it.
pub fn generate_registry_keypair() -> (String, String, String) {
    use rand::RngCore as _;
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let public = signing_key.verifying_key().to_bytes();
    (
        BASE64_STANDARD.encode(seed),
        BASE64_STANDARD.encode(public),
        registry_key_id(&public),
    )
}

/// Sign exact registry bytes, producing the detached signature envelope to
/// publish as `<registry>.sig` next to the registry.
pub fn sign_registry_bytes(
    raw_registry: &[u8],
    private_key_base64: &str,
) -> Result<(String, String, String), String> {
    use ed25519_dalek::Signer as _;
    let seed = decode_public_key(private_key_base64)
        .map_err(|e| e.replace("public key", "private key"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public = signing_key.verifying_key().to_bytes();
    let key_id = registry_key_id(&public);
    let mut message = Vec::with_capacity(REGISTRY_SIGNATURE_DOMAIN.len() + raw_registry.len());
    message.extend_from_slice(REGISTRY_SIGNATURE_DOMAIN);
    message.extend_from_slice(raw_registry);
    let signature = signing_key.sign(&message);
    let envelope = serde_json::json!({
        "algorithm": "ed25519",
        "key_id": key_id,
        "signature": BASE64_STANDARD.encode(signature.to_bytes()),
    });
    Ok((
        serde_json::to_string_pretty(&envelope)
            .map_err(|e| format!("Failed encoding registry signature: {e}"))?,
        BASE64_STANDARD.encode(public),
        key_id,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceAuthor {
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub contact: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceVerification {
    pub status: String,
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceVersionEntry {
    pub version: String,
    pub commit_sha: String,
    pub archive_url: String,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub sdk_version: String,
    #[serde(default)]
    pub runtime: Option<RuntimeKind>,
    #[serde(default)]
    pub release_notes: String,
    pub published_at: String,
    pub verification: MarketplaceVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceListing {
    pub schema_version: String,
    pub plugin_id: String,
    pub name: String,
    pub description: String,
    pub plugin_type: PluginType,
    pub license: String,
    pub repository: String,
    #[serde(default)]
    pub homepage: Option<String>,
    pub author: MarketplaceAuthor,
    pub latest_verified_version: Option<String>,
    #[serde(default)]
    pub permissions: Vec<PermissionDecl>,
    /// Hostnames the plugin declares it contacts; the sandbox
    /// egress proxy enforces the manifest copy of this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub provides_evidence_types: Vec<String>,
    #[serde(default)]
    pub requires_evidence_types: Vec<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub framework_version: Option<String>,
    pub versions: Vec<MarketplaceVersionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceSecurityPolicy {
    #[serde(default)]
    pub requires_maintainer_review: bool,
    #[serde(default)]
    pub requires_commit_sha_pin: bool,
    #[serde(default)]
    pub requires_sha256_integrity: bool,
    #[serde(default)]
    pub update_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceRegistry {
    pub schema_version: String,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub security_policy: Option<MarketplaceSecurityPolicy>,
    #[serde(default)]
    pub plugins: Vec<MarketplaceListing>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceFetchResponse {
    pub enabled: bool,
    pub index_url: String,
    pub generated_at: Option<String>,
    pub security_policy: Option<MarketplaceSecurityPolicy>,
    pub plugins: Vec<MarketplaceListing>,
    pub fetch_error: Option<String>,
    /// True when the live index could not be fetched and `plugins` come
    /// from the on-disk cache of the last successful fetch.
    #[serde(default)]
    pub cached: bool,
    /// When the cached index was originally fetched (RFC 3339), if cached.
    #[serde(default)]
    pub cached_at: Option<String>,
    /// `"verified"` when the registry's detached Ed25519 signature checked
    /// out against a trusted key, `"unsigned"` when it could not be
    /// verified. A registry whose signature fails is never listed.
    #[serde(default)]
    pub signature_status: String,
    /// Fingerprint of the trusted key that signed the registry, if verified.
    #[serde(default)]
    pub signing_key_id: Option<String>,
    /// SHA-256 of the exact registry bytes that were authenticated.
    #[serde(default)]
    pub registry_sha256: Option<String>,
    /// Plain-language trust explanation for the install UI.
    #[serde(default)]
    pub signature_detail: Option<String>,
}

/// On-disk copy of the last successfully fetched marketplace index, so the
/// plugins page still lists plugins when the network is unavailable. The
/// exact registry and signature bytes are cached (base64) so the cached
/// copy is re-authenticated on every read: a cache edited on disk fails
/// signature verification exactly like a tampered live registry. Installs
/// still verify commit SHA and SHA-256 digests.
#[derive(Debug, Serialize, Deserialize)]
struct MarketplaceIndexCache {
    index_url: String,
    fetched_at: String,
    registry_b64: String,
    #[serde(default)]
    signature_b64: Option<String>,
}

/// Where the marketplace index cache lives: `SAMPATI_MARKETPLACE_CACHE_PATH`
/// when set, otherwise next to the database file (so the demo workspace,
/// which has its own database, gets its own cache).
pub fn marketplace_cache_path(settings: &crate::config::Settings) -> PathBuf {
    if let Ok(raw) = std::env::var("SAMPATI_MARKETPLACE_CACHE_PATH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let anchor = if settings.database_path.as_os_str() == ":memory:" {
        &settings.storage_dir
    } else {
        &settings.database_path
    };
    match anchor.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join("marketplace-index-cache.json")
        }
        _ => PathBuf::from("marketplace-index-cache.json"),
    }
}

fn write_index_cache(
    cache_path: &Path,
    index_url: &str,
    raw_registry: &[u8],
    raw_signature: Option<&[u8]>,
) {
    let cache = MarketplaceIndexCache {
        index_url: index_url.to_string(),
        fetched_at: crate::db::now_iso(),
        registry_b64: BASE64_STANDARD.encode(raw_registry),
        signature_b64: raw_signature.map(|sig| BASE64_STANDARD.encode(sig)),
    };
    let Ok(raw) = serde_json::to_vec(&cache) else {
        return;
    };
    if let Some(parent) = cache_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    // Write-then-rename so a crash mid-write never leaves a torn cache.
    let tmp_path = cache_path.with_extension("json.tmp");
    if std::fs::write(&tmp_path, raw).is_ok() {
        let _ = std::fs::rename(&tmp_path, cache_path);
    }
}

struct CachedIndex {
    fetched_at: String,
    registry: MarketplaceRegistry,
    trust: RegistryTrust,
}

fn read_index_cache(
    cache_path: &Path,
    index_url: &str,
    trust_config: &MarketplaceTrustConfig,
) -> Option<CachedIndex> {
    // Base64 inflates by a third; allow for that plus envelope overhead.
    let raw = std::fs::read(cache_path).ok()?;
    if raw.len() > (MAX_INDEX_BYTES * 4) / 3 + 64 * 1024 {
        return None;
    }
    let cache: MarketplaceIndexCache = serde_json::from_slice(&raw).ok()?;
    if cache.index_url != index_url {
        return None;
    }
    let raw_registry = BASE64_STANDARD.decode(&cache.registry_b64).ok()?;
    if raw_registry.len() > MAX_INDEX_BYTES {
        return None;
    }
    let raw_signature = match cache.signature_b64.as_deref() {
        Some(encoded) => Some(BASE64_STANDARD.decode(encoded).ok()?),
        None => None,
    };
    let is_local_file = index_url.trim().starts_with("file://");
    let trust = verify_registry_trust(
        &raw_registry,
        raw_signature.as_deref(),
        trust_config,
        is_local_file,
    )
    .ok()?;
    let registry: MarketplaceRegistry = serde_json::from_slice(&raw_registry).ok()?;
    if registry.schema_version != "1.0.0" {
        return None;
    }
    Some(CachedIndex {
        fetched_at: cache.fetched_at,
        registry,
        trust,
    })
}

fn cached_fallback(
    cache_path: Option<&Path>,
    index_url: &str,
    trust_config: &MarketplaceTrustConfig,
    error: String,
) -> MarketplaceFetchResponse {
    let is_local_file = index_url.trim().starts_with("file://");
    if let Some(path) = cache_path
        && let Some(cache) = read_index_cache(path, index_url, trust_config)
    {
        return MarketplaceFetchResponse {
            enabled: true,
            index_url: index_url.to_string(),
            generated_at: cache.registry.generated_at,
            security_policy: cache.registry.security_policy,
            plugins: filter_valid_pinned_listings(cache.registry.plugins, is_local_file),
            fetch_error: Some(format!(
                "{error} Showing the marketplace index cached at {}; it may be out of date.",
                cache.fetched_at
            )),
            cached: true,
            cached_at: Some(cache.fetched_at),
            signature_status: cache.trust.status,
            signing_key_id: cache.trust.signing_key_id,
            registry_sha256: Some(cache.trust.registry_sha256),
            signature_detail: Some(cache.trust.detail),
        };
    }
    MarketplaceFetchResponse {
        enabled: true,
        index_url: index_url.to_string(),
        generated_at: None,
        security_policy: None,
        plugins: Vec::new(),
        fetch_error: Some(error),
        cached: false,
        cached_at: None,
        signature_status: "unsigned".to_string(),
        signing_key_id: None,
        registry_sha256: None,
        signature_detail: None,
    }
}

fn is_hex_len(val: &str, expected_len: usize) -> bool {
    val.len() == expected_len && val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_loopback_http(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://127.0.0.1/")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://localhost/")
}

fn validate_marketplace_url(
    url: &str,
    allow_local_file: bool,
    allow_dev_http: bool,
) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        return Ok(());
    }
    if allow_dev_http && is_loopback_http(trimmed) {
        return Ok(());
    }
    if allow_local_file && trimmed.starts_with("file://") {
        return Ok(());
    }
    Err(format!(
        "Blocked insecure marketplace URL '{trimmed}' (HTTPS required)"
    ))
}

fn file_url_to_path(url: &str) -> Result<PathBuf, String> {
    let raw = url
        .strip_prefix("file://")
        .ok_or_else(|| "Expected file:// URL".to_string())?;
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err("file:// marketplace path must be absolute".to_string());
    }
    Ok(path)
}

async fn fetch_bounded_bytes(
    url: &str,
    max_bytes: usize,
    allow_local_file: bool,
    allow_dev_http: bool,
) -> Result<Vec<u8>, String> {
    validate_marketplace_url(url, allow_local_file, allow_dev_http)?;
    if url.trim().starts_with("file://") {
        let path = file_url_to_path(url.trim())?;
        // Stream the local mirror too, so an oversized file is refused
        // while reading instead of after it is fully in memory.
        let mut file = tokio::fs::File::open(&path).await.map_err(|e| {
            format!(
                "Failed reading local marketplace mirror '{}': {e}",
                path.display()
            )
        })?;
        use tokio::io::AsyncReadExt as _;
        let mut data = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buf)
                .await
                .map_err(|e| format!("Failed reading local marketplace mirror: {e}"))?;
            if read == 0 {
                break;
            }
            if data.len() + read > max_bytes {
                return Err(format!(
                    "Local marketplace file exceeds {max_bytes} bytes limit"
                ));
            }
            data.extend_from_slice(&buf[..read]);
        }
        return Ok(data);
    }

    // Redirects: at most 5 hops, and every hop must stay on HTTPS (loopback
    // HTTP only in development/test, matching the initial URL rule). A
    // downgrade to plain HTTP, a file:// hop, or any other scheme refuses
    // the whole download. Cross-host HTTPS hops stay allowed because
    // GitHub release assets redirect to a signed storage URL; the pinned
    // SHA-256 still decides whether the bytes are accepted.
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many marketplace redirects");
        }
        let next = attempt.url();
        let scheme_ok = next.scheme() == "https"
            || (allow_dev_http
                && next.scheme() == "http"
                && matches!(next.host_str(), Some("127.0.0.1") | Some("localhost")));
        if scheme_ok {
            attempt.follow()
        } else {
            attempt.error("refusing insecure marketplace redirect")
        }
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .redirect(redirect_policy)
        .user_agent("sampati-ce/0.1.4-beta")
        .build()
        .map_err(|e| format!("Failed creating HTTP client: {e}"))?;

    let mut resp = client
        .get(url.trim())
        .send()
        .await
        .map_err(|e| format!("Marketplace request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Marketplace server returned HTTP {} for '{}'",
            resp.status(),
            url.trim()
        ));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(format!(
            "Marketplace payload exceeds maximum size of {} MB",
            max_bytes / (1024 * 1024)
        ));
    }
    // Stream the body and enforce the limit while downloading: a server
    // that lies about (or omits) Content-Length cannot make us buffer more
    // than the limit before the refusal.
    let mut data: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading marketplace response body: {e}"))?
    {
        if data.len() + chunk.len() > max_bytes {
            return Err(format!(
                "Marketplace payload exceeds maximum size of {} MB",
                max_bytes / (1024 * 1024)
            ));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// Fetch the detached registry signature from `<index_url>.sig`. A missing
/// signature (HTTP 404, absent local file, unreachable signature URL) is
/// `None`; whether that is acceptable is decided by `verify_registry_trust`
/// from the pinned-key configuration, not here.
async fn fetch_registry_signature(index_url: &str, allow_dev_http: bool) -> Option<Vec<u8>> {
    let signature_url = format!("{}.sig", index_url.trim());
    let is_local_file = signature_url.starts_with("file://");
    fetch_bounded_bytes(
        &signature_url,
        MAX_SIGNATURE_BYTES,
        is_local_file,
        allow_dev_http,
    )
    .await
    .ok()
}

/// Split an HTTPS URL into (host, path segments) without pulling in a URL
/// parser dependency. Rejects credentials, ports other than 443, queries
/// and fragments in the parts we compare, so look-alike URLs cannot pass
/// as the claimed repository.
fn parse_https_url(url: &str) -> Option<(String, Vec<String>)> {
    let rest = url.trim().strip_prefix("https://")?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return None,
        None => authority,
    };
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<String> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.to_string())
        .collect();
    Some((host.to_ascii_lowercase(), segments))
}

/// Bind an archive to the source repository and commit the listing claims.
/// The signed registry attests the hashes; this check additionally proves
/// the archive is actually served from the claimed repository, so a listing
/// cannot point at an unrelated host while borrowing a trusted repo name.
///
/// Accepted shapes for a GitHub repository `owner/repo`:
/// - `github.com/owner/repo/releases/download/<version|vVersion>/...`
/// - `github.com/owner/repo/archive/<commit_sha>.tar.gz|.zip`
/// - `codeload.github.com/owner/repo/tar.gz|zip/<commit_sha>`
/// - `raw.githubusercontent.com/owner/repo/<commit_sha>/...`
///
/// For any other HTTPS repository host, the archive must live under the
/// repository path on the same host. A `file://` archive is only accepted
/// from an operator-configured local mirror registry.
pub fn verify_archive_source_binding(
    repository: &str,
    archive_url: &str,
    version: &str,
    commit_sha: &str,
    index_is_local_file: bool,
) -> Result<(), String> {
    let archive = archive_url.trim();
    if archive.starts_with("file://") {
        if index_is_local_file {
            return Ok(());
        }
        return Err(
            "Archive URL uses file:// but the registry is remote; refusing install.".to_string(),
        );
    }
    let reject = || {
        format!(
            "Archive '{archive}' is not bound to the claimed source repository              '{repository}' at commit {commit_sha}; refusing install."
        )
    };
    let (repo_host, repo_segments) = parse_https_url(repository).ok_or_else(reject)?;
    if repo_segments.len() < 2 {
        return Err(reject());
    }
    let owner = repo_segments[0].to_ascii_lowercase();
    let repo = repo_segments[1]
        .trim_end_matches(".git")
        .to_ascii_lowercase();
    let (archive_host, archive_segments) = parse_https_url(archive).ok_or_else(reject)?;
    let seg = |index: usize| {
        archive_segments
            .get(index)
            .map(|value| value.to_ascii_lowercase())
    };
    let owner_repo_match = seg(0).as_deref() == Some(owner.as_str())
        && seg(1)
            .map(|value| value.trim_end_matches(".git").to_string())
            .as_deref()
            == Some(repo.as_str());

    if repo_host == "github.com" {
        let version_tag = version.trim().trim_start_matches('v').to_ascii_lowercase();
        let bound = owner_repo_match
            && match archive_host.as_str() {
                "github.com" => {
                    // Release asset under the version tag the user approved.
                    (seg(2).as_deref() == Some("releases")
                        && seg(3).as_deref() == Some("download")
                        && seg(4).is_some_and(|tag| {
                            tag.trim_start_matches('v') == version_tag
                        })
                        && archive_segments.len() > 5)
                        // Source archive of the exact pinned commit.
                        || (seg(2).as_deref() == Some("archive")
                            && seg(3).is_some_and(|name| {
                                name == format!("{commit_sha}.tar.gz")
                                    || name == format!("{commit_sha}.zip")
                            }))
                }
                "codeload.github.com" => {
                    matches!(seg(2).as_deref(), Some("tar.gz") | Some("zip"))
                        && seg(3).as_deref() == Some(commit_sha)
                }
                "raw.githubusercontent.com" => seg(2).as_deref() == Some(commit_sha),
                _ => false,
            };
        return if bound { Ok(()) } else { Err(reject()) };
    }

    // Non-GitHub forge: same host, archive under the repository path.
    let repo_path: Vec<String> = repo_segments
        .iter()
        .map(|segment| segment.to_ascii_lowercase())
        .collect();
    let archive_path: Vec<String> = archive_segments
        .iter()
        .map(|segment| segment.to_ascii_lowercase())
        .collect();
    if archive_host == repo_host
        && archive_path.len() > repo_path.len()
        && archive_path[..repo_path.len()] == repo_path[..]
    {
        Ok(())
    } else {
        Err(reject())
    }
}

/// Reviewer strings that name a team or role, not a person. A verified badge
/// must name who reviewed the exact version, so these never count as a review.
const GENERIC_REVIEWERS: &[&str] = &[
    "maintainer",
    "maintainers",
    "maintainer-team",
    "maintainer team",
    "sampati maintainers",
    "vayux",
    "vayux systems",
    "vayux systems llp",
    "admin",
    "system",
];

pub fn is_named_reviewer(reviewer: &str) -> bool {
    let trimmed = reviewer.trim();
    !trimmed.is_empty()
        && !trimmed.to_ascii_lowercase().contains("maintainer")
        && !GENERIC_REVIEWERS
            .iter()
            .any(|g| trimmed.eq_ignore_ascii_case(g))
}

/// A release is verified only when the registry entry for that exact version
/// says so *and* names a reviewer and a valid review date, and the listing's
/// `latest_verified_version` points at this version. The status word alone
/// is never enough.
fn has_complete_review(version: &MarketplaceVersionEntry) -> bool {
    version.verification.status == "verified"
        && version
            .verification
            .reviewed_by
            .as_deref()
            .is_some_and(is_named_reviewer)
        && version
            .verification
            .reviewed_at
            .as_deref()
            .is_some_and(|at| chrono::DateTime::parse_from_rfc3339(at.trim()).is_ok())
}

pub fn is_verified_release(
    listing: &MarketplaceListing,
    version: &MarketplaceVersionEntry,
) -> bool {
    has_complete_review(version)
        && listing.latest_verified_version.as_deref() == Some(version.version.as_str())
}

/// Persist the registry's revoked versions so already-installed copies stop
/// collecting, not just stop installing. Called after every successful
/// registry fetch; a failed fetch leaves the last known revocations in place
/// (fail closed). Versions no longer revoked in a fresh registry are cleared.
pub fn sync_revoked_versions(
    conn: &Connection,
    listings: &[MarketplaceListing],
) -> Result<Vec<(String, String)>, String> {
    let mut revoked: Vec<(String, String, Option<String>)> = Vec::new();
    for listing in listings {
        for version in &listing.versions {
            if version.verification.status == "revoked" {
                revoked.push((
                    listing.plugin_id.clone(),
                    version.version.clone(),
                    version.verification.notes.clone(),
                ));
            }
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| format!("Failed starting revocation sync: {e}"))?;
    let result = (|| -> Result<(), String> {
        conn.execute("DELETE FROM revoked_plugin_versions", [])
            .map_err(|e| format!("Failed clearing revoked plugin versions: {e}"))?;
        for (plugin_id, version, notes) in &revoked {
            conn.execute(
                "INSERT INTO revoked_plugin_versions (plugin_id, version, notes, synced_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![plugin_id, version, notes, crate::db::now_iso()],
            )
            .map_err(|e| format!("Failed recording revoked plugin version: {e}"))?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => conn
            .execute_batch("COMMIT")
            .map_err(|e| format!("Failed committing revocation sync: {e}"))?,
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err);
        }
    }
    Ok(revoked
        .into_iter()
        .map(|(plugin_id, version, _)| (plugin_id, version))
        .collect())
}

/// True when this exact installed plugin version is revoked in the last
/// synced registry. Checked before every collection and health check, so a
/// revoked version stops running even if it was installed before revocation.
pub fn is_version_revoked(
    conn: &Connection,
    plugin_id: &str,
    version: &str,
) -> Result<bool, String> {
    let found: Option<String> = conn
        .query_row(
            "SELECT version FROM revoked_plugin_versions WHERE plugin_id = ?1 AND version = ?2",
            params![plugin_id, version],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed checking revoked plugin versions: {e}"))?;
    Ok(found.is_some())
}

fn filter_valid_pinned_listings(
    plugins: Vec<MarketplaceListing>,
    index_is_local_file: bool,
) -> Vec<MarketplaceListing> {
    plugins
        .into_iter()
        .filter_map(|mut p| {
            let repository = p.repository.clone();
            p.versions.retain(|v| {
                matches!(
                    v.verification.status.as_str(),
                    "verified" | "pending" | "revoked"
                ) && is_hex_len(&v.commit_sha, 40)
                    && is_hex_len(&v.artifact_sha256, 64)
                    && is_hex_len(&v.manifest_sha256, 64)
                    // A listing whose archive is not served from the
                    // repository it claims is never shown as installable.
                    && verify_archive_source_binding(
                        &repository,
                        &v.archive_url,
                        &v.version,
                        &v.commit_sha,
                        index_is_local_file,
                    )
                    .is_ok()
            });
            // A "verified" status without a named reviewer, a valid date and
            // a matching latest_verified_version is not a review: present it
            // as pending so no badge or silent install is based on it.
            for v in &mut p.versions {
                if v.verification.status == "verified"
                    && !(has_complete_review(v)
                        && p.latest_verified_version.as_deref() == Some(v.version.as_str()))
                {
                    v.verification.status = "pending".to_string();
                }
            }
            if let Some(latest) = &p.latest_verified_version
                && !p
                    .versions
                    .iter()
                    .any(|v| &v.version == latest && v.verification.status == "verified")
            {
                p.latest_verified_version = None;
            }
            if p.versions.is_empty() { None } else { Some(p) }
        })
        .collect()
}

pub async fn fetch_marketplace_index(
    enabled: bool,
    index_url: &str,
    env: &str,
    cache_path: Option<&Path>,
    trust_config: &MarketplaceTrustConfig,
) -> MarketplaceFetchResponse {
    if !enabled {
        return MarketplaceFetchResponse {
            enabled: false,
            index_url: index_url.to_string(),
            generated_at: None,
            security_policy: None,
            plugins: Vec::new(),
            fetch_error: None,
            cached: false,
            cached_at: None,
            signature_status: "unsigned".to_string(),
            signing_key_id: None,
            registry_sha256: None,
            signature_detail: None,
        };
    }

    let allow_dev_http = env == "development" || env == "test";
    let allow_local_file = index_url.trim().starts_with("file://");

    match fetch_bounded_bytes(index_url, MAX_INDEX_BYTES, allow_local_file, allow_dev_http).await {
        Ok(raw) => {
            // Authenticate the exact bytes before parsing or trusting any
            // entry: a tampered registry is rejected here, before listing
            // or install, whenever a trusted key is pinned.
            let raw_signature = fetch_registry_signature(index_url, allow_dev_http).await;
            let trust = match verify_registry_trust(
                &raw,
                raw_signature.as_deref(),
                trust_config,
                allow_local_file,
            ) {
                Ok(trust) => trust,
                Err(err) => {
                    return cached_fallback(cache_path, index_url, trust_config, format!("{err}."));
                }
            };
            match serde_json::from_slice::<MarketplaceRegistry>(&raw) {
                Ok(reg) => {
                    if reg.schema_version != "1.0.0" {
                        return cached_fallback(
                            cache_path,
                            index_url,
                            trust_config,
                            format!(
                                "Unsupported marketplace index schema_version '{}'.",
                                reg.schema_version
                            ),
                        );
                    }
                    if let Some(path) = cache_path {
                        write_index_cache(path, index_url, &raw, raw_signature.as_deref());
                    }
                    MarketplaceFetchResponse {
                        enabled: true,
                        index_url: index_url.to_string(),
                        generated_at: reg.generated_at,
                        security_policy: reg.security_policy,
                        plugins: filter_valid_pinned_listings(reg.plugins, allow_local_file),
                        fetch_error: None,
                        cached: false,
                        cached_at: None,
                        signature_status: trust.status,
                        signing_key_id: trust.signing_key_id,
                        registry_sha256: Some(trust.registry_sha256),
                        signature_detail: Some(trust.detail),
                    }
                }
                Err(e) => cached_fallback(
                    cache_path,
                    index_url,
                    trust_config,
                    format!("Invalid marketplace registry JSON: {e}."),
                ),
            }
        }
        Err(err) => cached_fallback(cache_path, index_url, trust_config, format!("{err}.")),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn install_from_marketplace(
    plugins_dir: &Path,
    db: &Database,
    enabled: bool,
    index_url: &str,
    env: &str,
    plugin_id: &str,
    requested_version: Option<&str>,
    allow_unverified: bool,
    acknowledge_changes: bool,
    confirm_overwrite_local_edits: bool,
    approval: &MarketplaceInstallApproval,
    trust_config: &MarketplaceTrustConfig,
    actor: &str,
    org_id: &str,
    entity_id: &str,
) -> Result<(PluginRegistry, InstalledPluginRecord), String> {
    if !enabled {
        return Err(
            "Marketplace integration is disabled (SAMPATI_MARKETPLACE_ENABLED=false)".to_string(),
        );
    }
    let allow_dev_http = env == "development" || env == "test";
    let index_is_file = index_url.trim().starts_with("file://");
    let raw_index =
        fetch_bounded_bytes(index_url, MAX_INDEX_BYTES, index_is_file, allow_dev_http).await?;
    // Authenticate before trusting any entry. A registry whose signature
    // fails (or is missing while a key is pinned) is rejected before any
    // install; an unverifiable remote registry needs the user's explicit
    // acknowledgement, exactly like an unreviewed release.
    let raw_signature = fetch_registry_signature(index_url, allow_dev_http).await;
    let trust = verify_registry_trust(
        &raw_index,
        raw_signature.as_deref(),
        trust_config,
        index_is_file,
    )?;
    if trust.status != "verified" && !index_is_file && !approval.allow_unsigned_registry {
        return Err(format!(
            "Marketplace registry is UNSIGNED ({}). Acknowledge risk explicitly \
             (`allow_unsigned_registry: true`) before installing from it.",
            trust.detail
        ));
    }
    let reg: MarketplaceRegistry = serde_json::from_slice(&raw_index)
        .map_err(|e| format!("Invalid marketplace registry JSON: {e}"))?;
    if reg.schema_version != "1.0.0" {
        return Err(format!(
            "Unsupported marketplace index schema_version '{}'",
            reg.schema_version
        ));
    }

    {
        let conn = db.lock();
        sync_revoked_versions(&conn, &reg.plugins)?;
    }

    let listing = reg
        .plugins
        .iter()
        .find(|p| p.plugin_id == plugin_id)
        .ok_or_else(|| format!("Plugin '{plugin_id}' not found in Marketplace index"))?;

    let target_ver = requested_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(listing.latest_verified_version.as_deref())
        .or_else(|| {
            listing
                .versions
                .iter()
                .find(|v| v.verification.status != "revoked")
                .map(|v| v.version.as_str())
        })
        .ok_or_else(|| format!("Plugin '{plugin_id}' has no installable release version"))?;

    let version_entry = listing
        .versions
        .iter()
        .find(|v| v.version == target_ver)
        .ok_or_else(|| {
            format!("Version '{target_ver}' for '{plugin_id}' is not published in Marketplace")
        })?;

    // Silent downgrades are blocked and SDK compatibility is checked
    // before the archive is downloaded, not after it is installed.
    {
        let conn = db.lock();
        let installed_version: Option<String> = conn
            .query_row(
                "SELECT version FROM installed_plugins WHERE plugin_id = ?1",
                params![plugin_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed checking installed version: {e}"))?;
        if let Some(installed) = installed_version
            && is_downgrade(&installed, &version_entry.version)
        {
            return Err(format!(
                "Refusing to downgrade plugin '{plugin_id}' from {installed} to {}. Downgrades are blocked; uninstall first if you really need the older version.",
                version_entry.version
            ));
        }
    }
    check_sdk_range_compatibility(plugin_id, &version_entry.sdk_version)?;

    let verified = is_verified_release(listing, version_entry);
    match version_entry.verification.status.as_str() {
        "verified" if verified => {}
        // Status word alone is not a review: an incomplete "verified" entry
        // is treated exactly like a pending one.
        "verified" | "pending" => {
            if !allow_unverified {
                return Err(format!(
                    "Plugin '{plugin_id}@{target_ver}' is UNVERIFIED (pending maintainer review). Acknowledge risk explicitly (`allow_unverified: true`) before installing."
                ));
            }
        }
        status => {
            return Err(format!(
                "Refusing to install '{plugin_id}@{target_ver}': status is '{status}' (revoked/blocked)"
            ));
        }
    }
    if !is_hex_len(&version_entry.commit_sha, 40) {
        return Err(format!(
            "Refusing to install '{plugin_id}@{target_ver}': commit_sha must be an immutable 40-char Git SHA"
        ));
    }
    if !is_hex_len(&version_entry.artifact_sha256, 64)
        || !is_hex_len(&version_entry.manifest_sha256, 64)
    {
        return Err(format!(
            "Refusing to install '{plugin_id}@{target_ver}': invalid SHA-256 verification digest"
        ));
    }
    // What the user approved is exactly what gets installed: if the
    // registry entry changed after the page loaded (different archive hash
    // or commit for the same version), refuse instead of silently
    // installing the changed release.
    if let Some(expected) = approval.expected_artifact_sha256.as_deref()
        && !expected
            .trim()
            .eq_ignore_ascii_case(&version_entry.artifact_sha256)
    {
        return Err(format!(
            "Marketplace registry changed since you reviewed '{plugin_id}@{target_ver}': \
             approved archive SHA-256 {expected}, registry now lists {}. \
             Reload the marketplace and review the release again before installing.",
            version_entry.artifact_sha256
        ));
    }
    if let Some(expected) = approval.expected_commit_sha.as_deref()
        && !expected
            .trim()
            .eq_ignore_ascii_case(&version_entry.commit_sha)
    {
        return Err(format!(
            "Marketplace registry changed since you reviewed '{plugin_id}@{target_ver}': \
             approved commit {expected}, registry now lists {}. \
             Reload the marketplace and review the release again before installing.",
            version_entry.commit_sha
        ));
    }
    // The archive must actually be served from the claimed source
    // repository at the claimed version/commit.
    verify_archive_source_binding(
        &listing.repository,
        &version_entry.archive_url,
        &version_entry.version,
        &version_entry.commit_sha,
        index_is_file,
    )?;

    // Security boundary: remote HTTPS registries may NEVER instruct the core to read local file:// paths.
    let archive_bytes = fetch_bounded_bytes(
        &version_entry.archive_url,
        MAX_ARCHIVE_DOWNLOAD_BYTES,
        index_is_file,
        allow_dev_http,
    )
    .await?;

    let actual_artifact_sha256 = hex::encode(Sha256::digest(&archive_bytes));
    if !actual_artifact_sha256.eq_ignore_ascii_case(&version_entry.artifact_sha256) {
        let conn = db.lock();
        // Never silently drop this: if the audit write itself fails,
        // say so loudly and in the returned error, without masking
        // the checksum-tampering failure below.
        let audit_result = append_audit_event(
            &conn,
            org_id,
            Some(entity_id),
            actor,
            "plugin.marketplace.checksum_mismatch",
            plugin_id,
            serde_json::json!({
                "version": version_entry.version,
                "commit_sha": version_entry.commit_sha,
                "expected_artifact_sha256": version_entry.artifact_sha256,
                "actual_artifact_sha256": actual_artifact_sha256,
            }),
        );
        if let Err(audit_err) = audit_result {
            eprintln!(
                "Sampati: WARNING failed recording marketplace checksum-mismatch audit event: {audit_err}"
            );
        }
        return Err(format!(
            "Marketplace SHA-256 verification failed for '{}@{}' (expected {}, got {}) — possible post-commit tampering; installation aborted.",
            plugin_id, version_entry.version, version_entry.artifact_sha256, actual_artifact_sha256
        ));
    }

    let filename = version_entry
        .archive_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("plugin.tar.gz");

    let is_verified = verified;
    let provenance = PluginProvenance {
        repository_url: Some(listing.repository.clone()),
        commit_sha: Some(version_entry.commit_sha.clone()),
        artifact_sha256: Some(version_entry.artifact_sha256.clone()),
        manifest_sha256: Some(version_entry.manifest_sha256.clone()),
        tree_sha256: None,
        verified_by: if is_verified {
            version_entry.verification.reviewed_by.clone()
        } else {
            None
        },
        verified_at: if is_verified {
            version_entry.verification.reviewed_at.clone()
        } else {
            None
        },
    };
    let source_label = if is_verified {
        "marketplace"
    } else {
        "marketplace_unverified"
    };

    let conn = db.lock();
    install_plugin_archive_from_source(
        plugins_dir,
        &conn,
        filename,
        &archive_bytes,
        actor,
        Some(org_id),
        Some(entity_id),
        source_label,
        &provenance,
        Some(&listing.plugin_id),
        Some(&version_entry.version),
        Some(&version_entry.manifest_sha256),
        Some(&listing.allowed_hosts),
        acknowledge_changes,
        confirm_overwrite_local_edits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(
        status: &str,
        reviewed_by: Option<&str>,
        reviewed_at: Option<&str>,
        latest: Option<&str>,
    ) -> MarketplaceListing {
        MarketplaceListing {
            schema_version: "1.0.0".to_string(),
            plugin_id: "vendor.sample".to_string(),
            name: "Sample".to_string(),
            description: "Sample".to_string(),
            plugin_type: crate::contracts::PluginType::Platform,
            license: "MIT".to_string(),
            repository: "https://github.com/org/repo".to_string(),
            homepage: None,
            author: MarketplaceAuthor {
                name: "Vendor".to_string(),
                url: None,
                contact: None,
            },
            latest_verified_version: latest.map(str::to_string),
            permissions: Vec::new(),
            allowed_hosts: Vec::new(),
            provides_evidence_types: Vec::new(),
            requires_evidence_types: Vec::new(),
            framework: None,
            framework_version: None,
            versions: vec![MarketplaceVersionEntry {
                version: "0.1.0".to_string(),
                commit_sha: "a".repeat(40),
                archive_url: "https://github.com/org/repo/releases/download/v0.1.0/plugin.tgz"
                    .to_string(),
                artifact_sha256: "b".repeat(64),
                manifest_sha256: "c".repeat(64),
                sdk_version: ">=0.1.0,<0.2.0".to_string(),
                runtime: None,
                release_notes: String::new(),
                published_at: "2026-12-28T12:00:00Z".to_string(),
                verification: MarketplaceVerification {
                    status: status.to_string(),
                    reviewed_by: reviewed_by.map(str::to_string),
                    reviewed_at: reviewed_at.map(str::to_string),
                    notes: None,
                },
            }],
        }
    }

    #[test]
    fn verified_requires_named_reviewer_date_and_version_match() {
        let ok = listing(
            "verified",
            Some("PragneshKumar S. Singh"),
            Some("2026-12-31T00:00:00Z"),
            Some("0.1.0"),
        );
        assert!(is_verified_release(&ok, &ok.versions[0]));

        for bad in [
            listing(
                "verified",
                None,
                Some("2026-12-31T00:00:00Z"),
                Some("0.1.0"),
            ),
            listing(
                "verified",
                Some("maintainer-team"),
                Some("2026-12-31T00:00:00Z"),
                Some("0.1.0"),
            ),
            listing(
                "verified",
                Some("VayuX Systems LLP"),
                Some("2026-12-31T00:00:00Z"),
                Some("0.1.0"),
            ),
            listing(
                "verified",
                Some("PragneshKumar S. Singh"),
                None,
                Some("0.1.0"),
            ),
            listing(
                "verified",
                Some("PragneshKumar S. Singh"),
                Some("not-a-date"),
                Some("0.1.0"),
            ),
            listing(
                "verified",
                Some("PragneshKumar S. Singh"),
                Some("2026-12-31T00:00:00Z"),
                Some("0.2.0"),
            ),
            listing(
                "verified",
                Some("PragneshKumar S. Singh"),
                Some("2026-12-31T00:00:00Z"),
                None,
            ),
            listing(
                "pending",
                Some("PragneshKumar S. Singh"),
                Some("2026-12-31T00:00:00Z"),
                Some("0.1.0"),
            ),
            listing(
                "revoked",
                Some("PragneshKumar S. Singh"),
                Some("2026-12-31T00:00:00Z"),
                Some("0.1.0"),
            ),
        ] {
            assert!(!is_verified_release(&bad, &bad.versions[0]), "{bad:?}");
        }
    }

    #[test]
    fn incomplete_verified_is_presented_as_pending() {
        let filtered = filter_valid_pinned_listings(
            vec![listing(
                "verified",
                Some("maintainer-team"),
                None,
                Some("0.1.0"),
            )],
            false,
        );
        assert_eq!(filtered[0].versions[0].verification.status, "pending");
        assert_eq!(filtered[0].latest_verified_version, None);
    }

    #[test]
    fn revoked_versions_are_synced_and_checked() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE revoked_plugin_versions (
                plugin_id TEXT NOT NULL, version TEXT NOT NULL, notes TEXT,
                synced_at TEXT NOT NULL, PRIMARY KEY (plugin_id, version));",
        )
        .unwrap();
        let revoked = listing("revoked", None, None, None);
        let synced = sync_revoked_versions(&conn, std::slice::from_ref(&revoked)).unwrap();
        assert_eq!(
            synced,
            vec![("vendor.sample".to_string(), "0.1.0".to_string())]
        );
        assert!(is_version_revoked(&conn, "vendor.sample", "0.1.0").unwrap());
        assert!(!is_version_revoked(&conn, "vendor.sample", "0.2.0").unwrap());
        assert!(!is_version_revoked(&conn, "other.plugin", "0.1.0").unwrap());

        // A later registry that no longer revokes the version clears it.
        let restored = listing("pending", None, None, None);
        sync_revoked_versions(&conn, &[restored]).unwrap();
        assert!(!is_version_revoked(&conn, "vendor.sample", "0.1.0").unwrap());
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn registry_json() -> String {
        serde_json::json!({
            "schema_version": "1.0.0",
            "generated_at": "2027-01-01T00:00:00Z",
            "plugins": [{
                "schema_version": "1.0.0",
                "plugin_id": "cached-plugin",
                "name": "Cached Plugin",
                "description": "Listed from cache while offline",
                "plugin_type": "platform",
                "license": "MIT",
                "repository": "https://github.com/example/cached-plugin",
                "author": { "name": "Example" },
                "latest_verified_version": null,
                "versions": [{
                    "version": "0.1.0",
                    "commit_sha": "a".repeat(40),
                    "archive_url": "https://github.com/example/cached-plugin/releases/download/v0.1.0/plugin.tgz",
                    "artifact_sha256": "b".repeat(64),
                    "manifest_sha256": "c".repeat(64),
                    "sdk_version": "1.0.0",
                    "published_at": "2027-01-01T00:00:00Z",
                    "verification": { "status": "pending" }
                }]
            }]
        })
        .to_string()
    }

    #[tokio::test]
    async fn offline_fetch_falls_back_to_cached_index() {
        let dir = std::env::temp_dir().join(format!(
            "sampati-marketplace-cache-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let index_path = dir.join("registry.json");
        let cache_path = dir.join("cache.json");
        std::fs::write(&index_path, registry_json()).unwrap();
        let index_url = format!("file://{}", index_path.display());

        let live = fetch_marketplace_index(
            true,
            &index_url,
            "test",
            Some(&cache_path),
            &MarketplaceTrustConfig::default(),
        )
        .await;
        assert!(!live.cached, "{:?}", live.fetch_error);
        assert_eq!(live.plugins.len(), 1);
        assert!(cache_path.exists(), "successful fetch must write the cache");

        // Network/source gone: the same URL now fails, cache serves listings.
        std::fs::remove_file(&index_path).unwrap();
        let offline = fetch_marketplace_index(
            true,
            &index_url,
            "test",
            Some(&cache_path),
            &MarketplaceTrustConfig::default(),
        )
        .await;
        assert!(offline.cached);
        assert!(offline.cached_at.is_some());
        assert_eq!(offline.plugins.len(), 1);
        assert_eq!(offline.plugins[0].plugin_id, "cached-plugin");
        assert!(
            offline
                .fetch_error
                .as_deref()
                .unwrap_or_default()
                .contains("cached"),
            "{:?}",
            offline.fetch_error
        );

        // A cache written for a different index URL is never served.
        let other = fetch_marketplace_index(
            true,
            "file:///nonexistent/other-registry.json",
            "test",
            Some(&cache_path),
            &MarketplaceTrustConfig::default(),
        )
        .await;
        assert!(!other.cached);
        assert!(other.plugins.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn signed_registry_verifies_and_tampering_is_rejected() {
        let (private_key, public_key, key_id) = generate_registry_keypair();
        let registry = registry_json();
        let (envelope, signed_public, signed_key_id) =
            sign_registry_bytes(registry.as_bytes(), &private_key).unwrap();
        assert_eq!(signed_public, public_key);
        assert_eq!(signed_key_id, key_id);
        let pinned = MarketplaceTrustConfig {
            public_keys: vec![public_key],
            require_signature: false,
        };

        let trust = verify_registry_trust(
            registry.as_bytes(),
            Some(envelope.as_bytes()),
            &pinned,
            false,
        )
        .unwrap();
        assert_eq!(trust.status, "verified");
        assert_eq!(trust.signing_key_id.as_deref(), Some(key_id.as_str()));

        // Tampered registry: same signature, changed bytes.
        let tampered = registry.replace("cached-plugin", "evil-plugin");
        assert!(
            verify_registry_trust(
                tampered.as_bytes(),
                Some(envelope.as_bytes()),
                &pinned,
                false
            )
            .is_err()
        );
        // Missing signature while a key is pinned.
        assert!(verify_registry_trust(registry.as_bytes(), None, &pinned, false).is_err());
        // Signature from a different, unpinned key.
        let (other_private, _, _) = generate_registry_keypair();
        let (other_envelope, _, _) =
            sign_registry_bytes(registry.as_bytes(), &other_private).unwrap();
        assert!(
            verify_registry_trust(
                registry.as_bytes(),
                Some(other_envelope.as_bytes()),
                &pinned,
                false
            )
            .is_err()
        );
        // No key pinned: signed-but-unverifiable and unsigned both surface
        // as unsigned, never as verified.
        let unpinned = MarketplaceTrustConfig::default();
        assert_eq!(
            verify_registry_trust(
                registry.as_bytes(),
                Some(envelope.as_bytes()),
                &unpinned,
                false
            )
            .unwrap()
            .status,
            "unsigned"
        );
        assert_eq!(
            verify_registry_trust(registry.as_bytes(), None, &unpinned, false)
                .unwrap()
                .status,
            "unsigned"
        );
        // require_signature without a key still rejects a remote registry.
        let required = MarketplaceTrustConfig {
            public_keys: Vec::new(),
            require_signature: true,
        };
        assert!(verify_registry_trust(registry.as_bytes(), None, &required, false).is_err());
        // A malformed pinned key fails closed.
        let malformed = MarketplaceTrustConfig {
            public_keys: vec!["not-base64!!".to_string()],
            require_signature: false,
        };
        assert!(
            verify_registry_trust(
                registry.as_bytes(),
                Some(envelope.as_bytes()),
                &malformed,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn archive_must_be_bound_to_claimed_source() {
        let commit = "a".repeat(40);
        let repo = "https://github.com/Sampati-Plugins/sampati-plugin-aws";
        for ok in [
            "https://github.com/Sampati-Plugins/sampati-plugin-aws/releases/download/v0.1.0/aws.account-v0.1.0.tgz".to_string(),
            "https://github.com/sampati-plugins/SAMPATI-PLUGIN-AWS/releases/download/0.1.0/aws.tgz".to_string(),
            format!("https://github.com/Sampati-Plugins/sampati-plugin-aws/archive/{commit}.tar.gz"),
            format!("https://codeload.github.com/Sampati-Plugins/sampati-plugin-aws/tar.gz/{commit}"),
            format!("https://raw.githubusercontent.com/Sampati-Plugins/sampati-plugin-aws/{commit}/plugin.tgz"),
        ] {
            assert!(
                verify_archive_source_binding(repo, &ok, "0.1.0", &commit, false).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            // Different repository borrowing the claimed name.
            "https://github.com/attacker/sampati-plugin-aws/releases/download/v0.1.0/aws.tgz".to_string(),
            // Unrelated host.
            "https://example.com/Sampati-Plugins/sampati-plugin-aws/releases/download/v0.1.0/aws.tgz".to_string(),
            // Release tag that is not the approved version.
            "https://github.com/Sampati-Plugins/sampati-plugin-aws/releases/download/v9.9.9/aws.tgz".to_string(),
            // Source archive of a different commit.
            format!("https://github.com/Sampati-Plugins/sampati-plugin-aws/archive/{}.tar.gz", "b".repeat(40)),
            // Look-alike host and credential trickery.
            "https://github.com.evil.example/Sampati-Plugins/sampati-plugin-aws/releases/download/v0.1.0/aws.tgz".to_string(),
            "https://github.com@evil.example/Sampati-Plugins/sampati-plugin-aws/releases/download/v0.1.0/aws.tgz".to_string(),
            // Plain HTTP and local files from a remote registry.
            "http://github.com/Sampati-Plugins/sampati-plugin-aws/releases/download/v0.1.0/aws.tgz".to_string(),
            "file:///tmp/aws.tgz".to_string(),
        ] {
            assert!(
                verify_archive_source_binding(repo, &bad, "0.1.0", &commit, false).is_err(),
                "{bad}"
            );
        }
        // Local mirror: file archives are the operator's own choice.
        assert!(
            verify_archive_source_binding(repo, "file:///tmp/aws.tgz", "0.1.0", &commit, true)
                .is_ok()
        );
        // Non-GitHub forge: same host, under the repository path.
        assert!(
            verify_archive_source_binding(
                "https://gitlab.example.com/team/plugin",
                "https://gitlab.example.com/team/plugin/-/archive/abc/plugin.tgz",
                "0.1.0",
                &commit,
                false,
            )
            .is_ok()
        );
        assert!(
            verify_archive_source_binding(
                "https://gitlab.example.com/team/plugin",
                "https://gitlab.example.com/other/plugin/-/archive/abc/plugin.tgz",
                "0.1.0",
                &commit,
                false,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn signed_local_registry_round_trips_and_tamper_falls_back() {
        let dir = std::env::temp_dir().join(format!(
            "sampati-marketplace-signed-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let index_path = dir.join("registry.json");
        let cache_path = dir.join("cache.json");
        let registry = registry_json();
        std::fs::write(&index_path, &registry).unwrap();
        let (private_key, public_key, _) = generate_registry_keypair();
        let (envelope, _, _) = sign_registry_bytes(registry.as_bytes(), &private_key).unwrap();
        std::fs::write(dir.join("registry.json.sig"), &envelope).unwrap();
        let index_url = format!("file://{}", index_path.display());
        let pinned = MarketplaceTrustConfig {
            public_keys: vec![public_key],
            require_signature: false,
        };

        let live =
            fetch_marketplace_index(true, &index_url, "test", Some(&cache_path), &pinned).await;
        assert_eq!(live.signature_status, "verified", "{:?}", live.fetch_error);
        assert_eq!(live.plugins.len(), 1);

        // Tamper with the registry on disk: the signature no longer
        // matches, so listings come only from the re-verified cache.
        std::fs::write(
            &index_path,
            registry.replace("cached-plugin", "evil-plugin"),
        )
        .unwrap();
        let tampered =
            fetch_marketplace_index(true, &index_url, "test", Some(&cache_path), &pinned).await;
        assert!(tampered.cached, "{:?}", tampered.fetch_error);
        assert_eq!(tampered.plugins[0].plugin_id, "cached-plugin");
        assert!(
            tampered
                .fetch_error
                .as_deref()
                .unwrap_or_default()
                .contains("signature verification failed"),
            "{:?}",
            tampered.fetch_error
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
