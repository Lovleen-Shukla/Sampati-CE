use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sampati_core::ai::evals::run_all_evals;
use sampati_core::api::openapi::generate_openapi_spec;
use sampati_core::api::routes::auth_users::{bootstrap_admin_in_db, reset_admin_password_in_db};
use sampati_core::api::{AppState, build_router, serve_with_shutdown};
use sampati_core::config::Settings;
use sampati_core::core::audit::{
    erase_user_personal_data, find_user_by_email, list_organization_ids, verify_audit_chain,
};
use sampati_core::core::backup::{
    create_backup_dir, export_instance, restore_backup_dir, verify_backup_dir,
};
use sampati_core::core::crypto::{KeyRing, rotate_all_secrets};
use sampati_core::core::marketplace::{generate_registry_keypair, sign_registry_bytes};
use sampati_core::core::plugin_loader::{discover_plugins, reconcile_compliance_plugins};
use sampati_core::core::webhooks::spawn_worker as spawn_webhook_worker;
use sampati_core::db::{Database, now_iso};
use sampati_core::telemetry::init_logging;
use sampati_core::worker::spawn_background_worker;

#[derive(Parser)]
#[command(
    name = "sampati-ce",
    version,
    about = "Sampati Community Edition core engine and HTTP server (AGPL-3.0-or-later)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP API server and background scheduler/worker
    Serve,
    /// Bootstrap initial organization, default entity, and admin user
    Bootstrap {
        #[arg(long)]
        org_name: String,
        #[arg(long)]
        entity_name: String,
        #[arg(long, default_value = "Technology")]
        industry: String,
        /// Two-letter country code for the primary entity (for example IN, AE, US)
        #[arg(long, default_value = "IN")]
        country: String,
        #[arg(long)]
        admin_email: String,
        #[arg(long)]
        admin_name: String,
        #[arg(long)]
        admin_password: String,
    },
    /// Reset the admin password locally (owner recovery). The new password
    /// is read from a hidden prompt or --password-file, never from a
    /// command-line argument, so it stays out of shell history and
    /// process listings. Requires access to this server/container and
    /// its database; there is no network reset path.
    ResetAdminPassword {
        /// Admin email to reset (only needed if several admins exist)
        #[arg(long)]
        email: Option<String>,
        /// Read the new password from this file instead of prompting
        /// (keep the file owner-readable only, delete it afterwards)
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Discover plugins from SAMPATI_PLUGINS_DIR and reconcile compliance controls
    SyncPlugins {
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
    },
    /// Re-encrypt all stored secrets with the primary key in SAMPATI_ENCRYPTION_KEYS
    RotateEncryptionKeys,
    /// Run synthetic AI redaction and policy-mapping retrieval evaluations
    RunAiEvals {
        #[arg(long, default_value = "evals")]
        evals_dir: PathBuf,
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
    },
    /// Back up the instance: consistent database snapshot (including
    /// recent WAL transactions), evidence blobs and a manifest with
    /// checksums. Encryption keys are never included.
    Backup {
        /// New (or empty) directory to write the backup into
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        database: Option<PathBuf>,
        #[arg(long)]
        storage_dir: Option<PathBuf>,
    },
    /// Verify a backup directory against its manifest without restoring
    VerifyBackup {
        #[arg(long)]
        from: PathBuf,
    },
    /// Restore a verified backup; refuses a corrupt backup and, without
    /// --force, refuses to replace existing data
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        database: Option<PathBuf>,
        #[arg(long)]
        storage_dir: Option<PathBuf>,
        /// Replace existing data (kept beside the target as .pre-restore)
        #[arg(long)]
        force: bool,
    },
    /// Export all instance data as open-format JSON (credential
    /// material redacted) to keep outside the instance
    ExportData {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        database: Option<PathBuf>,
    },
    /// Verify the audit log hash chain for every organisation.
    /// Exits non-zero naming the first broken link if history was
    /// edited, deleted or reordered. Opening the database first
    /// takes the usual automatic pre-migration backup if an upgrade
    /// is pending.
    VerifyAudit {
        #[arg(long)]
        database: Option<PathBuf>,
    },
    /// Erase one user's personal data locally (owner path, like
    /// reset-admin-password: requires access to this server and its
    /// database). Evidence contents are retained; see
    /// docs/data-erasure-and-retention.md.
    EraseUser {
        /// Email of the user to erase
        #[arg(long)]
        email: String,
        #[arg(long)]
        database: Option<PathBuf>,
    },
    /// Generate an Ed25519 keypair for signing the marketplace registry.
    /// The private key is written to a new owner-only file and never
    /// printed; keep it offline. Printout is the public key to pin in
    /// `SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS` (and later embed in the
    /// product) plus its key id.
    MarketplaceKeygen {
        /// New file to write the base64 private key to (must not exist)
        #[arg(long)]
        out_private_key: PathBuf,
    },
    /// Sign a marketplace registry file, writing the detached Ed25519
    /// signature envelope next to it as `<registry>.sig` for publication
    /// alongside the registry.
    MarketplaceSignRegistry {
        /// Registry JSON file to sign (exact bytes are signed)
        #[arg(long)]
        registry: PathBuf,
        /// File containing the base64 private key from marketplace-keygen
        #[arg(long)]
        private_key_file: PathBuf,
        /// Signature output path (default: `<registry>.sig`)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export deterministic OpenAPI 3.1 JSON specification
    ExportOpenapi {
        #[arg(long, default_value = "../docs/openapi.json")]
        out: PathBuf,
    },
}

fn resolve_data_paths(
    database: Option<PathBuf>,
    storage_dir: Option<PathBuf>,
) -> (PathBuf, PathBuf) {
    let database = database
        .or_else(|| {
            std::env::var("SAMPATI_DATABASE_PATH")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("./data/sampati.db"));
    let storage_dir = storage_dir
        .or_else(|| std::env::var("SAMPATI_STORAGE_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./data/evidence_blobs"));
    (database, storage_dir)
}

fn now_rfc3339() -> String {
    now_iso()
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Read a password without it ever appearing in argv: from a file, or
/// from stdin with terminal echo disabled where the platform allows.
fn read_new_password(password_file: Option<&std::path::Path>) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};
    if let Some(path) = password_file {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed reading password file '{}': {e}", path.display()))?;
        let password = raw.trim_end_matches(['\r', '\n']).to_string();
        if password.is_empty() {
            return Err("Password file is empty".to_string());
        }
        return Ok(password);
    }
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    // Best-effort echo suppression on Unix; the password is still never
    // in argv or shell history either way.
    #[cfg(unix)]
    let echo_disabled = interactive
        && std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
    #[cfg(not(unix))]
    let echo_disabled = false;
    let restore_echo = |disabled: bool| {
        if disabled {
            #[cfg(unix)]
            {
                let _ = std::process::Command::new("stty").arg("echo").status();
            }
            eprintln!();
        }
    };
    let mut lines = stdin.lock().lines();
    let mut read_one = |prompt: &str| -> Result<String, String> {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        match lines.next() {
            Some(Ok(line)) => Ok(line.trim_end_matches(['\r', '\n']).to_string()),
            Some(Err(e)) => Err(format!("Failed reading password: {e}")),
            None => Err("No password provided on stdin".to_string()),
        }
    };
    let first = read_one("New admin password (min 10 characters): ");
    restore_echo(echo_disabled);
    let first = first?;
    if first.is_empty() {
        return Err("Password must not be empty".to_string());
    }
    if interactive {
        #[cfg(unix)]
        let echo_disabled = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        #[cfg(not(unix))]
        let echo_disabled = false;
        let second = read_one("Confirm new admin password: ");
        restore_echo(echo_disabled);
        if second? != first {
            return Err("Passwords do not match; nothing was changed".to_string());
        }
    }
    Ok(first)
}

#[tokio::main]
async fn main() -> ExitCode {
    // Install the log subscriber first (#145): without it every
    // tracing event from the worker and webhook delivery vanished.
    init_logging(&std::env::var("SAMPATI_LOG_LEVEL").unwrap_or_else(|_| "info".to_string()));
    let cli = Cli::parse();

    match cli.command {
        Commands::Backup {
            out,
            database,
            storage_dir,
        } => {
            let (database, storage_dir) = resolve_data_paths(database, storage_dir);
            match create_backup_dir(&database, &storage_dir, &out, &now_rfc3339()) {
                Ok(manifest) => {
                    println!(
                        "Backup written to {} ({} files, manifest {})",
                        out.display(),
                        manifest.entries.len(),
                        manifest.manifest_sha256
                    );
                    println!(
                        "Keep SAMPATI_ENCRYPTION_KEYS separately: they are not in the backup and encrypted secrets cannot be restored without them."
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Backup failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::VerifyBackup { from } => match verify_backup_dir(&from) {
            Ok(manifest) => {
                println!(
                    "Backup at {} is intact: {} files created at {}",
                    from.display(),
                    manifest.entries.len(),
                    manifest.created_at
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Backup verification failed: {e}");
                ExitCode::FAILURE
            }
        },

        Commands::Restore {
            from,
            database,
            storage_dir,
            force,
        } => {
            let (database, storage_dir) = resolve_data_paths(database, storage_dir);
            match restore_backup_dir(&from, &database, &storage_dir, force) {
                Ok(manifest) => {
                    println!(
                        "Restored backup from {} (created {}) into {}",
                        from.display(),
                        manifest.created_at,
                        database.display()
                    );
                    println!(
                        "Start the instance with the same SAMPATI_ENCRYPTION_KEYS the backup was taken with, then check posture and evidence counts."
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Restore refused/failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::ExportData { out, database } => {
            let (database, _) = resolve_data_paths(database, None);
            match export_instance(&database, &now_rfc3339())
                .and_then(|export| export.to_json())
                .and_then(|json| {
                    if let Some(parent) = out.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    std::fs::write(&out, json).map_err(|e| e.to_string())
                }) {
                Ok(()) => {
                    println!(
                        "Data export written to {} (credential material redacted; use a backup plus your encryption keys for full restore)",
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Export failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::VerifyAudit { database } => {
            let (database, _) = resolve_data_paths(database, None);
            let db = match Database::open(&database) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let conn = db.lock();
            let orgs = match list_organization_ids(&conn) {
                Ok(orgs) => orgs,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            if orgs.is_empty() {
                println!("No organisations yet; audit log is empty.");
                return ExitCode::SUCCESS;
            }
            let mut ok = true;
            for org_id in &orgs {
                match verify_audit_chain(&conn, org_id) {
                    Ok(report) => println!(
                        "Audit chain OK for organisation {}: {} events ({} redacted by erasure), head {}",
                        report.org_id, report.events, report.redacted_events, report.head_hash
                    ),
                    Err(e) => {
                        ok = false;
                        eprintln!("Audit chain verification FAILED for organisation {org_id}: {e}");
                    }
                }
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }

        Commands::EraseUser { email, database } => {
            let (database, _) = resolve_data_paths(database, None);
            let db = match Database::open(&database) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let conn = db.lock();
            let email = email.trim().to_ascii_lowercase();
            let found = match find_user_by_email(&conn, &email) {
                Ok(found) => found,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let Some((user_id, org_id)) = found else {
                eprintln!("No user with email {email}");
                return ExitCode::FAILURE;
            };
            match erase_user_personal_data(&conn, &org_id, &user_id, "local-operator") {
                Ok(summary) => {
                    println!(
                        "Erased personal data for user {}: {} audit events redacted, {} manual evidence rows and {} export rows scrubbed. Evidence contents retained; backups taken before now still contain the data until they rotate out.",
                        summary.user_id,
                        summary.audit_events_redacted,
                        summary.manual_evidence_rows_scrubbed,
                        summary.export_rows_scrubbed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Erasure refused/failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::MarketplaceKeygen { out_private_key } => {
            if out_private_key.exists() {
                eprintln!(
                    "Refusing to overwrite existing file '{}'. Move it aside first if you                      really mean to replace a registry signing key.",
                    out_private_key.display()
                );
                return ExitCode::FAILURE;
            }
            let (private_key, public_key, key_id) = generate_registry_keypair();
            let write_result = (|| -> std::io::Result<()> {
                use std::io::Write as _;
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let mut file = options.open(&out_private_key)?;
                writeln!(file, "{private_key}")
            })();
            if let Err(e) = write_result {
                eprintln!(
                    "Failed writing private key file '{}': {e}",
                    out_private_key.display()
                );
                return ExitCode::FAILURE;
            }
            println!("Marketplace registry signing keypair generated.");
            println!(
                "Private key written to {} (keep it offline, never commit it).",
                out_private_key.display()
            );
            println!("Public key (pin via SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS): {public_key}");
            println!("Key id: {key_id}");
            ExitCode::SUCCESS
        }

        Commands::MarketplaceSignRegistry {
            registry,
            private_key_file,
            out,
        } => {
            let raw_registry = match std::fs::read(&registry) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("Failed reading registry '{}': {e}", registry.display());
                    return ExitCode::FAILURE;
                }
            };
            let private_key = match std::fs::read_to_string(&private_key_file) {
                Ok(raw) => raw.trim().to_string(),
                Err(e) => {
                    eprintln!(
                        "Failed reading private key file '{}': {e}",
                        private_key_file.display()
                    );
                    return ExitCode::FAILURE;
                }
            };
            let (envelope, public_key, key_id) =
                match sign_registry_bytes(&raw_registry, &private_key) {
                    Ok(signed) => signed,
                    Err(e) => {
                        eprintln!("Signing failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let out_path = out.unwrap_or_else(|| {
                let mut name = registry.as_os_str().to_os_string();
                name.push(".sig");
                PathBuf::from(name)
            });
            if let Err(e) = std::fs::write(&out_path, format!("{envelope}\n")) {
                eprintln!("Failed writing signature '{}': {e}", out_path.display());
                return ExitCode::FAILURE;
            }
            println!("Signed {} -> {}", registry.display(), out_path.display());
            println!("Public key: {public_key}");
            println!("Key id: {key_id}");
            ExitCode::SUCCESS
        }

        Commands::ExportOpenapi { out } => {
            let spec = generate_openapi_spec();
            let serialized = match serde_json::to_string_pretty(&spec) {
                Ok(s) => format!("{s}\n"),
                Err(e) => {
                    eprintln!("Failed serializing OpenAPI spec: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                eprintln!("Failed creating parent directory for OpenAPI: {e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = std::fs::write(&out, serialized) {
                eprintln!("Failed writing '{}': {e}", out.display());
                return ExitCode::FAILURE;
            }
            println!("OpenAPI specification exported to {}", out.display());
            ExitCode::SUCCESS
        }

        Commands::RunAiEvals {
            evals_dir,
            plugins_dir,
        } => {
            let resolved_plugins = plugins_dir
                .or_else(|| std::env::var("SAMPATI_PLUGINS_DIR").ok().map(PathBuf::from));
            match run_all_evals(&evals_dir, resolved_plugins.as_deref()) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    if report.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("AI evaluation run failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::SyncPlugins { plugins_dir } => {
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let dir = plugins_dir.unwrap_or(settings.plugins_dir);
            let db = match Database::open(&settings.database_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let registry = discover_plugins(&dir);
            let conn = db.lock();
            match reconcile_compliance_plugins(&conn, &registry) {
                Ok(summary) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Plugin reconciliation failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::RotateEncryptionKeys => {
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let keyring = match KeyRing::from_entries(&settings.encryption_keys) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Encryption key error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let db = match Database::open(&settings.database_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let conn = db.lock();
            match rotate_all_secrets(&conn, &keyring) {
                Ok(count) => {
                    println!(
                        "Rotated {count} encrypted secret(s) to primary key version '{}'",
                        keyring.primary_version()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Key rotation failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::Bootstrap {
            org_name,
            entity_name,
            industry,
            country,
            admin_email,
            admin_name,
            admin_password,
        } => {
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let db = match Database::open(&settings.database_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let conn = db.lock();
            match bootstrap_admin_in_db(
                &conn,
                &org_name,
                &entity_name,
                &industry,
                &country,
                &admin_email,
                &admin_name,
                &admin_password,
            ) {
                Ok((user, _)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&user).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Bootstrap failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::ResetAdminPassword {
            email,
            password_file,
        } => {
            let new_password = match read_new_password(password_file.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Password reset failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let db = match Database::open(&settings.database_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Database error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let conn = db.lock();
            match reset_admin_password_in_db(&conn, email.as_deref(), &new_password) {
                Ok(user) => {
                    println!(
                        "Admin password reset for {}. All existing sessions have been revoked; sign in with the new password.",
                        user.email
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Password reset failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Commands::Serve => {
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let bind_addr = settings.bind_addr.clone();
            let state = match AppState::initialize(settings, None) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Startup failure: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let worker_handle = spawn_background_worker(state.worker_context());
            let webhook_handle = spawn_webhook_worker(state.db.clone(), state.keyring.clone());
            let app = build_router(state);

            let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Failed binding HTTP listener on '{bind_addr}': {e}");
                    worker_handle.abort();
                    webhook_handle.abort();
                    return ExitCode::FAILURE;
                }
            };

            eprintln!("Sampati CE listening on http://{bind_addr}");
            let serve_res = serve_with_shutdown(listener, app, shutdown_signal()).await;

            worker_handle.abort();
            webhook_handle.abort();
            match serve_res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Server error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
