mod crypto;
mod storage;
mod tpm;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use fuzzy_matcher::skim::SkimMatcherV2;
use fuzzy_matcher::FuzzyMatcher;
use regex::Regex;
use secrecy::ExposeSecret;

use crate::crypto::SecretBytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use zeroize::Zeroize;

use crate::storage::Storage;

fn main() {
    if let Err(e) = App::new(Cli::parse()).run() {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

#[derive(Debug)]
enum AppError {
    Storage(storage::StorageError),
    Crypto(crypto::CryptoError),
    Tpm(tpm::TpmError),
    Io(io::Error),
    TagExists(String),
    TagNotFound(String),
    InvalidRegex(String),
    Yaml(String),
    NoPasswords,
    ClipboardFailed,
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "{}", e),
            Self::Crypto(e) => write!(f, "{}", e),
            Self::Tpm(e) => write!(f, "{}", e),
            Self::Io(e) => write!(f, "{}", e),
            Self::TagExists(t) => write!(f, "tag '{}' already exists", t),
            Self::TagNotFound(t) => write!(f, "tag '{}' not found", t),
            Self::InvalidRegex(r) => write!(f, "invalid regex: {}", r),
            Self::Yaml(e) => write!(f, "yaml error: {}", e),
            Self::NoPasswords => write!(f, "no passwords stored"),
            Self::ClipboardFailed => write!(f, "failed to copy to clipboard"),
        }
    }
}

impl From<storage::StorageError> for AppError {
    fn from(e: storage::StorageError) -> Self {
        Self::Storage(e)
    }
}

impl From<crypto::CryptoError> for AppError {
    fn from(e: crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<tpm::TpmError> for AppError {
    fn from(e: tpm::TpmError) -> Self {
        Self::Tpm(e)
    }
}

impl From<io::Error> for AppError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Default, Clone)]
struct Metadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    date: Option<SystemTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Default, Clone)]
struct PasswordEntry {
    password: String,
    #[serde(default, skip_serializing_if = "is_default_metadata")]
    metadata: Metadata,
}

fn is_default_metadata(m: &Metadata) -> bool {
    m.date.is_none() && m.text.is_none() && m.url.is_none()
}

impl PasswordEntry {
    fn new(password: String, metadata: Metadata) -> Self {
        Self { password, metadata }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Default)]
struct Format {
    passwords: HashMap<String, PasswordEntry>,
}

impl Format {
    fn list_sorted_by_relevance<'a>(
        &'a self,
        target: &'a str,
    ) -> Vec<(&'a String, &'a PasswordEntry)> {
        let matcher = SkimMatcherV2::default();
        let re = Regex::new(target).ok();

        let mut scored: Vec<(&String, &PasswordEntry, i64)> =
            Vec::with_capacity(self.passwords.len());

        for (k, v) in &self.passwords {
            if let Some((skim_score, _)) = matcher.fuzzy_indices(k, target) {
                let mut total_score = skim_score;

                if let Some(ref rex) = re {
                    if let Some(mat) = rex.find(k) {
                        let match_len = (mat.end() - mat.start()) as i64;
                        let start = mat.start() as i64;
                        total_score += 10_000 + match_len * 100 - start * 5;
                    }
                }

                scored.push((k, v, total_score));
            }
        }

        scored.sort_by(|a, b| b.2.cmp(&a.2)); // Descending
        scored.into_iter().map(|(k, v, _)| (k, v)).collect()
    }

    fn exists(&self, entry: &str) -> bool {
        self.passwords.contains_key(entry)
    }
}

impl From<&CreateArgs> for Metadata {
    fn from(value: &CreateArgs) -> Self {
        Self {
            url: value.url.clone(),
            text: value.text.clone(),
            date: if value.with_date {
                Some(SystemTime::now())
            } else {
                None
            },
        }
    }
}

// CLI argument structs

#[derive(Debug, Args)]
struct CreateArgs {
    #[arg(value_name = "TAG")]
    tag: String,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_date: bool,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    url: Option<String>,
    #[arg(long, default_value = "20")]
    length: usize,
}

#[derive(Debug, Args)]
struct ListArgs {
    #[arg(required = false)]
    regex: Option<String>,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_date: bool,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_text: bool,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_url: bool,
    /// Hide passwords in output
    #[arg(long, action = clap::ArgAction::SetTrue)]
    hide_passwords: bool,
}

#[derive(Debug, Args)]
struct GetArgs {
    #[arg(value_name = "TAG")]
    tag: String,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_date: bool,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_text: bool,
    #[arg(long, action = clap::ArgAction::SetTrue)]
    with_url: bool,
}

#[derive(Debug, Args)]
struct DeleteArgs {
    #[arg(value_name = "TAG")]
    tag: String,
}

#[derive(Debug, Args)]
struct CopyArgs {
    #[arg(value_name = "TAG")]
    tag: String,
    /// Clear clipboard after N seconds (default: 45)
    #[arg(long, default_value = "45")]
    clear_after: u64,
    /// Copy tag instead of password
    #[arg(long)]
    copy_tag: bool,
}

#[derive(Debug, Args)]
#[group(multiple = false)]
struct KeyArgs {
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    key_file: Option<String>,
    /// Use TPM-sealed key
    #[arg(long)]
    tpm: bool,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    #[arg(value_name = "TAG")]
    tag: String,
    #[arg(long)]
    with_date: bool,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    url: Option<String>,
    /// Generate new password
    #[arg(long)]
    regenerate: bool,
    #[arg(long, default_value = "20")]
    length: usize,
}

#[derive(Debug, Args)]
struct InitArgs {
    #[command(flatten)]
    key: KeyArgs,
    /// Seal master key to TPM
    #[arg(long)]
    seal_to_tpm: bool,
}

#[derive(Debug, Parser)]
#[command(name = "mmp")]
#[command(about = "Secure password manager with TPM support", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    #[arg(long, default_value = "~/.local/share/mmp/")]
    pwd_path: String,
    #[arg(long, default_value = "pwd.enc")]
    pwd_name: String,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize password store with encryption
    Init(InitArgs),
    /// Create a new password entry
    Create(CreateArgs),
    /// List password entries (requires decryption)
    List(ListArgs),
    /// Copy password to clipboard
    Copy(CopyArgs),
    /// Get a specific password entry
    Get(GetArgs),
    /// Delete a password entry
    Delete(DeleteArgs),
    /// Update a password entry
    Update(UpdateArgs),
    /// Change the master password
    Rekey {
        #[command(flatten)]
        old_key: KeyArgs,
    },
    /// Show TPM status
    TpmStatus,
}

struct App {
    cli: Cli,
    storage: Storage,
}

impl App {
    fn new(cli: Cli) -> Self {
        let path = Self::expand_path(&cli.pwd_path, &cli.pwd_name);
        let storage = Storage::new(path);
        Self { cli, storage }
    }

    fn expand_path(dir: &str, name: &str) -> PathBuf {
        let expanded = if let Some(stripped) = dir.strip_prefix("~/") {
            if let Ok(home) = std::env::var("HOME") {
                PathBuf::from(home).join(stripped)
            } else {
                PathBuf::from(dir)
            }
        } else {
            PathBuf::from(dir)
        };
        expanded.join(name)
    }

    fn tpm_key_path(&self) -> PathBuf {
        self.storage.path().with_extension("tpm")
    }

    fn get_password(&self, args: &KeyArgs, prompt: &str) -> Result<SecretBytes, AppError> {
        use secrecy::SecretBox;

        if args.tpm {
            let tpm_path = self.tpm_key_path();
            if tpm_path.exists() {
                return Ok(tpm::unseal_from_file(&tpm_path)?);
            }
            return Err(AppError::Tpm(tpm::TpmError::NotAvailable));
        }

        if let Some(key) = &args.key {
            return Ok(SecretBox::new(Box::new(key.as_bytes().to_vec())));
        }

        if let Some(key_file) = &args.key_file {
            let mut contents = std::fs::read_to_string(key_file)?;
            let trimmed = contents.trim().to_string();
            contents.zeroize();
            return Ok(SecretBox::new(Box::new(trimmed.into_bytes())));
        }

        if atty::isnt(atty::Stream::Stdin) {
            let mut buffer = String::new();
            io::stdin().read_to_string(&mut buffer)?;
            let trimmed = buffer.trim().to_string();
            buffer.zeroize();
            return Ok(SecretBox::new(Box::new(trimmed.into_bytes())));
        }

        Ok(crypto::read_password_from_terminal(prompt)?)
    }

    fn read_format(&self, password: &[u8]) -> Result<Format, AppError> {
        let decrypted = self.storage.read_decrypted(password)?;
        let data = decrypted.expose_secret();

        if data.is_empty() {
            return Ok(Format::default());
        }

        serde_yaml::from_slice(data).map_err(|e| AppError::Yaml(e.to_string()))
    }

    fn write_format(&self, format: &Format, password: &[u8]) -> Result<(), AppError> {
        let yaml = serde_yaml::to_string(format).map_err(|e| AppError::Yaml(e.to_string()))?;
        self.storage
            .write_encrypted(yaml.as_bytes(), password)?;
        Ok(())
    }

    fn run(&self) -> Result<(), AppError> {
        match &self.cli.command {
            Commands::Init(args) => self.init(args),
            Commands::Create(args) => self.create(args),
            Commands::List(args) => self.list(args),
            Commands::Get(args) => self.get(args),
            Commands::Delete(args) => self.delete(args),
            Commands::Copy(args) => self.copy(args),
            Commands::Update(args) => self.update(args),
            Commands::Rekey { old_key } => self.rekey(old_key),
            Commands::TpmStatus => self.tpm_status(),
        }
    }

    fn init(&self, args: &InitArgs) -> Result<(), AppError> {
        // Check if key provided non-interactively
        let non_interactive = args.key.key.is_some()
            || args.key.key_file.is_some()
            || args.key.tpm
            || atty::isnt(atty::Stream::Stdin);

        if self.storage.exists() && !non_interactive {
            eprintln!("warning: password store already exists at {:?}", self.storage.path());
            eprint!("overwrite? [y/N]: ");
            io::stderr().flush()?;

            let mut response = String::new();
            io::stdin().read_line(&mut response)?;
            if !response.trim().eq_ignore_ascii_case("y") {
                eprintln!("aborted");
                return Ok(());
            }
        }

        let password = self.get_password(&args.key, "enter master password: ")?;

        // Skip confirmation in non-interactive mode
        if !non_interactive {
            let confirm = crypto::read_password_from_terminal("confirm master password: ")?;
            if password.expose_secret() != confirm.expose_secret() {
                return Err(AppError::Crypto(crypto::CryptoError::Kdf(
                    "passwords do not match",
                )));
            }
        }

        // Seal to TPM if requested
        if args.seal_to_tpm {
            if !tpm::is_available() {
                eprintln!("warning: TPM not available, skipping key sealing");
            } else {
                let tpm_path = self.tpm_key_path();
                tpm::seal_to_file(password.expose_secret(), &tpm_path)?;
                eprintln!("master key sealed to TPM at {:?}", tpm_path);
            }
        }

        let format = Format::default();
        self.write_format(&format, password.expose_secret())?;

        eprintln!("password store initialized at {:?}", self.storage.path());
        Ok(())
    }

    fn create(&self, args: &CreateArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let mut format = self.read_format(password.expose_secret())?;

        if format.exists(&args.tag) {
            return Err(AppError::TagExists(args.tag.clone()));
        }

        // Generate secure password
        let generated = crypto::generate_password(args.length);
        let password_str =
            String::from_utf8(generated.expose_secret().clone()).expect("valid utf8");

        let metadata = Metadata::from(args);
        format
            .passwords
            .insert(args.tag.clone(), PasswordEntry::new(password_str, metadata));

        self.write_format(&format, password.expose_secret())?;

        eprintln!("created password for '{}'", args.tag);
        Ok(())
    }

    fn list(&self, args: &ListArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let format = self.read_format(password.expose_secret())?;

        if format.passwords.is_empty() {
            return Err(AppError::NoPasswords);
        }

        let entries: Vec<_> = if let Some(regex) = &args.regex {
            format.list_sorted_by_relevance(regex)
        } else {
            let mut entries: Vec<_> = format.passwords.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            entries
        };

        for (name, entry) in entries {
            println!("{}:", name);
            if args.hide_passwords {
                println!("  password: ********");
            } else {
                println!("  password: {}", entry.password);
            }

            if args.with_date {
                if let Some(date) = entry.metadata.date {
                    let datetime: DateTime<Utc> = date.into();
                    println!("  date: {}", datetime.to_rfc2822());
                }
            }
            if args.with_url {
                if let Some(url) = &entry.metadata.url {
                    println!("  url: {}", url);
                }
            }
            if args.with_text {
                if let Some(text) = &entry.metadata.text {
                    println!("  text: {}", text);
                }
            }
        }

        Ok(())
    }

    fn get(&self, args: &GetArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let format = self.read_format(password.expose_secret())?;

        if format.passwords.is_empty() {
            return Err(AppError::NoPasswords);
        }

        let re = Regex::new(&args.tag).map_err(|_| AppError::InvalidRegex(args.tag.clone()))?;

        let entry = format
            .passwords
            .iter()
            .filter(|(k, _)| re.is_match(k))
            .min_by_key(|(k, _)| k.len());

        if let Some((name, entry)) = entry {
            println!("{}:", name);
            println!("  password: {}", entry.password);

            if args.with_date {
                if let Some(date) = entry.metadata.date {
                    let datetime: DateTime<Utc> = date.into();
                    println!("  date: {}", datetime.to_rfc2822());
                }
            }
            if args.with_url {
                if let Some(url) = &entry.metadata.url {
                    println!("  url: {}", url);
                }
            }
            if args.with_text {
                if let Some(text) = &entry.metadata.text {
                    println!("  text: {}", text);
                }
            }
        } else {
            return Err(AppError::TagNotFound(args.tag.clone()));
        }

        Ok(())
    }

    fn delete(&self, args: &DeleteArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let mut format = self.read_format(password.expose_secret())?;

        if !format.exists(&args.tag) {
            return Err(AppError::TagNotFound(args.tag.clone()));
        }

        format.passwords.remove(&args.tag);
        self.write_format(&format, password.expose_secret())?;

        eprintln!("deleted '{}'", args.tag);
        Ok(())
    }

    fn copy(&self, args: &CopyArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let format = self.read_format(password.expose_secret())?;

        let entry = format
            .passwords
            .get(&args.tag)
            .ok_or_else(|| AppError::TagNotFound(args.tag.clone()))?;

        let to_copy = if args.copy_tag {
            args.tag.clone()
        } else {
            entry.password.clone()
        };

        // Copy to clipboard (works on X11 and Wayland)
        let mut clipboard =
            arboard::Clipboard::new().map_err(|_| AppError::ClipboardFailed)?;
        clipboard
            .set_text(&to_copy)
            .map_err(|_| AppError::ClipboardFailed)?;

        eprintln!("copied to clipboard (clearing in {}s)", args.clear_after);

        // Spawn background thread to clear clipboard
        if args.clear_after > 0 {
            let clear_after = args.clear_after;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(clear_after));
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.clear();
                }
            });

            // Wait a moment to ensure thread is spawned
            std::thread::sleep(Duration::from_millis(50));
        }

        Ok(())
    }

    fn update(&self, args: &UpdateArgs) -> Result<(), AppError> {
        let key_args = KeyArgs {
            key: None,
            key_file: None,
            tpm: self.tpm_key_path().exists(),
        };
        let password = self.get_password(&key_args, "master password: ")?;

        let mut format = self.read_format(password.expose_secret())?;

        let entry = format
            .passwords
            .get_mut(&args.tag)
            .ok_or_else(|| AppError::TagNotFound(args.tag.clone()))?;

        if let Some(text) = &args.text {
            entry.metadata.text = Some(text.clone());
        }
        if let Some(url) = &args.url {
            entry.metadata.url = Some(url.clone());
        }
        if args.with_date {
            entry.metadata.date = Some(SystemTime::now());
        }
        if args.regenerate {
            let new_password = crypto::generate_password(args.length);
            entry.password =
                String::from_utf8(new_password.expose_secret().clone()).expect("valid utf8");
        }

        self.write_format(&format, password.expose_secret())?;

        eprintln!("updated '{}'", args.tag);
        Ok(())
    }

    fn rekey(&self, old_key: &KeyArgs) -> Result<(), AppError> {
        let old_password = self.get_password(old_key, "current master password: ")?;

        // Verify old password works
        let format = self.read_format(old_password.expose_secret())?;

        let new_password = crypto::read_password_from_terminal("new master password: ")?;
        let confirm = crypto::read_password_from_terminal("confirm new master password: ")?;

        if new_password.expose_secret() != confirm.expose_secret() {
            return Err(AppError::Crypto(crypto::CryptoError::Kdf(
                "passwords do not match",
            )));
        }

        self.write_format(&format, new_password.expose_secret())?;

        // Update TPM sealed key if present
        let tpm_path = self.tpm_key_path();
        if tpm_path.exists() && tpm::is_available() {
            tpm::seal_to_file(new_password.expose_secret(), &tpm_path)?;
            eprintln!("TPM-sealed key updated");
        }

        eprintln!("master password changed");
        Ok(())
    }

    fn tpm_status(&self) -> Result<(), AppError> {
        println!("TPM available: {}", tpm::is_available());

        let tpm_path = self.tpm_key_path();
        println!("TPM key sealed: {}", tpm_path.exists());

        if tpm_path.exists() {
            println!("TPM key path: {:?}", tpm_path);
        }

        #[cfg(feature = "tpm")]
        println!("TPM support: compiled in");
        #[cfg(not(feature = "tpm"))]
        println!("TPM support: not compiled (build with --features tpm)");

        Ok(())
    }
}
