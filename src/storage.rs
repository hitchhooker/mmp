//! Secure file storage with proper permissions and atomic writes

use crate::crypto::SecretBytes;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::crypto::{self, CryptoError};

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Crypto(CryptoError),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {}", e),
            Self::Crypto(e) => write!(f, "crypto error: {}", e),
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for StorageError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Magic bytes to identify encrypted files
const ENCRYPTED_MAGIC: &[u8] = b"MMP\x01";

pub struct Storage {
    path: PathBuf,
}

impl Storage {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Get the storage file path
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Ensure parent directory exists with secure permissions
    fn ensure_dir(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            // Set directory permissions to 0700 (owner only)
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// Check if file exists
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Read raw bytes from file
    pub fn read_raw(&self) -> Result<Vec<u8>, StorageError> {
        if !self.exists() {
            return Ok(Vec::new());
        }
        Ok(fs::read(&self.path)?)
    }

    /// Write raw bytes to file atomically with secure permissions
    pub fn write_raw(&self, data: &[u8]) -> Result<(), StorageError> {
        self.ensure_dir()?;

        // Write to temp file first, then rename (atomic)
        let temp_path = self.path.with_extension("tmp");

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600) // Owner read/write only
            .open(&temp_path)?;

        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        // Atomic rename
        fs::rename(&temp_path, &self.path)?;

        // Verify permissions (belt and suspenders)
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;

        Ok(())
    }

    /// Read and decrypt file, returning plaintext in secure memory
    /// NEVER writes decrypted data to disk
    pub fn read_decrypted(&self, password: &[u8]) -> Result<SecretBytes, StorageError> {
        use secrecy::SecretBox;

        let data = self.read_raw()?;

        if data.is_empty() {
            return Ok(SecretBox::new(Box::new(Vec::new())));
        }

        // Check magic header
        if data.len() < ENCRYPTED_MAGIC.len() || &data[..ENCRYPTED_MAGIC.len()] != ENCRYPTED_MAGIC {
            // Not encrypted - return as-is wrapped in SecretBox
            return Ok(SecretBox::new(Box::new(data)));
        }

        // Decrypt
        let encrypted = &data[ENCRYPTED_MAGIC.len()..];
        let decrypted = crypto::decrypt(encrypted, password)?;

        Ok(decrypted)
    }

    /// Encrypt and write data
    pub fn write_encrypted(&self, plaintext: &[u8], password: &[u8]) -> Result<(), StorageError> {
        let ciphertext = crypto::encrypt(plaintext, password)?;

        // Prepend magic header
        let mut output = Vec::with_capacity(ENCRYPTED_MAGIC.len() + ciphertext.len());
        output.extend_from_slice(ENCRYPTED_MAGIC);
        output.extend_from_slice(&ciphertext);

        self.write_raw(&output)?;

        Ok(())
    }

}
