use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

use std::io::{self, Write};

/// Type alias for secret byte vectors
pub type SecretBytes = SecretBox<Vec<u8>>;

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

#[derive(Debug)]
pub enum CryptoError {
    Kdf(&'static str),
    Encryption(&'static str),
    Decryption(&'static str),
    InvalidData(&'static str),
    Io(io::Error),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kdf(s) => write!(f, "key derivation failed: {}", s),
            Self::Encryption(s) => write!(f, "encryption failed: {}", s),
            Self::Decryption(s) => write!(f, "decryption failed: {}", s),
            Self::InvalidData(s) => write!(f, "invalid data: {}", s),
            Self::Io(e) => write!(f, "io error: {}", e),
        }
    }
}

impl From<io::Error> for CryptoError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Argon2id parameters - OWASP recommended minimums
/// Memory: 64 MiB, Iterations: 3, Parallelism: 4
fn argon2_params() -> Params {
    Params::new(64 * 1024, 3, 4, Some(KEY_LEN)).expect("valid argon2 params")
}

/// Derive a 256-bit key from password using Argon2id
/// Returns key wrapped in SecretBox for automatic zeroization
pub fn derive_key(password: &[u8], salt: &[u8]) -> Result<SecretBox<[u8; KEY_LEN]>, CryptoError> {
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params());

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| CryptoError::Kdf("argon2 hash failed"))?;

    Ok(SecretBox::new(Box::new(key)))
}

/// Generate cryptographically secure random bytes
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypt plaintext with ChaCha20-Poly1305
/// Format: salt (32) || nonce (12) || ciphertext || tag (16)
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let salt = generate_salt();
    let key = derive_key(password, &salt)?;
    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(key.expose_secret())
        .map_err(|_| CryptoError::Encryption("invalid key length"))?;

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::Encryption("encryption failed"))?;

    // Concatenate: salt || nonce || ciphertext
    let mut output = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// Decrypt ciphertext, returns plaintext in SecretBytes (auto-zeroizes)
pub fn decrypt(data: &[u8], password: &[u8]) -> Result<SecretBytes, CryptoError> {
    let min_len = SALT_LEN + NONCE_LEN + 16; // 16 = poly1305 tag
    if data.len() < min_len {
        return Err(CryptoError::InvalidData("ciphertext too short"));
    }

    let salt = &data[..SALT_LEN];
    let nonce_bytes = &data[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ciphertext = &data[SALT_LEN + NONCE_LEN..];

    let key = derive_key(password, salt)?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(key.expose_secret())
        .map_err(|_| CryptoError::Decryption("invalid key length"))?;

    let mut plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CryptoError::Decryption("decryption failed - wrong key or corrupted data"))?;

    let secret = SecretBox::new(Box::new(plaintext.clone()));
    plaintext.zeroize();

    Ok(secret)
}

/// Generate a cryptographically secure password
pub fn generate_password(length: usize) -> SecretBytes {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";

    let mut password = vec![0u8; length];
    let mut rng = OsRng;

    for byte in password.iter_mut() {
        let idx = (rng.next_u32() as usize) % CHARSET.len();
        *byte = CHARSET[idx];
    }

    SecretBox::new(Box::new(password))
}

/// Read password from terminal with echo disabled
pub fn read_password_from_terminal(prompt: &str) -> Result<SecretBytes, CryptoError> {
    eprint!("{}", prompt);
    io::stderr().flush()?;

    let stdin = io::stdin();
    let mut stdin = stdin.lock();
    let pass = termion::input::TermRead::read_passwd(&mut stdin, &mut io::stderr())
        .map_err(CryptoError::Io)?
        .ok_or(CryptoError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "no password provided",
        )))?;

    eprintln!(); // newline after password entry
    Ok(SecretBox::new(Box::new(pass.into_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let plaintext = b"secret data";
        let password = b"test password";

        let encrypted = encrypt(plaintext, password).unwrap();
        let decrypted = decrypt(&encrypted, password).unwrap();

        assert_eq!(decrypted.expose_secret().as_slice(), plaintext);
    }

    #[test]
    fn wrong_password_fails() {
        let plaintext = b"secret data";
        let encrypted = encrypt(plaintext, b"correct").unwrap();

        assert!(decrypt(&encrypted, b"wrong").is_err());
    }

    #[test]
    fn generated_password_is_correct_length() {
        let pass = generate_password(32);
        assert_eq!(pass.expose_secret().len(), 32);
    }
}
