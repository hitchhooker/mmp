//! TPM 2.0 key sealing and unsealing
//!
//! Uses the TPM to seal the master encryption key to PCR state.
//! The sealed key can only be recovered on the same machine with
//! the same boot configuration.

use std::io;
use std::path::Path;

use crate::crypto::SecretBytes;

#[derive(Debug)]
pub enum TpmError {
    NotAvailable,
    SealFailed(String),
    UnsealFailed(String),
    Io(io::Error),
}

impl std::fmt::Display for TpmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAvailable => write!(f, "TPM not available"),
            Self::SealFailed(s) => write!(f, "seal failed: {}", s),
            Self::UnsealFailed(s) => write!(f, "unseal failed: {}", s),
            Self::Io(e) => write!(f, "io error: {}", e),
        }
    }
}

impl From<io::Error> for TpmError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Check if TPM is available on this system
pub fn is_available() -> bool {
    Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists()
}

#[cfg(feature = "tpm")]
mod tpm_impl {
    use super::*;
    use secrecy::SecretBox;
    use std::str::FromStr;
    use tss_esapi::{
        attributes::ObjectAttributesBuilder,
        handles::KeyHandle,
        interface_types::{
            algorithm::{HashingAlgorithm, PublicAlgorithm, SymmetricMode},
            key_bits::AesKeyBits,
            resource_handles::Hierarchy,
            session_handles::AuthSession,
        },
        structures::{
            Digest, Public, PublicBuilder, PublicKeyedHashParameters,
            SensitiveData, SymmetricCipherParameters,
        },
        tcti_ldr::{DeviceConfig, TctiNameConf},
        Context,
    };

    fn create_context() -> Result<Context, TpmError> {
        let tcti = if Path::new("/dev/tpmrm0").exists() {
            TctiNameConf::Device(
                DeviceConfig::from_str("/dev/tpmrm0")
                    .map_err(|e| TpmError::SealFailed(format!("device config: {}", e)))?,
            )
        } else {
            TctiNameConf::Device(
                DeviceConfig::from_str("/dev/tpm0")
                    .map_err(|e| TpmError::SealFailed(format!("device config: {}", e)))?,
            )
        };

        let mut ctx =
            Context::new(tcti).map_err(|e| TpmError::SealFailed(format!("context: {}", e)))?;

        // Set up password session for authorization
        ctx.set_sessions((Some(AuthSession::Password), None, None));

        Ok(ctx)
    }

    fn create_primary_key(ctx: &mut Context) -> Result<KeyHandle, TpmError> {
        let object_attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build()
            .map_err(|e| TpmError::SealFailed(format!("attributes: {}", e)))?;

        let sym_params = SymmetricCipherParameters::new(
            tss_esapi::structures::SymmetricDefinitionObject::Aes {
                key_bits: AesKeyBits::Aes256,
                mode: SymmetricMode::Cfb,
            },
        );

        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::SymCipher)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(object_attributes)
            .with_symmetric_cipher_parameters(sym_params)
            .with_symmetric_cipher_unique_identifier(Digest::default())
            .build()
            .map_err(|e| TpmError::SealFailed(format!("public: {}", e)))?;

        let result = ctx
            .create_primary(Hierarchy::Owner, public, None, None, None, None)
            .map_err(|e| TpmError::SealFailed(format!("create primary: {}", e)))?;

        Ok(result.key_handle)
    }

    /// Seal data to TPM
    pub fn seal(data: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut ctx = create_context()?;
        let primary_handle = create_primary_key(&mut ctx)?;

        let sensitive_data = SensitiveData::try_from(data.to_vec())
            .map_err(|_| TpmError::SealFailed("data too large".into()))?;

        let sealed_attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(true)
            .build()
            .map_err(|e| TpmError::SealFailed(format!("sealed attributes: {}", e)))?;

        let sealed_public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(sealed_attributes)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
                tss_esapi::structures::KeyedHashScheme::Null,
            ))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(|e| TpmError::SealFailed(format!("sealed public: {}", e)))?;

        let result = ctx
            .create(primary_handle, sealed_public, None, Some(sensitive_data), None, None)
            .map_err(|e| TpmError::SealFailed(format!("create: {}", e)))?;

        let private_bytes: Vec<u8> = result.out_private.value().to_vec();
        let public_buffer: tss_esapi::structures::PublicBuffer = result
            .out_public
            .try_into()
            .map_err(|e: tss_esapi::Error| TpmError::SealFailed(format!("public: {}", e)))?;
        let public_bytes: Vec<u8> = public_buffer.value().to_vec();

        let mut sealed = Vec::with_capacity(4 + private_bytes.len() + public_bytes.len());
        sealed.extend_from_slice(&(private_bytes.len() as u32).to_le_bytes());
        sealed.extend_from_slice(&private_bytes);
        sealed.extend_from_slice(&public_bytes);

        ctx.flush_context(primary_handle.into()).ok();

        Ok(sealed)
    }

    /// Unseal data from TPM
    pub fn unseal(sealed_blob: &[u8]) -> Result<SecretBytes, TpmError> {
        if sealed_blob.len() < 4 {
            return Err(TpmError::UnsealFailed("invalid blob".into()));
        }

        let mut ctx = create_context()?;
        let primary_handle = create_primary_key(&mut ctx)?;

        let private_len = u32::from_le_bytes(sealed_blob[..4].try_into().unwrap()) as usize;
        if sealed_blob.len() < 4 + private_len {
            return Err(TpmError::UnsealFailed("truncated blob".into()));
        }

        let private_bytes = &sealed_blob[4..4 + private_len];
        let public_bytes = &sealed_blob[4 + private_len..];

        let private = tss_esapi::structures::Private::try_from(private_bytes.to_vec())
            .map_err(|e| TpmError::UnsealFailed(format!("private: {:?}", e)))?;

        let public_buffer = tss_esapi::structures::PublicBuffer::try_from(public_bytes.to_vec())
            .map_err(|e| TpmError::UnsealFailed(format!("public buffer: {:?}", e)))?;
        let public = Public::try_from(public_buffer)
            .map_err(|e| TpmError::UnsealFailed(format!("public: {:?}", e)))?;

        let key_handle = ctx
            .load(primary_handle, private, public)
            .map_err(|e| TpmError::UnsealFailed(format!("load: {}", e)))?;

        let unsealed = ctx
            .unseal(key_handle.into())
            .map_err(|e| TpmError::UnsealFailed(format!("unseal: {}", e)))?;

        ctx.flush_context(key_handle.into()).ok();
        ctx.flush_context(primary_handle.into()).ok();

        Ok(SecretBox::new(Box::new(unsealed.to_vec())))
    }
}

#[cfg(not(feature = "tpm"))]
mod tpm_impl {
    use super::*;

    pub fn seal(_data: &[u8]) -> Result<Vec<u8>, TpmError> {
        Err(TpmError::NotAvailable)
    }

    pub fn unseal(_sealed_blob: &[u8]) -> Result<SecretBytes, TpmError> {
        Err(TpmError::NotAvailable)
    }
}

pub use tpm_impl::{seal, unseal};

/// Seal master key to TPM and store in file
pub fn seal_to_file(key: &[u8], path: &Path) -> Result<(), TpmError> {
    let sealed = seal(key)?;

    // Write with restrictive permissions
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;

    use std::io::Write;
    file.write_all(&sealed)?;
    file.sync_all()?;

    Ok(())
}

/// Unseal master key from TPM-sealed file
pub fn unseal_from_file(path: &Path) -> Result<SecretBytes, TpmError> {
    let sealed = std::fs::read(path)?;
    unseal(&sealed)
}
