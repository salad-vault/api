//! Symmetric at-rest encryption helpers (AES-256-GCM).
//!
//! Layout: `[12-byte random nonce][ciphertext + 16-byte GCM tag]`.
//!
//! Used to protect server-side secrets that the server must still be able to
//! read back — TOTP secrets and the Dead Man's Switch recipient email — against
//! a read-only database leak. This is NOT zero-knowledge (the server holds the
//! key), but it removes plaintext PII/secrets from the database at rest.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;

use crate::error::ApiError;

/// Encrypt `plaintext` with AES-256-GCM under `key`. Output = `nonce || ciphertext`.
pub fn encrypt_at_rest(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ApiError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| ApiError::Internal(format!("AES init error: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| ApiError::Internal(format!("AES encrypt error: {e}")))?;

    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt data produced by [`encrypt_at_rest`]. Returns a generic error on any
/// failure so callers never leak which step failed.
pub fn decrypt_at_rest(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ApiError> {
    if data.len() < 13 {
        return Err(ApiError::Internal("Invalid at-rest ciphertext".to_string()));
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| ApiError::Internal(format!("AES init error: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| ApiError::Internal("At-rest decryption failed".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = [9u8; 32];
        let ct = encrypt_at_rest(b"contact@example.com", &key).unwrap();
        assert_ne!(ct, b"contact@example.com");
        let pt = decrypt_at_rest(&ct, &key).unwrap();
        assert_eq!(pt, b"contact@example.com");
    }

    #[test]
    fn wrong_key_fails() {
        let ct = encrypt_at_rest(b"secret", &[1u8; 32]).unwrap();
        assert!(decrypt_at_rest(&ct, &[2u8; 32]).is_err());
    }

    #[test]
    fn nonce_is_random_per_call() {
        let key = [3u8; 32];
        assert_ne!(
            encrypt_at_rest(b"same", &key).unwrap(),
            encrypt_at_rest(b"same", &key).unwrap()
        );
    }
}
