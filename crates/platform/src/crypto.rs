//! AES-256-GCM for finding context secrets.
//!
//! The database stores `nonce || ciphertext`; plaintext only exists in memory
//! while an authorized runner resolves a secret for its own lease.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Result};
use rand::RngCore;

pub fn encrypt(key: &[u8; 32], plaintext: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid key"))?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    Ok((nonce.to_vec(), ciphertext))
}

pub fn decrypt(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<String> {
    if nonce.len() != 12 {
        bail!("invalid nonce length");
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid key"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_key() {
        let key = [7u8; 32];
        let (nonce, ciphertext) = encrypt(&key, "s3cret").unwrap();
        assert_eq!(decrypt(&key, &nonce, &ciphertext).unwrap(), "s3cret");
        assert!(decrypt(&[8u8; 32], &nonce, &ciphertext).is_err());
    }
}
