use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    URL_SAFE_NO_PAD.encode(buffer)
}

pub fn new_share_id() -> String {
    format!("valley-{}", random_token(16))
}

pub fn new_device_id() -> String {
    format!("device-{}", random_token(9))
}

pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

pub fn verify_token(token: &str, expected_hash: &str) -> bool {
    let actual = hash_token(token);
    actual.as_bytes().ct_eq(expected_hash.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_ids_are_long_and_unique() {
        let a = new_share_id();
        let b = new_share_id();
        assert!(a.starts_with("valley-"));
        assert!(a.len() > 28);
        assert_ne!(a, b);
    }

    #[test]
    fn token_hash_roundtrip() {
        let token = random_token(32);
        let hash = hash_token(&token);
        assert!(verify_token(&token, &hash));
        assert!(!verify_token("wrong", &hash));
    }
}
