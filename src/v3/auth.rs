use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::v3::crypto::{decrypt, encrypt};
use crate::v3::wire::SecureBlob;
use crate::v3::PROTOCOL_VERSION;

const AUTH_DOMAIN: &[u8] = b"valley-remote-v3-authorization";
const RESUME_DOMAIN: &[u8] = b"valley-remote-v3-resume";
const SECURE_DOMAIN: &[u8] = b"valley-remote-v3-opaque-channel";

pub fn decode_secret(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value.trim())
        .context("decode authorization secret")?;
    if bytes.len() < 32 {
        anyhow::bail!("authorization secret is too short");
    }
    Ok(Zeroizing::new(bytes))
}

pub fn signing_key(auth_secret: &str) -> Result<SigningKey> {
    let secret = decode_secret(auth_secret)?;
    let hkdf = Hkdf::<Sha256>::new(Some(AUTH_DOMAIN), &secret);
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"ed25519-signing-key", seed.as_mut())
        .map_err(|_| anyhow::anyhow!("derive authorization signing key"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn public_key(auth_secret: &str) -> Result<[u8; 32]> {
    Ok(signing_key(auth_secret)?.verifying_key().to_bytes())
}

fn push_len_prefixed(buffer: &mut Vec<u8>, value: &[u8]) {
    buffer.extend_from_slice(&(value.len() as u32).to_be_bytes());
    buffer.extend_from_slice(value);
}

pub fn resume_transcript(
    id: &str,
    challenge: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(128);
    push_len_prefixed(&mut transcript, RESUME_DOMAIN);
    transcript.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    push_len_prefixed(&mut transcript, id.as_bytes());
    push_len_prefixed(&mut transcript, challenge);
    push_len_prefixed(&mut transcript, client_nonce);
    push_len_prefixed(&mut transcript, server_nonce);
    transcript
}

pub fn sign_resume(
    auth_secret: &str,
    id: &str,
    challenge: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<String> {
    let key = signing_key(auth_secret)?;
    let transcript = resume_transcript(id, challenge, client_nonce, server_nonce);
    Ok(URL_SAFE_NO_PAD.encode(key.sign(&transcript).to_bytes()))
}

pub fn verify_resume(
    public_key: &[u8],
    id: &str,
    challenge: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
    signature: &str,
) -> Result<bool> {
    let public_key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid authorization public key"))?;
    let key = VerifyingKey::from_bytes(&public_key).context("invalid Ed25519 public key")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .context("decode resume signature")?;
    let signature = Signature::from_slice(&bytes).context("invalid resume signature")?;
    let transcript = resume_transcript(id, challenge, client_nonce, server_nonce);
    Ok(key.verify(&transcript, &signature).is_ok())
}

fn secure_key(session_key: &[u8], context: &[u8]) -> Result<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(SECURE_DOMAIN), session_key);
    let mut key = [0u8; 32];
    hkdf.expand(context, &mut key)
        .map_err(|_| anyhow::anyhow!("derive OPAQUE secure-channel key"))?;
    Ok(key)
}

pub fn enrollment_context(label: &[u8], client_nonce: &str, server_nonce: &str) -> Vec<u8> {
    let mut context = Vec::with_capacity(96);
    push_len_prefixed(&mut context, label);
    context.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    push_len_prefixed(&mut context, client_nonce.as_bytes());
    push_len_prefixed(&mut context, server_nonce.as_bytes());
    context
}

pub fn seal_secure<T: Serialize>(
    session_key: &[u8],
    context: &[u8],
    value: &T,
) -> Result<SecureBlob> {
    let key = secure_key(session_key, context)?;
    let data = serde_json::to_vec(value).context("serialize secure payload")?;
    let encrypted = encrypt(&key, &data)?;
    Ok(SecureBlob {
        nonce: URL_SAFE_NO_PAD.encode(encrypted.nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(encrypted.ciphertext),
    })
}

pub fn open_secure<T: DeserializeOwned>(
    session_key: &[u8],
    context: &[u8],
    blob: &SecureBlob,
) -> Result<T> {
    let key = secure_key(session_key, context)?;
    let nonce = URL_SAFE_NO_PAD
        .decode(&blob.nonce)
        .context("decode secure nonce")?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&blob.ciphertext)
        .context("decode secure payload")?;
    let data = decrypt(&key, &nonce, &ciphertext).context("open secure payload")?;
    serde_json::from_slice(&data).context("decode secure payload")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_response_rejects_replay() {
        let secret = crate::v3::crypto::random_secret(32);
        let public = public_key(&secret).unwrap();
        let signature = sign_resume(&secret, "ABCD", b"challenge-1", b"client", b"server").unwrap();
        assert!(verify_resume(
            &public,
            "ABCD",
            b"challenge-1",
            b"client",
            b"server",
            &signature
        )
        .unwrap());
        assert!(!verify_resume(
            &public,
            "ABCD",
            b"challenge-2",
            b"client",
            b"server",
            &signature
        )
        .unwrap());
    }

    #[test]
    fn secure_channel_roundtrip_and_context_binding() {
        let key = b"opaque-session-key-material";
        let blob = seal_secure(key, b"client-finish", &serde_json::json!({"ok": true})).unwrap();
        let value: serde_json::Value = open_secure(key, b"client-finish", &blob).unwrap();
        assert_eq!(value["ok"], true);
        assert!(open_secure::<serde_json::Value>(key, b"server-ok", &blob).is_err());
    }

    #[test]
    fn enrollment_context_binds_server_nonce() {
        let key = b"opaque-session-key-material";
        let first = enrollment_context(b"finish", "client-nonce", "server-nonce-1");
        let second = enrollment_context(b"finish", "client-nonce", "server-nonce-2");
        let blob = seal_secure(key, &first, &serde_json::json!({"ok": true})).unwrap();
        assert!(open_secure::<serde_json::Value>(key, &first, &blob).is_ok());
        assert!(open_secure::<serde_json::Value>(key, &second, &blob).is_err());
    }
}
