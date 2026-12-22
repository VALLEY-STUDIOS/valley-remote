use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::util::write_secure;

#[derive(Debug, Clone)]
pub struct PkiInfo {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub ca_fingerprint: String,
}

pub fn generate_pki(dir: &Path, server_name: &str) -> Result<PkiInfo> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create PKI directory {}", dir.display()))?;

    let ca_key = KeyPair::generate().context("generate CA key")?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).context("CA params")?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Valley Remote CA");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).context("self-sign CA")?;

    let server_key = KeyPair::generate().context("generate server key")?;
    let mut server_params =
        CertificateParams::new(vec![server_name.to_string()]).context("server params")?;
    server_params
        .distinguished_name
        .push(DnType::CommonName, server_name);
    server_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .context("sign server certificate")?;

    let ca_cert_path = dir.join("ca.pem");
    let ca_key_path = dir.join("ca-key.pem");
    let server_cert_path = dir.join("server.pem");
    let server_key_path = dir.join("server-key.pem");

    write_secure(&ca_cert_path, ca_cert.pem().as_bytes(), 0o644)?;
    write_secure(&ca_key_path, ca_key.serialize_pem().as_bytes(), 0o600)?;
    write_secure(&server_cert_path, server_cert.pem().as_bytes(), 0o644)?;
    write_secure(
        &server_key_path,
        server_key.serialize_pem().as_bytes(),
        0o600,
    )?;

    Ok(PkiInfo {
        ca_cert: ca_cert_path,
        server_cert: server_cert_path,
        server_key: server_key_path,
        ca_fingerprint: fingerprint_cert_der(ca_cert.der()),
    })
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)
        .with_context(|| format!("failed to open certificate {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse certificate {}", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("certificate file {} is empty", path.display());
    }
    Ok(certs)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path)
        .with_context(|| format!("failed to open private key {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let key = rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("failed to parse private key {}", path.display()))?;
    key.with_context(|| format!("no private key found in {}", path.display()))
}

pub fn fingerprint_cert_der(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    hex::encode(digest)
}

pub fn fingerprint_cert_file(path: &Path) -> Result<String> {
    let certs = load_certs(path)?;
    Ok(fingerprint_cert_der(certs[0].as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_pki() {
        let dir = tempfile::tempdir().unwrap();
        let info = generate_pki(dir.path(), "valley-server").unwrap();
        assert!(info.ca_cert.exists());
        assert!(info.server_cert.exists());
        assert!(info.server_key.exists());
        assert_eq!(info.ca_fingerprint.len(), 64);
        assert_eq!(load_certs(&info.server_cert).unwrap().len(), 1);
        load_private_key(&info.server_key).unwrap();
    }
}
