use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::util::write_secure;

#[derive(Debug, Clone)]
pub struct PkiInfo {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub ca_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    pub cert_pem: String,
    pub fingerprint: String,
    pub expires_at_secs: u64,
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

pub fn generate_device_csr(device_id: &str) -> Result<(String, String)> {
    let key = KeyPair::generate().context("generate device key")?;
    let mut params = CertificateParams::new(Vec::<String>::new()).context("device CSR params")?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, device_id);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let csr = params
        .serialize_request(&key)
        .context("serialize device CSR")?;
    Ok((csr.pem().context("encode device CSR")?, key.serialize_pem()))
}

pub fn issue_device_cert(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    csr_pem: &str,
    device_id: &str,
    validity_days: u64,
) -> Result<IssuedCertificate> {
    let ca_cert_pem = std::fs::read_to_string(ca_cert_path)
        .with_context(|| format!("failed to read CA certificate {}", ca_cert_path.display()))?;
    let ca_key_pem = std::fs::read_to_string(ca_key_path)
        .with_context(|| format!("failed to read CA key {}", ca_key_path.display()))?;
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
        .context("parse CA certificate parameters")?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).context("parse CA private key")?;
    let ca_cert = ca_params
        .clone()
        .self_signed(&ca_key)
        .context("prepare CA issuer")?;

    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .context("parse device certificate request")?;
    csr.params.distinguished_name = DistinguishedName::new();
    csr.params
        .distinguished_name
        .push(DnType::CommonName, device_id);
    csr.params.subject_alt_names.clear();
    csr.params.is_ca = IsCa::NoCa;
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = OffsetDateTime::now_utc();
    csr.params.not_before = now - TimeDuration::minutes(5);
    csr.params.not_after = now + TimeDuration::days(validity_days as i64);
    let expires_at_secs = csr.params.not_after.unix_timestamp().max(0) as u64;
    let cert = csr
        .signed_by(&ca_cert, &ca_key)
        .context("sign device certificate")?;

    Ok(IssuedCertificate {
        cert_pem: cert.pem(),
        fingerprint: fingerprint_cert_der(cert.der()),
        expires_at_secs,
    })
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

    #[test]
    fn issues_device_certificate_from_csr() {
        let dir = tempfile::tempdir().unwrap();
        let info = generate_pki(dir.path(), "valley-server").unwrap();
        let (csr_pem, key_pem) = generate_device_csr("device-test").unwrap();
        let ca_key = dir.path().join("ca-key.pem");
        let issued =
            issue_device_cert(&info.ca_cert, &ca_key, &csr_pem, "device-test", 30).unwrap();
        assert!(issued.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(issued.expires_at_secs > 0);
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(load_certs(&info.ca_cert).is_ok());
    }
}
