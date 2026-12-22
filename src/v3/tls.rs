use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::client::ClientConfig;
use tokio_rustls::rustls::server::ServerConfig;

use crate::v3::ALPN;

pub type CapturedFingerprint = Arc<Mutex<Option<[u8; 32]>>>;

#[derive(Debug, Clone)]
pub struct CertificateFingerprint {
    pub hex: String,
    pub bytes: [u8; 32],
}

pub struct GeneratedTls {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: CertificateFingerprint,
}

pub fn generate_self_signed() -> Result<GeneratedTls> {
    let certified = rcgen::generate_simple_self_signed(vec!["valley-server".to_string()])
        .context("generate TLS certificate")?;
    let cert_der = certified.cert.der().to_vec();
    let digest = Sha256::digest(&cert_der);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(GeneratedTls {
        cert_pem: certified.cert.pem(),
        key_pem: certified.key_pair.serialize_pem(),
        fingerprint: CertificateFingerprint {
            hex: hex::encode(digest),
            bytes,
        },
    })
}

#[allow(deprecated)]
pub fn server_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse TLS certificate")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parse TLS key")?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build TLS server config")?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

#[derive(Debug)]
struct TofuVerifier {
    expected: Arc<Mutex<Option<[u8; 32]>>>,
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);
        let mut expected = self.expected.lock().expect("fingerprint mutex poisoned");
        if let Some(value) = *expected {
            if value != fingerprint {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        } else {
            *expected = Some(fingerprint);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[allow(deprecated)]
pub fn client_config(expected: Option<[u8; 32]>) -> Result<(ClientConfig, CapturedFingerprint)> {
    let supported = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let captured = Arc::new(Mutex::new(expected));
    let verifier = Arc::new(TofuVerifier {
        expected: captured.clone(),
        supported,
    });
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok((config, captured))
}

pub fn fingerprint_from_hex(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).context("decode certificate fingerprint")?;
    if bytes.len() != 32 {
        anyhow::bail!("certificate fingerprint must be 32 bytes");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn fingerprint_from_pem(cert_pem: &str) -> Result<CertificateFingerprint> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse TLS certificate")?;
    let cert = certs.first().context("TLS certificate is empty")?;
    let digest = Sha256::digest(cert.as_ref());
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(CertificateFingerprint {
        hex: hex::encode(digest),
        bytes,
    })
}

#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_certificate_and_fingerprint() {
        let generated = generate_self_signed().unwrap();
        assert!(generated.cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(generated.fingerprint.hex.len(), 64);
        assert!(server_config(&generated.cert_pem, &generated.key_pem).is_ok());
    }
}
