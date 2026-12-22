use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::certs::{load_certs, load_private_key};
use crate::config::{ClientConfig as AppClientConfig, ServerConfig as AppServerConfig};

static CRYPTO_PROVIDER: OnceLock<()> = OnceLock::new();

pub const ALPN_TUNNEL: &[u8] = b"valley-remote/2";
pub const ALPN_ENROLL: &[u8] = b"valley-enroll/2";

#[allow(deprecated)]
pub fn install_crypto_provider() {
    CRYPTO_PROVIDER.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn build_server_tls(config: &AppServerConfig) -> Result<TlsAcceptor> {
    install_crypto_provider();
    let provider = crypto_provider();
    let roots = Arc::new(load_root_store(&config.tls.ca_cert)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .allow_unauthenticated()
        .build()
        .context("build client certificate verifier")?;
    let certs = load_certs(&config.tls.server_cert)?;
    let key = load_private_key(&config.tls.server_key)?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS versions")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .context("build TLS server config")?;
    tls.alpn_protocols = vec![ALPN_TUNNEL.to_vec(), ALPN_ENROLL.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

pub fn build_client_tls(config: &AppClientConfig) -> Result<(TlsConnector, ServerName<'static>)> {
    install_crypto_provider();
    let provider = crypto_provider();
    let roots = load_root_store(&config.server.ca_cert)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS versions")?
        .with_root_certificates(roots);
    let mut tls = match (&config.auth.device_cert, &config.auth.device_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path)?;
            let key = load_private_key(key_path)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("build client TLS config with device certificate")?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => anyhow::bail!("device certificate and key must be configured together"),
    };
    tls.alpn_protocols = vec![ALPN_TUNNEL.to_vec()];
    let server_name = ServerName::try_from(config.server.server_name.clone())
        .context("invalid TLS server name")?;
    Ok((TlsConnector::from(Arc::new(tls)), server_name))
}

pub fn build_enrollment_tls(
    config: &AppClientConfig,
) -> Result<(TlsConnector, ServerName<'static>)> {
    install_crypto_provider();
    let provider = crypto_provider();
    let roots = load_root_store(&config.server.ca_cert)?;
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_ENROLL.to_vec()];
    let server_name = ServerName::try_from(config.server.server_name.clone())
        .context("invalid TLS server name")?;
    Ok((TlsConnector::from(Arc::new(tls)), server_name))
}

fn load_root_store(path: &std::path::Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots
            .add(cert)
            .context("add CA certificate to trust store")?;
    }
    Ok(roots)
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::generate_pki;

    #[test]
    fn builds_tls_configs() {
        let dir = tempfile::tempdir().unwrap();
        let info = generate_pki(dir.path(), "valley-server").unwrap();

        let mut server_config = AppServerConfig::default();
        server_config.tls.ca_cert = info.ca_cert.clone();
        server_config.tls.server_cert = info.server_cert;
        server_config.tls.server_key = info.server_key;
        build_server_tls(&server_config).unwrap();

        let mut client_config = AppClientConfig::default();
        client_config.server.ca_cert = info.ca_cert;
        client_config.server.server_name = "valley-server".to_string();
        build_client_tls(&client_config).unwrap();
    }
}
