use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::certs::{load_certs, load_private_key};
use crate::config::{ClientConfig as AppClientConfig, ServerConfig as AppServerConfig};

static CRYPTO_PROVIDER: OnceLock<()> = OnceLock::new();

#[allow(deprecated)]
pub fn install_crypto_provider() {
    CRYPTO_PROVIDER.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
pub fn build_server_tls(config: &AppServerConfig) -> Result<TlsAcceptor> {
    install_crypto_provider();
    let certs = load_certs(&config.tls.server_cert)?;
    let key = load_private_key(&config.tls.server_key)?;
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build TLS server config")?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

#[allow(deprecated)]
pub fn build_client_tls(config: &AppClientConfig) -> Result<(TlsConnector, ServerName<'static>)> {
    install_crypto_provider();
    let ca_certs = load_certs(&config.server.ca_cert)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .context("add CA certificate to trust store")?;
    }
    let tls = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(config.server.server_name.clone())
        .context("invalid TLS server name")?;
    Ok((TlsConnector::from(Arc::new(tls)), server_name))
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
        server_config.tls.server_cert = info.server_cert;
        server_config.tls.server_key = info.server_key;
        build_server_tls(&server_config).unwrap();

        let mut client_config = AppClientConfig::default();
        client_config.server.ca_cert = info.ca_cert;
        client_config.server.server_name = "valley-server".to_string();
        build_client_tls(&client_config).unwrap();
    }
}
