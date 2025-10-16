//! TLS Splicing with KTLS
//!
//! $ grep TLS /boot/config-$(uname -r)
//! $ sudo modprobe tls
use std::sync::Arc;

use anyhow::Result;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tracing::info;

use crate::zerocopy_proxy::connection_pool::ConnectionPool;
use crate::zerocopy_proxy::server::Server;

const SPLICE_ADDR: &'static str = "0.0.0.0:33600";

#[tracing::instrument(skip_all)]
pub(crate) async fn run_zerocopy_proxy() -> Result<()> {
    let tls_connector = create_tls_connector()?;
    let connection_pool = ConnectionPool::new(tls_connector);

    let server = Server::new(Arc::new(connection_pool));
    server.accept_connections(SPLICE_ADDR).await?;

    Ok(())
}

#[tracing::instrument(skip_all)]
fn create_tls_connector() -> Result<TlsConnector> {
    let root_store = load_certs()?;
    let client_config = build_client_config(root_store);
    let tls_connector = TlsConnector::from(Arc::new(client_config));
    Ok(tls_connector)
}

#[tracing::instrument(skip_all)]
fn load_certs() -> Result<RootCertStore> {
    let mut root_store = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().expect("could not load platform certs") {
        root_store.add(cert).unwrap();
    }
    info!("Loaded {} platform certs", root_store.len());
    Ok(root_store)
}

#[tracing::instrument(skip_all)]
fn build_client_config(root_store: RootCertStore) -> ClientConfig {
    let mut client_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_config.enable_secret_extraction = true;
    client_config.resumption = Resumption::disabled();
    client_config
}
