//! TLS Splicing with KTLS
//!
//! $ grep TLS /boot/config-$(uname -r)
//! $ sudo modprobe tls
mod app;
use app::App;
use std::path::Path;
use std::sync::Arc;
use tokio::try_join;

use anyhow::Result;
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, client::Resumption},
};
use tracing::{debug, info};

// use rustix::fd::AsFd;

const SPLICE_SOCKET_PATH: &'static str = "/tmp/ktls-splice.sock";
const COPY_SOCKET_PATH: &'static str = "/tmp/ktls-copy.sock";

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    remove_stale_socket(SPLICE_SOCKET_PATH).await?;
    remove_stale_socket(COPY_SOCKET_PATH).await?;

    let tls_connector = create_tls_connector()?;

    let app = App::new(tls_connector, true);
    try_join!(
        app.accept_connections(SPLICE_SOCKET_PATH),
        app.accept_connections(COPY_SOCKET_PATH),
    )?;

    Ok(())
}

#[tracing::instrument(skip_all)]
async fn remove_stale_socket(socket_path: impl AsRef<Path>) -> Result<()> {
    debug!("Removing stale socket file");
    match tokio::fs::remove_file(socket_path).await {
        Ok(_) => {
            debug!("Removed stale socket file");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!("Stale socket file not found, continuing");
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Failed to remove stale socket file: {:?}",
                e
            ));
        }
    };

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

fn build_client_config(root_store: RootCertStore) -> ClientConfig {
    let mut client_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_config.enable_secret_extraction = true;
    client_config.resumption = Resumption::disabled();
    client_config
}
