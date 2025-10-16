use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

use anyhow::{Context as _, Result};
use ktls::{CorkStream, KtlsStream};
use tokio::net::TcpStream;
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};
use tracing::{debug, trace};

const MAX_REUSE_COUNT: usize = 100;
const TCP_PORT: u16 = 443;

pub(crate) struct ConnectionPool {
    connection_pool: Mutex<HashMap<String, VecDeque<Entry>>>,
    tls_connector: TlsConnector,
}

pub(crate) struct Entry {
    pub(crate) connection: KtlsStream<TcpStream>,
    pub(crate) usage_count: usize,
}

impl ConnectionPool {
    pub(crate) fn new(tls_connector: TlsConnector) -> Self {
        Self {
            connection_pool: Mutex::new(HashMap::new()),
            tls_connector,
        }
    }

    pub(crate) async fn get_or_connect(&self, host: &str) -> Result<Entry> {
        if let Some(entry) = self.get_from_cache(host) {
            return Ok(entry);
        }

        let connection = self.connect(host).await?;
        let entry = Entry {
            connection,
            usage_count: 0,
        };
        Ok(entry)
    }

    fn get_from_cache(&self, host: &str) -> Option<Entry> {
        let mut pool = self.connection_pool.lock().unwrap();
        let Some(connections) = pool.get_mut(host) else {
            return None;
        };

        connections.pop_front()
    }

    async fn connect(&self, host: &str) -> Result<KtlsStream<TcpStream>> {
        let tcp_stream = TcpStream::connect((host.to_owned(), TCP_PORT))
            .await
            .context("Failed to connect to host")?;
        debug!(?host, "Connected to host");

        let cork_stream = CorkStream::new(tcp_stream);
        trace!("Created CorkStream");

        let server_name = ServerName::try_from(host.to_owned())
            .context("Failed to convert hostname to ServerName")?;

        trace!(?server_name, "Connecting to TLS");

        let tls_stream = self
            .tls_connector
            .connect(server_name, cork_stream)
            .await
            .unwrap();
        debug!("Connected to TLS");

        let configured_tls_stream = ktls::config_ktls_client(tls_stream)
            .await
            .context("Failed to configure KTLS client")?;
        trace!("Configured KTLS client");

        Ok(configured_tls_stream)
    }

    pub(crate) fn put(&self, host: &str, entry: Entry) {
        if entry.usage_count >= MAX_REUSE_COUNT {
            debug!(host, "Max reuse count reached for connection");
            return;
        }

        let mut pool = self.connection_pool.lock().unwrap();
        let connections = pool.entry(host.to_owned()).or_insert(VecDeque::new());
        connections.push_back(entry);
    }
}
