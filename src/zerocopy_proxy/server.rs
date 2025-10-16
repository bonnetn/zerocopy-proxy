use std::net::SocketAddr;
use std::os::fd::AsFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, ensure};
use bytes::BytesMut;
use itertools::Itertools;
use ktls::KtlsStream;
use nix::fcntl::FcntlArg;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::pipe::pipe;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

use crate::zerocopy_proxy::connection_pool::{self, ConnectionPool};
use crate::zerocopy_proxy::http_utils::{
    Request, receive_request_headers, receive_response_headers,
};
use crate::zerocopy_proxy::transfer;

/// The size of the buffer pre-allocated for the request to the upstream.
const UPSTREAM_REQUEST_SIZE: usize = 4096;

#[derive(Clone)]
pub(crate) struct Server {
    connection_pool: Arc<ConnectionPool>,
    concurrent_connections: Arc<AtomicUsize>,
}

impl Server {
    pub(crate) fn new(connection_pool: Arc<ConnectionPool>) -> Self {
        Self {
            connection_pool,
            concurrent_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[tracing::instrument(skip_all)]
    pub(crate) async fn accept_connections(&self, addr: &str) -> Result<()> {
        debug!("Binding to socket");
        let listener = TcpListener::bind(addr).await?;

        debug!(addr, "Listening for connections");
        loop {
            let (stream, peer) = listener.accept().await?;
            stream
                .set_nodelay(false)
                .context("Failed to set nodelay=false")?;

            debug!(?peer, "Accepted connection");
            let app = self.clone();
            let _unused = app.concurrent_connections.fetch_add(1, Ordering::Relaxed);
            let _handle = tokio::spawn(async move {
                app.handle_connection(stream, peer).await;
                app.concurrent_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    #[tracing::instrument(skip_all)]
    async fn handle_connection(&self, mut downstream: TcpStream, peer: SocketAddr) {
        debug!(?peer, "Handling connection");

        loop {
            match self
                .handle_connection_fallible(&mut downstream, &peer)
                .await
            {
                Ok(_) => {
                    debug!(?peer, "Request handled successfully");
                }
                Err(e) => {
                    error!(?peer, ?e, "Failed to handle request");
                    return;
                }
            }
        }
    }

    async fn handle_connection_fallible(
        &self,
        downstream: &mut TcpStream,
        _peer: &SocketAddr,
    ) -> Result<()> {
        let (request, request_headers_bytes, request_start_of_body) =
            receive_request_headers(downstream).await?;

        let (tx, rx) = pipe().context("Failed to create pipe")?;
        let pipe_size = 1024 * 1024;
        nix::fcntl::fcntl(tx.as_fd(), FcntlArg::F_SETPIPE_SZ(pipe_size as i32))
            .context("Failed to set pipe size")?;

        let mut pipes = transfer::Pipes { tx, rx, pipe_size };

        if request.version != Some(1) {
            return Err(anyhow::anyhow!(
                "Expected HTTP/1.1, got {:?}",
                request.version
            ));
        }

        match request.method {
            Some(http::Method::GET) => {
                self.handle_download(&mut pipes, downstream, &request, request_start_of_body)
                    .await
            }
            Some(http::Method::PUT) => {
                self.handle_upload(&mut pipes, downstream, &request, request_start_of_body)
                    .await
            }
            ref method => {
                warn!(
                    ?method,
                    "Unsupported method, falling back to unoptimized transfer"
                );

                self.handle_fallback_unoptimized(
                    downstream,
                    &request,
                    request_headers_bytes,
                    request_start_of_body,
                )
                .await
            }
        }
    }

    #[tracing::instrument(skip_all)]
    async fn handle_download(
        &self,
        pipes: &mut transfer::Pipes,
        downstream: &mut TcpStream,
        request: &Request,
        start_of_request_body: BytesMut,
    ) -> Result<()> {
        info!("Handling download");

        ensure!(
            extract_content_length(&request.headers)?.unwrap_or(0) == 0,
            "Expected Content-Length = 0 for download"
        );

        ensure!(
            start_of_request_body.is_empty(),
            "Expected empty request body"
        );

        let upstream_host = extract_host(&request.headers)?;
        let path = request.path.as_ref().context("Expected path")?;

        let payload = build_request_payload(http::Method::GET, &path, &request.headers);
        debug!(payload = ?std::str::from_utf8(&payload), "Request built");

        let connection_entry = self.connection_pool.get_or_connect(&upstream_host).await?;
        let mut tls_stream = connection_entry.connection;

        tls_stream
            .write_all(&payload)
            .await
            .context("Failed to write request")?;
        debug!("Request sent");

        let (response, response_headers_bytes, start_of_response_body) =
            receive_response_headers(&mut tls_stream).await?;
        debug!(?response, "Parsed response headers");

        downstream.write_all(&response_headers_bytes).await?;
        debug!("Response headers sent");

        if is_transfer_chunked_encoding(&response.headers).await? {
            warn!(
                "Transfer chunked response encoding, falling back to unoptimized transfer, will not re-use the connection"
            );

            downstream.write_all(&start_of_response_body).await?;

            let _bytes_copied = tokio::io::copy_bidirectional(downstream, &mut tls_stream).await?;
            return Ok(());
        }

        ensure!(
            matches!(response.code, Some(200..=299)),
            "Expected 200-299, got {:?}",
            response.code
        );

        let response_content_length = extract_content_length(&response.headers)?.unwrap_or(0);
        debug!(response_content_length, "Response Content-Length");

        downstream
            .write_all(&start_of_response_body)
            .await
            .context("Failed to write the start of the response body")?;
        debug!("Start of response body sent");

        let response_bytes_to_transfer = response_content_length
            .checked_sub(start_of_response_body.len())
            .expect("no overflow");

        debug!("Converting KTLS stream to raw");
        let (drained_data, tcp_stream) = tls_stream.into_raw();
        ensure!(drained_data.is_none(), "Expected no drained data left");

        transfer::transfer(pipes, &tcp_stream, downstream, response_bytes_to_transfer, true).await?;

        let tls_stream = KtlsStream::new(tcp_stream, drained_data);

        self.connection_pool.put(
            &upstream_host,
            connection_pool::Entry {
                connection: tls_stream,
                usage_count: connection_entry.usage_count + 1,
            },
        );

        info!(
            concurrent_connections = self.concurrent_connections.load(Ordering::Relaxed),
            "Done handling download"
        );

        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn handle_upload(
        &self,
        pipes: &mut transfer::Pipes,
        downstream: &mut TcpStream,
        request: &Request,
        start_of_request_body: BytesMut,
    ) -> Result<()> {
        info!("Handling upload");

        ensure!(
            !is_transfer_chunked_encoding(&request.headers).await?,
            "Expected non-chunked response"
        );

        let request_content_length = extract_content_length(&request.headers)?.unwrap_or(0);

        let upstream_host = extract_host(&request.headers)?;

        let path = request.path.as_ref().context("Expected path")?;

        let payload = build_request_payload(http::Method::PUT, &path, &request.headers);
        debug!(payload = ?std::str::from_utf8(&payload), "Request built");

        let connection_entry = self.connection_pool.get_or_connect(&upstream_host).await?;
        let mut tls_stream = connection_entry.connection;

        tls_stream
            .write_all(&payload)
            .await
            .context("Failed to write request")?;
        debug!("Request sent");

        if has_expect_100_continue(&request.headers)? {
            debug!("The request included a `Expect: 100-continue`, waiting for 100 continue");

            // Because we expect the client to wait for 100-continue before sending the request body, we should NOT have a body.
            ensure!(
                start_of_request_body.is_empty(),
                "Expected empty request body when dealing with 100-continue"
            );

            let (response, response_headers_bytes, start_of_response_body) =
                receive_response_headers(&mut tls_stream).await?;

            ensure!(
                matches!(response.code, Some(100)),
                "Expected 100, got {:?}",
                response.code
            );

            downstream.write_all(&response_headers_bytes).await?;
            debug!("Sent 100-continue to downstream");

            ensure!(
                start_of_response_body.is_empty(),
                "Expected empty response body"
            );
        } else {
            debug!(
                len = start_of_request_body.len(),
                "Sending start of request body"
            );

            tls_stream.write_all(&start_of_request_body).await?;
        }

        debug!("Converting KTLS stream to raw");
        let (drained_data, tcp_stream) = tls_stream.into_raw();
        debug!(?drained_data, ?tcp_stream, "Raw TCP stream");

        let bytes_to_transfer = request_content_length
            .checked_sub(start_of_request_body.len())
            .expect("no overflow");

        transfer::transfer(pipes, downstream, &tcp_stream, bytes_to_transfer, false).await?;
        debug!("Transferred body to the cloud provider");

        let mut tls_stream = KtlsStream::new(tcp_stream, drained_data);

        let (response, response_headers_bytes, start_of_response_body) =
            receive_response_headers(&mut tls_stream).await?;
        debug!(?response, "Parsed response headers");

        downstream.write_all(&response_headers_bytes).await?;
        debug!("Response headers sent");

        downstream.write_all(&start_of_response_body).await?;
        debug!("Response start of body sent");

        ensure!(
            !is_transfer_chunked_encoding(&response.headers).await?,
            "Expected non-chunked response"
        );

        let response_content_length = extract_content_length(&response.headers)?.unwrap_or(0);

        let bytes_to_transfer = response_content_length
            .checked_sub(start_of_response_body.len())
            .expect("no overflow");

        let mut buf = vec![0; bytes_to_transfer];
        let _unused = tls_stream.read_exact(&mut buf).await?;
        downstream.write_all(&buf).await?;
        debug!("Transferred response body to the client");

        self.connection_pool.put(
            &upstream_host,
            connection_pool::Entry {
                connection: tls_stream,
                usage_count: connection_entry.usage_count + 1,
            },
        );

        info!(
            concurrent_connections = self.concurrent_connections.load(Ordering::Relaxed),
            "Done handling upload"
        );

        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn handle_fallback_unoptimized(
        &self,
        downstream: &mut (impl AsyncWrite + AsyncRead + Unpin),
        request: &Request,
        request_headers_bytes: BytesMut,
        start_of_request_body: BytesMut,
    ) -> Result<()> {
        warn!(
            path = request.path,
            "Handling fallback unoptimized, will not re-use the connection"
        );

        let upstream_host = extract_host(&request.headers)?;
        let connection_entry = self.connection_pool.get_or_connect(&upstream_host).await?;
        let mut tls_stream = connection_entry.connection;

        tls_stream
            .write_all(&request_headers_bytes)
            .await
            .context("Failed to write request")?;

        tls_stream
            .write_all(&start_of_request_body)
            .await
            .context("Failed to write request body")?;

        debug!("Request sent");

        let _bytes_copied = tokio::io::copy_bidirectional(downstream, &mut tls_stream).await?;

        Ok(())
    }
}

fn extract_host(headers: &http::HeaderMap) -> Result<String> {
    let header = headers
        .get_all("Host")
        .iter()
        .exactly_one()
        .map_err(|_| anyhow::anyhow!("Expected at most one Host header"))?;

    let host = header
        .to_str()
        .context("Failed to convert Host to string")?;

    Ok(host.to_owned())
}

/// Check if the response is using chunked encoding.
async fn is_transfer_chunked_encoding(headers: &http::HeaderMap) -> Result<bool> {
    let header = headers
        .get_all("Transfer-Encoding")
        .iter()
        .at_most_one()
        .map_err(|_| anyhow::anyhow!("Expected at most one Transfer-Encoding header"))?;

    if let Some(value) = header {
        return Ok(value.as_bytes() == b"chunked");
    }

    Ok(false)
}

/// Check if the response is using chunked encoding.
fn has_expect_100_continue(headers: &http::HeaderMap) -> Result<bool> {
    let expect = headers
        .get_all("Expect")
        .iter()
        .at_most_one()
        .map_err(|_err| anyhow::anyhow!("Expected at most one Expect header"))?;

    if let Some(expect) = expect {
        return Ok(expect.as_bytes() == b"100-continue");
    }

    Ok(false)
}

/// Crude way to build an HTTP/1.1 request payload.
fn build_request_payload(method: http::Method, path: &str, headers: &http::HeaderMap) -> Vec<u8> {
    let mut payload = Vec::<u8>::with_capacity(UPSTREAM_REQUEST_SIZE);
    payload.extend(method.as_str().as_bytes());
    payload.extend(b" ");
    payload.extend(path.as_bytes());
    payload.extend(b" HTTP/1.1\r\n");

    for (name, value) in headers {
        payload.extend(name.as_str().as_bytes());
        payload.extend(b": ");
        payload.extend(value.as_bytes());
        payload.extend(b"\r\n");
    }
    payload.extend(b"\r\n");
    payload
}

fn extract_content_length(headers: &http::HeaderMap) -> Result<Option<usize>> {
    let Some(header) = headers
        .get_all("Content-Length")
        .iter()
        .at_most_one()
        .map_err(|_| anyhow::anyhow!("Expected at most one Content-Length header"))?
    else {
        return Ok(None);
    };

    let content_length_str = header
        .to_str()
        .context("Failed to convert Content-Length to string")?;

    let content_length = content_length_str
        .parse::<usize>()
        .context("Failed to parse Content-Length")?;

    Ok(Some(content_length))
}
