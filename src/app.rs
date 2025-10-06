use anyhow::{Context, Result};
use bytes::BytesMut;
use httparse::Status;
use itertools::Itertools;
use ktls::CorkStream;
use nix::cmsg_space;
use nix::errno::Errno;
use nix::fcntl::{SpliceFFlags, splice};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType, recvmsg};
use std::io::IoSliceMut;
use std::os::fd::{AsFd as _, AsRawFd};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::unix::SocketAddr;
use tokio::net::unix::pipe::{Receiver, Sender, pipe};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::select;
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use tracing::{debug, error, info};

/// /proc/sys/fs/pipe-max-size
const PIPE_SIZE: usize = 1048576;
const TCP_PORT: u16 = 443;
const DOWNSTREAM_REQUEST_HEADER_BUFFER_SIZE: usize = 1024;
const DOWNSTREAM_REQUEST_HEADER_MAX_COUNT: usize = 32;

const UPSTREAM_REQUEST_SIZE: usize = 1024;
const UPSTREAM_RESPONSE_BUFFER_SIZE: usize = 16 * 1024;
const UPSTREAM_RESPONSE_HEADER_MAX_COUNT: usize = 32;

#[derive(Clone)]
pub struct App {
    tls_connector: Arc<TlsConnector>,
    use_splice: bool,
}

impl App {
    pub fn new(tls_connector: TlsConnector, use_splice: bool) -> Self {
        Self {
            tls_connector: Arc::new(tls_connector),
            use_splice,
        }
    }

    pub async fn accept_connections(&self, socket_path: &str) -> Result<()> {
        debug!("Binding to socket");
        let listener = UnixListener::bind(socket_path)?;

        info!(socket_path, "Listening for connections");
        loop {
            let (stream, peer) = listener.accept().await?;
            let peer_desc = peer
                .as_pathname()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "(unnamed)".into());

            info!(?peer_desc, "Accepted connection");
            let app = self.clone();
            tokio::spawn(async move {
                app.handle_connection(stream, peer).await;
            });
        }
    }

    #[tracing::instrument(skip_all)]
    async fn handle_connection(&self, mut unix_stream: UnixStream, peer: SocketAddr) {
        info!(?peer, "Handling connection");
        match self
            .handle_connection_fallible(&mut unix_stream, &peer)
            .await
        {
            Ok(_) => {
                debug!(?peer, "Connection handled successfully");
            }
            Err(e) => {
                error!(?peer, ?e, "Failed to handle connection");
            }
        }
    }

    async fn handle_connection_fallible(
        &self,
        unix_stream: &mut UnixStream,
        _peer: &SocketAddr,
    ) -> Result<()> {
        let mut downstream_request_buffer =
            BytesMut::with_capacity(DOWNSTREAM_REQUEST_HEADER_BUFFER_SIZE);
        let mut downstream_request_headers =
            [httparse::EMPTY_HEADER; DOWNSTREAM_REQUEST_HEADER_MAX_COUNT];

        let (downstream_request, idx) = loop {
            let bytes_read = unix_stream.read_buf(&mut downstream_request_buffer).await?;
            debug!(
                bytes_read,
                request_buffer_len = downstream_request_buffer.len(),
                "Read bytes from the socket"
            );

            let mut request = httparse::Request::new(&mut downstream_request_headers);
            let status = request
                .parse(&downstream_request_buffer)
                .context("Failed to parse request")?;

            let idx = match status {
                Status::Partial => {
                    debug!("Buffer does not contain the full request, continuing");
                    downstream_request_headers =
                        [httparse::EMPTY_HEADER; DOWNSTREAM_REQUEST_HEADER_MAX_COUNT];
                    continue;
                }
                Status::Complete(idx) => idx,
            };

            break (request, idx);
        };

        assert!(
            matches!(downstream_request.version, Some(1)),
            "Expected HTTP/1.1"
        );

        let downstream_request_start_of_body = &downstream_request_buffer[idx..];

        let upstream_host = downstream_request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Host"))
            .exactly_one()
            .map_err(|_| anyhow::anyhow!("Expected exactly one Host header"))?
            .value;

        let upstream_host = String::from_utf8_lossy(upstream_host).to_string();

        let tcp_stream = TcpStream::connect((upstream_host.clone(), TCP_PORT))
            .await
            .context("Failed to connect to host")?;
        info!(?upstream_host, "Connected to host");

        let cork_stream = CorkStream::new(tcp_stream);
        info!("Created CorkStream");

        let server_name = ServerName::try_from(upstream_host.clone())
            .context("Failed to convert hostname to ServerName")?;

        let tls_stream = self
            .tls_connector
            .connect(server_name, cork_stream)
            .await
            .unwrap();
        info!("Connected to TLS");

        let mut configured_tls_stream = ktls::config_ktls_client(tls_stream)
            .await
            .context("Failed to configure KTLS client")?;
        info!("Configured KTLS client");

        let method = downstream_request.method.context("Expected method")?;
        let path = downstream_request.path.context("Expected path")?;
        let payload = build_request_payload(
            method,
            path,
            upstream_host.as_str(),
            &downstream_request.headers,
        );
        info!(payload = ?std::str::from_utf8(&payload), "Request built");

        configured_tls_stream
            .write_all(&payload)
            .await
            .context("Failed to write request")?;
        configured_tls_stream
            .write_all(downstream_request_start_of_body)
            .await
            .context("Failed to write request body")?;
        info!("Request sent");

        let mut upstream_response_buffer = BytesMut::with_capacity(UPSTREAM_RESPONSE_BUFFER_SIZE);
        let mut upstream_response_headers =
            [httparse::EMPTY_HEADER; UPSTREAM_RESPONSE_HEADER_MAX_COUNT];

        let (upstream_response, idx) = loop {
            configured_tls_stream
                .read_buf(&mut upstream_response_buffer)
                .await?;

            let mut upstream_response = httparse::Response::new(&mut upstream_response_headers);
            let status = upstream_response
                .parse(&upstream_response_buffer)
                .context("Failed to parse request")?;

            let idx = match status {
                Status::Partial => {
                    info!("Partial, continuing");
                    upstream_response_headers =
                        [httparse::EMPTY_HEADER; UPSTREAM_RESPONSE_HEADER_MAX_COUNT];
                    continue;
                }
                Status::Complete(idx) => idx,
            };

            break (upstream_response, idx);
        };
        info!(?upstream_response, idx, "Parsed response");

        let upstream_response_start_of_body = &upstream_response_buffer[idx..];
        info!(
            "As part of buffering the headers, we also got {} bytes of the response body",
            upstream_response_start_of_body.len()
        );

        let content_length = upstream_response
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Content-Length"))
            .exactly_one()
            .map_err(|_| anyhow::anyhow!("Expected exactly one Content-Length header"))?
            .value;

        let content_length = String::from_utf8_lossy(content_length).to_string();

        let content_length = content_length
            .parse::<usize>()
            .context("Failed to parse Content-Length")?;

        info!(content_length, "Content-Length");

        unix_stream
            .write_all(&upstream_response_buffer)
            .await
            .context("Failed to write the start of the response body")?;
        info!("Start of response body sent");

        let bytes_to_transfer = content_length
            .checked_sub(upstream_response_start_of_body.len())
            .context("content_length - upstream_response_start_of_body.len")?;

        if bytes_to_transfer > 0 {
            if self.use_splice {
                debug!("Creating pipe");
                let (tx, mut rx) = pipe().context("Failed to create pipe")?;
                info!("Pipes created");

                debug!("Draining data");
                let (drained_data, tcp_stream) = configured_tls_stream.into_raw();
                info!(?drained_data, ?tcp_stream, "Drained data");

                transfer(&tcp_stream, &tx, &mut rx, &unix_stream, bytes_to_transfer).await?;
            } else {
                let mut bytes_left = bytes_to_transfer;
                let mut buffer = BytesMut::with_capacity(16 * 1024);
                while bytes_left > 0 {
                    let bytes_read = configured_tls_stream.read_buf(&mut buffer).await?;
                    unix_stream.write_all(&buffer).await?;
                    bytes_left = bytes_left
                        .checked_sub(bytes_read)
                        .context("bytes_left - bytes_read")?;
                }
            }
        }

        Ok(())
    }
}

async fn transfer(
    tcp_stream: &TcpStream,
    tx: &Sender,
    rx: &mut Receiver,
    unix_stream: &UnixStream,
    bytes_to_transfer: usize,
) -> Result<()> {
    let mut bytes_in_upstream = bytes_to_transfer;
    let mut bytes_in_pipe = 0_usize;
    let mut bytes_in_downstream = 0_usize;

    let mut tcp_closed = false;
    let mut unix_closed = false;

    loop {
        let will_be_more_data = bytes_in_upstream > 0 || bytes_in_pipe > 0;
        select! {
            result = splice_from_tcp_to_pipe(tcp_stream, tx, bytes_in_upstream, bytes_in_pipe, will_be_more_data), if !tcp_closed && bytes_in_upstream > 0 => {
                match result {
                    Ok(bytes_spliced) => {
                        bytes_in_upstream = bytes_in_upstream.checked_sub(bytes_spliced).context("upstream_bytes - bytes_spliced")?;
                        bytes_in_pipe = bytes_in_pipe.checked_add(bytes_spliced).context("bytes_in_pipe + bytes_spliced")?;

                        if bytes_spliced == 0 {
                            tcp_closed = true;
                            debug!("TCP stream closed");
                        } else {
                            debug!(bytes_spliced, "Successfully received a chunk of data from the TCP stream");
                        }
                    }
                    Err(e) => {
                        let Some(err) = e.downcast_ref::<std::io::Error>() else {
                            return Err(e);
                        };

                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            debug!("would block, continuing");
                            continue;
                        }

                        if err.kind() == std::io::ErrorKind::InvalidInput {
                            debug!("Got INVAL, probably because we got a control message");

                            let tls_record_type = receive_control_message(&tcp_stream)
                                .await
                                .context("Failed to receive control message")?;
                            debug!(?tls_record_type, "TLS record type");

                            continue;
                        }

                        return Err(anyhow::anyhow!("Failed to splice to pipe: {:?}", err));
                    }
                }
            }
            result = splice_from_pipe_to_unix(rx, unix_stream, bytes_in_pipe, will_be_more_data), if !unix_closed && bytes_in_pipe > 0 => {
                match result {
                    Ok(bytes_spliced) => {
                        bytes_in_pipe = bytes_in_pipe.checked_sub(bytes_spliced).context("bytes_in_pipe - bytes_spliced")?;
                        bytes_in_downstream = bytes_in_downstream.checked_add(bytes_spliced).context("downstream_bytes + bytes_spliced")?;

                        if bytes_spliced == 0 {
                            unix_closed = true;
                            debug!("Unix stream closed");
                        } else {
                            debug!(bytes_spliced, "Successfully sent a chunk of data to the Unix stream");
                        }
                    }
                    Err(e) => {
                        let Some(err) = e.downcast_ref::<std::io::Error>() else {
                            return Err(e);
                        };

                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            debug!("would block, continuing");
                            continue;
                        }
                        // TODO: Handle EPIPE

                        return Err(anyhow::anyhow!("Failed to splice to unix: {:?}", err));
                    }
                }
            }
            else => {
                info!("No more bytes to splice, breaking");
                break;
            }
        }
    }

    assert_eq!(bytes_in_pipe, 0, "no bytes should be remaining in the pipe");
    assert_eq!(
        bytes_in_upstream, 0,
        "no bytes should be remaining in the upstream"
    );
    assert_eq!(
        bytes_in_downstream, bytes_to_transfer,
        "all bytes should have been transferred"
    );

    Ok(())
}

#[tracing::instrument(skip_all)]
async fn splice_from_tcp_to_pipe(
    tcp_stream: &TcpStream,
    tx: &Sender,
    upstream_bytes: usize,
    bytes_in_pipe: usize,
    will_be_more_data: bool,
) -> Result<usize> {
    let space_left_in_pipe = PIPE_SIZE - bytes_in_pipe;
    let splice_size = upstream_bytes.min(space_left_in_pipe);

    if splice_size == 0 {
        debug!("No bytes to splice from TCP to pipe, hanging");
        return std::future::pending::<Result<usize>>().await;
    }

    tx.writable()
        .await
        .context("Failed to wait for pipe writable")?;

    tcp_stream
        .readable()
        .await
        .context("Failed to wait for TCP stream readable")?;

    let mut flags = SpliceFFlags::SPLICE_F_NONBLOCK;
    if will_be_more_data {
        flags = flags | SpliceFFlags::SPLICE_F_MORE;
    }

    let result = tcp_stream.try_io(Interest::READABLE, || {
        let err = match splice(
            tcp_stream.as_fd(),
            None,
            tx.as_fd(),
            None,
            splice_size,
            flags,
        ) {
            Ok(bytes_spliced) => return Ok(bytes_spliced),
            Err(e) => e,
        };

        if err == Errno::EINVAL {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, err));
        }

        if err == Errno::EAGAIN {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, err));
        }

        panic!(
            "Error handling for following error is not implemented: {:?}",
            err
        );
    })?;

    Ok(result)
}

#[tracing::instrument(skip_all)]
async fn splice_from_pipe_to_unix(
    rx: &Receiver,
    unix_stream: &UnixStream,
    bytes_in_pipe: usize,
    will_be_more_data: bool,
) -> Result<usize> {
    let splice_size = bytes_in_pipe;

    if splice_size == 0 {
        debug!("No bytes to splice from pipe to Unix, hanging");
        return std::future::pending::<Result<usize>>().await;
    }

    rx.readable()
        .await
        .context("Failed to wait for pipe readable")?;

    unix_stream
        .writable()
        .await
        .context("Failed to wait for Unix stream writable")?;

    let mut flags = SpliceFFlags::SPLICE_F_NONBLOCK;
    if will_be_more_data {
        flags = flags | SpliceFFlags::SPLICE_F_MORE;
    }

    let result = unix_stream.try_io(Interest::WRITABLE, || {
        let err = match splice(
            rx.as_fd(),
            None,
            unix_stream.as_fd(),
            None,
            splice_size,
            flags,
        ) {
            Ok(bytes_spliced) => return Ok(bytes_spliced),
            Err(e) => e,
        };

        if err == Errno::EAGAIN {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, err));
        }

        panic!(
            "Error handling for following error is not implemented: {:?}",
            err
        );
    })?;

    Ok(result)
}

#[tracing::instrument(skip_all)]
async fn receive_control_message(tcp_stream: &TcpStream) -> Result<TlsGetRecordType> {
    debug!("Receiving control message");

    let mut buffer = [0; 16 * 1024];
    let io_slice_mut = IoSliceMut::new(&mut buffer);
    let mut iov = [io_slice_mut];
    let mut cmsg_buffer = cmsg_space!(TlsGetRecordType);
    let flags = MsgFlags::empty();

    loop {
        tcp_stream
            .readable()
            .await
            .context("Failed to wait for TCP stream readable")?;

        debug!("Receiving control message");
        let result = tcp_stream.try_io(Interest::READABLE, || {
            let err = match recvmsg::<SockaddrIn>(
                tcp_stream.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buffer),
                flags,
            ) {
                Ok(result) => return Ok(result),
                Err(e) => e,
            };

            if err == Errno::EAGAIN {
                return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, err));
            }

            panic!(
                "Error handling for following error is not implemented: {:?}",
                err
            );
        });

        if let Err(ref e) = result
            && e.kind() == std::io::ErrorKind::WouldBlock
        {
            debug!("Would block, continuing");
            continue;
        }

        let msg = result.context("Failed to recvmsg")?;
        let cmsgs = msg.cmsgs().context("Failed to get cmsgs")?;
        let Ok(cmsg) = cmsgs.exactly_one() else {
            return Err(anyhow::anyhow!("Expected exactly one cmsg"));
        };

        /*
                if (cmsg->cmsg_level == SOL_TLS &&
            cmsg->cmsg_type == TLS_GET_RECORD_TYPE) {
            int record_type = *((unsigned char *)CMSG_DATA(cmsg));
            // Do something with record_type, and control message data in
            // buffer.
            //
            // Note that record_type may be == to application data (23).
        } else {
            // Buffer contains application data.
         */
        debug!(?cmsg, "Control message received");

        let record_type = match cmsg {
            ControlMessageOwned::TlsGetRecordType(record_type) => record_type,
            _ => {
                return Err(anyhow::anyhow!("Expected TlsGetRecordType, got {:?}", cmsg));
            }
        };

        debug!(?record_type, "Record type");

        return Ok(record_type);
    }
}

/// Crude way to build an HTTP/1.1 request payload.
fn build_request_payload(
    method: &str,
    path: &str,
    host: &str,
    headers: &[httparse::Header],
) -> Vec<u8> {
    let mut payload = Vec::<u8>::with_capacity(UPSTREAM_REQUEST_SIZE);
    payload.extend(method.as_bytes());
    payload.extend(b" ");
    payload.extend(path.as_bytes());
    payload.extend(b" HTTP/1.1\r\n");

    for header in headers {
        payload.extend(header.name.as_bytes());
        payload.extend(b": ");
        payload.extend(header.value);
        payload.extend(b"\r\n");
    }
    payload.extend(b"\r\n");
    payload
}
