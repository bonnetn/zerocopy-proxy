use std::io::IoSliceMut;
use std::os::fd::{AsFd, AsRawFd};

use anyhow::{Context, Result, bail};
use itertools::Itertools as _;
use nix::cmsg_space;
use nix::errno::Errno;
use nix::fcntl::{SpliceFFlags, splice};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType, recvmsg};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::net::unix::pipe::{Receiver, Sender};
use tokio::select;
use tracing::{debug, trace};
pub(crate) struct Pipes {
    pub(crate) tx: Sender,
    pub(crate) rx: Receiver,
    pub(crate) pipe_size: usize,
}

pub(crate) async fn transfer(
    pipes: &mut Pipes,
    source: &TcpStream,
    destination: &TcpStream,
    bytes_to_transfer: usize,
    source_is_ktls: bool,
) -> Result<()> {
    if bytes_to_transfer == 0 {
        return Ok(());
    }

    let tx = &pipes.tx;
    let rx = &mut pipes.rx;
    let pipe_size = pipes.pipe_size;

    do_transfer(
        source,
        tx,
        rx,
        destination,
        bytes_to_transfer,
        pipe_size,
        source_is_ktls,
    )
    .await?;

    Ok(())
}

async fn do_transfer(
    source: &TcpStream,
    tx: &Sender,
    rx: &mut Receiver,
    destination: &TcpStream,
    bytes_to_transfer: usize,
    pipe_size: usize,
    source_is_ktls: bool,
) -> Result<()> {
    let mut bytes_in_source = bytes_to_transfer;
    let mut bytes_in_pipe = 0_usize;
    let mut bytes_in_destination = 0_usize;

    let mut source_closed = false;
    let mut destination_closed = false;

    loop {
        let will_transfer_more = bytes_in_source > 0 || bytes_in_pipe > 0;
        trace!(
            bytes_in_source,
            bytes_in_pipe,
            bytes_in_destination,
            source_closed,
            destination_closed,
            will_transfer_more
        );

        select! {
            result = splice_from_pipe_to_stream(rx, destination, bytes_in_pipe, will_transfer_more), if !destination_closed && bytes_in_pipe > 0 => {
                match result {
                    Ok((bytes_spliced, closed)) => {
                        bytes_in_pipe = bytes_in_pipe.checked_sub(bytes_spliced).context("bytes_in_pipe - bytes_spliced")?;
                        bytes_in_destination = bytes_in_destination.checked_add(bytes_spliced).context("downstream_bytes + bytes_spliced")?;

                        if closed {
                            destination_closed = true;
                            debug!("Unix stream closed");
                        } else {
                            trace!(bytes_spliced, "Successfully sent a chunk of data to the destination");
                        }
                    }
                    Err(e) => {
                        let Some(err) = e.downcast_ref::<std::io::Error>() else {
                            return Err(e);
                        };

                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            trace!("would block, continuing");
                            continue;
                        }
                        // TODO: Handle EPIPE

                        return Err(anyhow::anyhow!("Failed to splice to unix: {:?}", err));
                    }
                }
            }
            result = splice_from_stream_to_pipe(source, tx, bytes_to_splice_in_pipe(bytes_in_pipe, pipe_size, bytes_in_source), will_transfer_more), if !source_closed && bytes_to_splice_in_pipe(bytes_in_pipe, pipe_size, bytes_in_source) > 0 => {
                match result {
                    Ok((bytes_spliced, closed)) => {
                        bytes_in_source = bytes_in_source.checked_sub(bytes_spliced).context("bytes_in_upstream - bytes_spliced")?;
                        bytes_in_pipe = bytes_in_pipe.checked_add(bytes_spliced).context("bytes_in_pipe + bytes_spliced")?;

                        if closed {
                            source_closed = true;
                            debug!("TCP stream closed");
                        } else {
                            trace!(bytes_spliced, "Successfully received a chunk of data from the source");
                        }
                    }
                    Err(e) => {
                        let Some(err) = e.downcast_ref::<std::io::Error>() else {
                            return Err(e);
                        };

                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            trace!("would block, continuing");
                            continue;
                        }

                        if err.kind() == std::io::ErrorKind::InvalidInput && source_is_ktls {
                            debug!("Got INVAL, probably because we got a control message");

                            let tls_record_type = receive_control_message(source)
                                .await
                                .context("Failed to receive control message")?;
                            debug!(?tls_record_type, "TLS record type");

                            continue;
                        }

                        return Err(anyhow::anyhow!("Failed to splice to pipe: {:?}", err));
                    }
                }
            }
            else => {
                debug!("No more bytes to splice, breaking");
                break;
            }
        }
    }

    assert_eq!(bytes_in_pipe, 0, "no bytes should be remaining in the pipe");
    assert_eq!(
        bytes_in_source, 0,
        "no bytes should be remaining in the upstream"
    );
    assert_eq!(
        bytes_in_destination, bytes_to_transfer,
        "all bytes should have been transferred"
    );

    Ok(())
}

#[tracing::instrument(skip_all)]
async fn splice_from_stream_to_pipe(
    stream: &TcpStream,
    tx: &Sender,
    total_bytes_to_splice: usize,
    will_be_more_data: bool,
) -> Result<(usize, bool)> {
    assert!(
        total_bytes_to_splice > 0,
        "total_bytes_to_splice must be greater than 0"
    );
    trace!(total_bytes_to_splice, "Splice stream -> pipe");

    stream
        .readable()
        .await
        .context("Failed to wait for TCP stream readable")?;

    let mut flags = SpliceFFlags::SPLICE_F_NONBLOCK;
    if will_be_more_data {
        flags = flags | SpliceFFlags::SPLICE_F_MORE;
    }

    flags = flags | SpliceFFlags::SPLICE_F_MOVE; // NOTE: This a no-op...

    let mut total = 0_usize;
    let result = stream.try_io(Interest::READABLE, || {
        loop {
            let bytes_to_splice = total_bytes_to_splice
                .checked_sub(total)
                .expect("no overflow");
            if bytes_to_splice == 0 {
                trace!("No bytes to splice from TCP to pipe, stopping splicing");
                return Ok(false);
            }

            let result = splice(
                stream.as_fd(),
                None,
                tx.as_fd(),
                None,
                bytes_to_splice,
                flags,
            );

            match result {
                Ok(0) => return Ok(true),
                Ok(bytes_spliced) => {
                    total = total.checked_add(bytes_spliced).expect("no overflow");
                }
                Err(Errno::EAGAIN) => {
                    trace!("Would block, input stream readiness flag will be cleared");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        Errno::EAGAIN,
                    ));
                }
                Err(Errno::EINVAL) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        Errno::EINVAL,
                    ));
                }
                Err(e) => {
                    todo!("Unimplemented error: {:?}", e);
                }
            }
        }
    });
    match result {
        Ok(closed) => {
            return Ok((total, closed));
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            return Ok((total, false));
        }
        Err(e) => {
            return Err(anyhow::anyhow!("Failed to splice to Unix: {:?}", e));
        }
    }
}

#[tracing::instrument(skip_all)]
async fn splice_from_pipe_to_stream(
    rx: &Receiver,
    stream: &TcpStream,
    total_bytes_to_splice: usize,
    will_be_more_data: bool,
) -> Result<(usize, bool)> {
    assert!(
        total_bytes_to_splice > 0,
        "total_bytes_to_splice must be greater than 0"
    );

    trace!(total_bytes_to_splice, "Splice pipe -> stream");

    stream
        .writable()
        .await
        .context("Failed to wait for Unix stream writable")?;

    let mut flags = SpliceFFlags::SPLICE_F_NONBLOCK;
    if will_be_more_data {
        flags = flags | SpliceFFlags::SPLICE_F_MORE;
    }

    flags = flags | SpliceFFlags::SPLICE_F_MOVE; // NOTE: This a no-op...

    let mut total = 0_usize;
    let result = stream.try_io(Interest::WRITABLE, || {
        loop {
            let bytes_to_splice = total_bytes_to_splice
                .checked_sub(total)
                .expect("no overflow");
            if bytes_to_splice == 0 {
                trace!("No bytes to splice from pipe to stream, stopping splicing");
                return Ok(false);
            }

            let result = splice(
                rx.as_fd(),
                None,
                stream.as_fd(),
                None,
                bytes_to_splice,
                flags,
            );

            match result {
                Ok(0) => return Ok(true),
                Ok(bytes_spliced) => {
                    total = total.checked_add(bytes_spliced).expect("no overflow");
                }
                Err(Errno::EAGAIN) => {
                    trace!("Would block, output stream readiness flag will be cleared");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        Errno::EAGAIN,
                    ));
                }
                Err(Errno::EINVAL) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        Errno::EINVAL,
                    ));
                }
                Err(Errno::EPIPE) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        Errno::EINVAL,
                    ));
                }
                Err(Errno::ECONNRESET) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        Errno::ECONNRESET,
                    ));
                }
                Err(e) => {
                    panic!("Unimplemented error: {:?}", e);
                }
            }
        }
    });
    match result {
        Ok(closed) => {
            return Ok((total, closed));
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            return Ok((total, false));
        }
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            bail!("Downstream connection is closed");
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            bail!("Downstream connection is reset");
        }
        Err(e) => {
            bail!("Failed to splice to Unix: {:?}", e);
        }
    }
}

fn bytes_to_splice_in_pipe(
    bytes_in_pipe: usize,
    pipe_size: usize,
    available_bytes: usize,
) -> usize {
    let space_left_in_pipe = pipe_size.checked_sub(bytes_in_pipe).expect("no overflow");
    let bytes_to_splice = available_bytes.min(space_left_in_pipe);
    bytes_to_splice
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

        if let Err(ref e) = result {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                debug!("Would block, continuing");
                continue;
            }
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
