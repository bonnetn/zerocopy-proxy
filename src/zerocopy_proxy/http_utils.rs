use std::str::FromStr;

use anyhow::{Context as _, Result};
use bytes::BytesMut;
use httparse::Status;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tracing::trace;


const HTTP_BUFFER_INITIAL_SIZE: usize = 1024 * 16;

const HEADER_MAX_COUNT: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct Request {
    pub(crate) method: Option<http::Method>,
    pub(crate) path: Option<String>,
    pub(crate) version: Option<u8>,
    pub(crate) headers: http::HeaderMap,
}

pub(crate) async fn receive_request_headers<Stream: AsyncRead + Unpin>(
    stream: &mut Stream,
) -> Result<(Request, BytesMut, BytesMut)> {
    let mut buffer = BytesMut::with_capacity(HTTP_BUFFER_INITIAL_SIZE);

    loop {
        let bytes_read = stream.read_buf(&mut buffer).await?;
        trace!(
            bytes_read,
            buffer_new_size = buffer.len(),
            "Read bytes for request headers"
        );

        if bytes_read == 0 {
            return Err(anyhow::anyhow!("Expected request headers, got EOF"));
        }

        let mut headers = [httparse::EMPTY_HEADER; HEADER_MAX_COUNT];
        let mut request = httparse::Request::new(&mut headers);
        let status = request.parse(&buffer).context("Failed to parse request")?;

        match status {
            Status::Complete(idx) => {
                let request = map_request(request);
                let headers_bytes = buffer.split_to(idx);

                return Ok((request?, headers_bytes, buffer));
            }
            Status::Partial => {
                trace!("The full request headers were not fully buffered, retrying")
            }
        }
    }
}

fn map_request(request: httparse::Request<'_, '_>) -> Result<Request> {
    let method = request
        .method
        .map(http::Method::from_str)
        .transpose()
        .context("Failed to parse method")?;

    let path = request.path.map(String::from);
    let version = request.version;

    let headers = map_headers(&request.headers)?;

    Ok(Request {
        method,
        path,
        version,
        headers,
    })
}

fn map_headers(headers: &[httparse::Header<'_>]) -> Result<http::HeaderMap> {
    let mut result = http::HeaderMap::with_capacity(headers.len());

    for h in headers {
        let name = http::HeaderName::from_str(h.name).context("Failed to parse header name")?;
        let value =
            http::HeaderValue::from_bytes(h.value).context("Failed to parse header value")?;
        let _result = result.insert(name, value);
    }

    Ok(result)
}

#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub(crate) code: Option<u16>,
    pub(crate) headers: http::HeaderMap,
}

pub(crate) async fn receive_response_headers<Stream: AsyncRead + Unpin>(
    stream: &mut Stream,
) -> Result<(Response, BytesMut, BytesMut)> {
    let mut buffer = BytesMut::with_capacity(HTTP_BUFFER_INITIAL_SIZE);

    loop {
        let bytes_read = stream.read_buf(&mut buffer).await?;
        trace!(
            bytes_read,
            buffer_new_size = buffer.len(),
            "Read bytes for response headers"
        );

        if bytes_read == 0 {
            return Err(anyhow::anyhow!("Expected response headers, got EOF"));
        }

        let mut headers = [httparse::EMPTY_HEADER; HEADER_MAX_COUNT];
        let mut response = httparse::Response::new(&mut headers);
        let status = response
            .parse(&buffer)
            .context("Failed to parse response")?;

        match status {
            Status::Complete(idx) => {
                let response = map_response(response);
                let headers_bytes = buffer.split_to(idx);
                return Ok((response?, headers_bytes, buffer));
            }
            Status::Partial => {
                trace!("The full response headers were not fully buffered, retrying")
            }
        }
    }
}

fn map_response(response: httparse::Response<'_, '_>) -> Result<Response> {
    let code = response.code;
    let headers = map_headers(&response.headers)?;
    Ok(Response { code, headers })
}
