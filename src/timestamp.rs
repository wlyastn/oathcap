//! Getting an RFC 3161 timestamp from an authority over HTTP. Verifying one
//! lives in `oathcap-verify`.

use anyhow::{Context, Result, bail};
use const_oid::ObjectIdentifier;
use der::{
    Any, Decode, Encode,
    asn1::{Int, OctetString},
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Uri, body::Bytes};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion};

use oathcap_verify::timestamp as verify;
pub use oathcap_verify::timestamp::{Stamp, TimestampError, TsaRoots};

/// Free, and signs with a certificate under the DigiCert root bundled in
/// `oathcap-verify`
pub const DEFAULT_TSA: &str = "http://timestamp.digicert.com";

const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

/// Asks the authority at `tsa` to timestamp a SHA-256 digest and returns the
/// token, checked against the request
pub async fn request(tsa: &str, digest: &[u8; 32], roots: &TsaRoots) -> Result<Vec<u8>> {
    let uri: Uri = tsa.parse().with_context(|| format!("bad TSA URL {tsa}"))?;
    if uri.scheme_str() != Some("http") {
        bail!("TSA URL must be http://, tokens are signed so TLS adds nothing");
    }
    let host = uri.host().context("TSA URL has no host")?;
    let port = uri.port_u16().unwrap_or(80);

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("no randomness available: {e}"))?;
    // positive and minimal as a DER integer
    nonce[0] = (nonce[0] & 0x7f) | 0x40;
    let query = TimeStampReq {
        version: TspVersion::V1,
        message_imprint: MessageImprint {
            hash_algorithm: spki::AlgorithmIdentifier {
                oid: SHA256,
                parameters: Some(Any::null()),
            },
            hashed_message: OctetString::new(digest.as_slice())?,
        },
        req_policy: None,
        nonce: Some(Int::new(&nonce)?),
        cert_req: true,
        extensions: None,
    }
    .to_der()?;

    let socket = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("can't reach timestamp authority {host}"))?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    tokio::spawn(connection);
    let request = Request::post(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header("Host", host)
        .header("Content-Type", "application/timestamp-query")
        .header("User-Agent", concat!("oathcap/", env!("CARGO_PKG_VERSION")))
        .body(Full::new(Bytes::from(query)))?;
    let response = sender.send_request(request).await?;
    if !response.status().is_success() {
        bail!("timestamp authority answered HTTP {}", response.status());
    }
    let body = response.into_body().collect().await?.to_bytes();

    let reply = TimeStampResp::from_der(&body).context("malformed timestamp response")?;
    let status = reply.status.status as u8;
    // 0 granted, 1 granted with modifications
    if status > 1 {
        bail!("timestamp authority refused the request, status {status}");
    }
    let token = reply
        .time_stamp_token
        .context("timestamp response has no token")?
        .to_der()?;
    if verify::nonce(&token)?.as_deref() != Some(Int::new(&nonce)?.as_bytes()) {
        bail!("timestamp response doesn't answer this request");
    }
    verify::verify(&token, digest, roots)
        .context("timestamp authority returned a token that doesn't verify")?;
    Ok(token)
}
