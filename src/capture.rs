//! Prover side: fetches a page over MPC-TLS with a notary and returns the proof

use std::{fmt, future::IntoFuture};

use anyhow::{Context, Result, anyhow};
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Uri, body::Bytes};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use tls_core::msgs::enums::AlertDescription;
use tlsn::{
    Session,
    attestation::{
        Attestation, CryptoProvider,
        request::{Request as AttestationRequest, RequestConfig},
        signing::SignatureAlgId,
    },
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig,
    },
    connection::{HandshakeData, ServerName, TlsVersion},
    prover::ProverOutput,
    transcript::TranscriptCommitConfig,
    webpki::RootCertStore,
};

use crate::{
    Limits,
    proof::{Capture, Proof},
    timestamp::{self, TsaRoots},
    wire,
};

const USER_AGENT: &str = concat!("oathcap/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error("not a valid URL")]
    Malformed,
    #[error("only https URLs can be captured")]
    NotHttps,
    #[error("the URL needs a DNS host name, IP addresses are not supported")]
    NoHostName,
}

/// An https URL split into what the TLS session and request need
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
    path: String,
}

impl Target {
    pub fn parse(url: &str) -> Result<Self, TargetError> {
        let uri: Uri = url.parse().map_err(|_| TargetError::Malformed)?;
        if uri.scheme_str() != Some("https") {
            return Err(TargetError::NotHttps);
        }
        let host = uri.host().ok_or(TargetError::Malformed)?;
        if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
            return Err(TargetError::NoHostName);
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port: uri.port_u16().unwrap_or(443),
            path: uri
                .path_and_query()
                .map_or_else(|| "/".to_owned(), ToString::to_string),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}{}", self.host_header(), self.path)
    }
}

/// Captures the target through the notary. Both sockets come connected.
pub async fn capture<N, S>(
    notary: N,
    server: S,
    target: &Target,
    roots: RootCertStore,
    limits: Limits,
    version: TlsVersion,
) -> Result<Proof>
where
    N: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    let session = Session::new(notary.compat());
    let (driver, mut handle) = session.split();
    let driver = tokio::spawn(driver);

    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(limits.max_sent)
                .max_recv_data(limits.max_recv)
                .tls_version(version)
                .build()?,
        )
        .await
        .context("notary refused the session")?;

    let server_name = ServerName::Dns(target.host.as_str().try_into()?);
    let (tls, prover) = prover.connect(
        TlsClientConfig::builder()
            .server_name(server_name.clone())
            .root_store(roots)
            .build()?,
        server.compat(),
    )?;
    let prover = tokio::spawn(prover.into_future());
    let fetched = fetch(TokioIo::new(tls.compat()), target).await;
    // a failed TLS session surfaces in http as a bare disconnect, so the
    // session's own error goes first
    let mut prover = prover.await?.map_err(|e| {
        anyhow!(e).context(format!(
            "TLS session failed. oathcap needs AES-128-GCM and a response under {} bytes",
            limits.max_recv
        ))
    })?;
    fetched?;

    let (sent_len, recv_len) = (
        prover.transcript().sent().len(),
        prover.transcript().received().len(),
    );
    let mut commit = TranscriptCommitConfig::builder(prover.transcript());
    // one commitment per direction: about 25% faster than one per http field,
    // at the cost of redacting only whole directions later
    commit.commit_sent(&(0..sent_len))?;
    commit.commit_recv(&(0..recv_len))?;
    let mut request_config = RequestConfig::builder();
    request_config
        .signature_alg(SignatureAlgId::SECP256R1)
        .transcript_commit(commit.build()?);
    let request_config = request_config.build()?;

    let mut prove = ProveConfig::builder(prover.transcript());
    if let Some(commit) = request_config.transcript_commit() {
        prove.transcript_commit(commit.clone());
    }
    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&prove.build()?).await?;

    let transcript = prover.transcript().clone();
    let tls = prover.tls_transcript().clone();
    prover.close().await?;

    let mut request = AttestationRequest::builder(&request_config);
    request
        .server_name(server_name)
        .handshake_data(HandshakeData {
            certs: tls
                .server_cert_chain()
                .context("server sent no certificate chain")?
                .to_vec(),
            sig: tls
                .server_signature()
                .context("server sent no handshake signature")?
                .clone(),
            binding: tls.certificate_binding().clone(),
        })
        .transcript(transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let provider = CryptoProvider::default();
    let (request, secrets) = request.build(&provider)?;

    handle.close();
    let mut socket = driver.await??;
    wire::send(&mut socket, &bincode::serialize(&request)?).await?;
    let attestation = wire::recv(&mut socket)
        .await
        .context("notary sent no attestation, its log says why")?;
    let attestation: Attestation =
        bincode::deserialize(&attestation).context("malformed attestation from notary")?;
    request
        .validate(&attestation, &provider)
        .context("notary's attestation doesn't match this session")?;

    let mut reveal = secrets.transcript_proof_builder();
    reveal.reveal_sent(&(0..sent_len))?;
    reveal.reveal_recv(&(0..recv_len))?;
    let mut presentation = attestation.presentation_builder(&provider);
    presentation
        .identity_proof(secrets.identity_proof())
        .transcript_proof(reveal.build()?);
    Ok(Proof::new(presentation.build()?))
}

/// Runs `attempt` over TLS 1.2, then over 1.3 if the server refused 1.2.
/// 1.2 goes first because it's 15 to 20% faster to capture.
pub async fn either_version<F, Fut>(mut attempt: F) -> Result<Proof>
where
    F: FnMut(TlsVersion) -> Fut,
    Fut: Future<Output = Result<Proof>>,
{
    match attempt(TlsVersion::V1_2).await {
        Err(e) if refused_version(&e) => attempt(TlsVersion::V1_3).await,
        result => result,
    }
}

/// Whether the server turned the session down for its TLS version. The
/// session has to pick one before it starts, so this is how a mismatch shows.
fn refused_version(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        matches!(
            e.downcast_ref(),
            Some(mpc_tls::client::Error::AlertReceived(
                AlertDescription::ProtocolVersion
            ))
        )
    })
}

/// Captures the target through the notary at `notary`, over TCP and
/// whichever TLS version the site takes
pub async fn capture_tcp(notary: &str, target: &Target, limits: Limits) -> Result<Proof> {
    either_version(|version| capture_tcp_over(notary, target, limits, version))
        .await
        .with_context(|| format!("capture of {target} failed"))
}

async fn capture_tcp_over(
    notary: &str,
    target: &Target,
    limits: Limits,
    version: TlsVersion,
) -> Result<Proof> {
    let notary_socket = TcpStream::connect(notary)
        .await
        .with_context(|| format!("can't reach notary at {notary}"))?;
    notary_socket.set_nodelay(true)?;
    let server_socket = TcpStream::connect((target.host(), target.port()))
        .await
        .with_context(|| format!("can't reach {}", target.host()))?;
    server_socket.set_nodelay(true)?;
    capture(
        notary_socket,
        server_socket,
        target,
        RootCertStore::mozilla(),
        limits,
        version,
    )
    .await
}

/// A notary that couldn't take part in a capture
pub struct Missed {
    pub notary: String,
    pub error: anyhow::Error,
}

/// Captures the target through each notary in turn, with `one` doing a
/// single capture. Fails only if every notary failed.
pub async fn capture_each<F, Fut>(notaries: &[String], mut one: F) -> Result<(Capture, Vec<Missed>)>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Proof>>,
{
    let mut capture: Option<Capture> = None;
    let mut missed = Vec::new();
    for notary in notaries {
        match one(notary.clone()).await {
            Ok(proof) => match capture.as_mut() {
                Some(capture) => capture.add(proof),
                None => capture = Some(proof.into()),
            },
            Err(error) => missed.push(Missed {
                notary: notary.clone(),
                error,
            }),
        }
    }
    match capture {
        Some(capture) => Ok((capture, missed)),
        None => Err(missed
            .into_iter()
            .map(|m| m.error)
            .next()
            .unwrap_or_else(|| anyhow!("no notaries given"))),
    }
}

/// Adds a timestamp from the authority at `tsa` to every proof. Proofs that
/// couldn't be stamped are left as they are and the first failure returned.
pub async fn stamp_each(capture: &mut Capture, tsa: &str, roots: &TsaRoots) -> Result<()> {
    let mut first_error = None;
    for proof in capture.proofs_mut() {
        match timestamp::request(tsa, &proof.digest(), roots).await {
            Ok(token) => proof.set_timestamp(token),
            Err(e) => {
                first_error.get_or_insert(e.context(format!("timestamp from {tsa} failed")));
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Sends the GET and reads the whole response, so the TLS session runs to its end
async fn fetch<T>(io: TokioIo<T>, target: &Target) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
    let connection = tokio::spawn(connection);
    let request = Request::builder()
        .uri(target.path.as_str())
        .header("Host", target.host_header())
        .header("Accept", "text/html,*/*")
        // tlsnotary can't prove compressed bodies
        .header("Accept-Encoding", "identity")
        .header("Connection", "close")
        .header("User-Agent", USER_AGENT)
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await?;
    response.into_body().collect().await?;
    connection.await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_urls() {
        let target = Target::parse("https://WWW.Example.com/a/b?q=1").unwrap();
        assert_eq!(target.host(), "www.example.com");
        assert_eq!(target.port(), 443);
        assert_eq!(target.path, "/a/b?q=1");
        assert_eq!(target.to_string(), "https://www.example.com/a/b?q=1");

        let target = Target::parse("https://example.com:8443").unwrap();
        assert_eq!(target.path, "/");
        assert_eq!(target.host_header(), "example.com:8443");
    }

    #[test]
    fn rejects_what_it_cannot_capture() {
        assert!(matches!(
            Target::parse("http://example.com/"),
            Err(TargetError::NotHttps)
        ));
        assert!(matches!(
            Target::parse("example.com"),
            Err(TargetError::NotHttps)
        ));
        assert!(matches!(
            Target::parse("https://93.184.216.34/"),
            Err(TargetError::NoHostName)
        ));
        assert!(matches!(
            Target::parse("https://[::1]/"),
            Err(TargetError::NoHostName)
        ));
        assert!(matches!(
            Target::parse("https://exa mple.com/"),
            Err(TargetError::Malformed)
        ));
    }
}
