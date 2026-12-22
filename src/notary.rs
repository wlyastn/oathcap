//! Notary: joins the prover's TLS session through MPC without seeing the
//! plaintext, then signs an attestation over the prover's commitments

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{info, warn};

use tlsn::{
    Session,
    attestation::{Attestation, AttestationConfig, CryptoProvider, request::Request},
    config::verifier::VerifierConfig,
    connection::{ConnectionInfo, TranscriptLength},
    transcript::{ContentType, Record, RecordBody},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::RootCertStore,
};

use crate::{
    Limits,
    key::{PublicKey, SigningKey},
    wire,
};

pub struct Notary {
    key: SigningKey,
    roots: RootCertStore,
    limits: Limits,
}

impl Notary {
    pub fn new(key: SigningKey, roots: RootCertStore, limits: Limits) -> Self {
        Self { key, roots, limits }
    }

    pub fn public(&self) -> PublicKey {
        self.key.public()
    }

    /// Notarizes every connection on the listener, each on its own task
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (socket, peer) = listener.accept().await?;
            socket.set_nodelay(true)?;
            let notary = Arc::clone(&self);
            tokio::spawn(async move {
                match Box::pin(notary.notarize(socket)).await {
                    Ok(()) => info!(%peer, "attestation issued"),
                    Err(e) => warn!(%peer, "notarization failed: {e:#}"),
                }
            });
        }
    }

    /// Runs one notarization session over the socket
    pub async fn notarize<S>(&self, socket: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    {
        let session = Session::new(socket.compat());
        let (driver, mut handle) = session.split();
        let driver = tokio::spawn(driver);

        let config = VerifierConfig::builder()
            .root_store(self.roots.clone())
            .build()?;
        let verifier = match handle.new_verifier(config)?.commit().await? {
            VerifierCommitStart::Mpc(verifier) => {
                let requested = verifier.config();
                let (sent, recv) = (requested.max_sent_data(), requested.max_recv_data());
                if sent > self.limits.max_sent || recv > self.limits.max_recv {
                    let reason = format!(
                        "requested {sent} sent / {recv} received bytes, limit is {} / {}",
                        self.limits.max_sent, self.limits.max_recv
                    );
                    verifier.reject(Some(&reason)).await?;
                    bail!(reason);
                }
                verifier.accept().await?.run().await?
            }
            VerifierCommitStart::Proxy(verifier) => {
                verifier
                    .reject(Some("this notary only runs MPC-TLS"))
                    .await?;
                bail!("prover asked for proxy mode");
            }
        };
        let (
            VerifierOutput {
                transcript_commitments,
                ..
            },
            verifier,
        ) = Box::pin(verifier.verify()).await?.accept().await?;
        let tls = verifier.tls_transcript().clone();
        verifier.close().await?;

        handle.close();
        let mut socket = driver.await??;

        let request: Request = bincode::deserialize(&wire::recv(&mut socket).await?)
            .context("malformed attestation request")?;

        let mut provider = CryptoProvider::default();
        provider.signer.set_signer(Box::new(self.key.signer()));
        let mut config = AttestationConfig::builder();
        config.supported_signature_algs(Vec::from_iter(provider.signer.supported_algs()));
        let config = config.build()?;

        let mut builder = Attestation::builder(&config).accept_request(request)?;
        builder
            .connection_info(ConnectionInfo {
                time: tls.time(),
                version: tls.version(),
                transcript_length: TranscriptLength {
                    sent: application_bytes(tls.sent())?,
                    received: application_bytes(tls.recv())?,
                },
            })
            .cert_binding(tls.certificate_binding().clone())
            .transcript_commitments(transcript_commitments);
        let attestation = builder.build(&provider)?;

        wire::send(&mut socket, &bincode::serialize(&attestation)?).await?;
        Ok(())
    }
}

/// Plaintext length of the application data. A TLS 1.3 ciphertext also
/// hides the content type and padding, so its record says the real length.
fn application_bytes(records: &[Record]) -> Result<u32> {
    let mut total = 0;
    for record in records
        .iter()
        .filter(|r| r.typ == ContentType::ApplicationData)
    {
        total += match record.body {
            RecordBody::Tls12 { .. } => record.ciphertext.len(),
            RecordBody::Tls13 {
                content_len: Some(len),
            } => len,
            RecordBody::Tls13 { content_len: None } => {
                bail!("TLS 1.3 record {} has no declared length", record.seq)
            }
        };
    }
    Ok(u32::try_from(total)?)
}
