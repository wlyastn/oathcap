//! Notary, capture and test server wired together over in-memory sockets

use std::sync::Arc;

use oathcap::{
    Limits,
    capture::{Target, capture},
    key::SigningKey,
    notary::Notary,
    proof::{Proof, Trust},
    timestamp::TsaRoots,
};
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_DOMAIN};
use tokio_util::compat::TokioAsyncReadCompatExt;

pub const LIMITS: Limits = Limits {
    max_sent: 1 << 12,
    max_recv: 1 << 14,
};

pub fn fixture_roots() -> RootCertStore {
    RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    }
}

/// Trusts only this notary, with the test server's CA for the website
pub fn trust(notary: &Notary) -> Trust {
    Trust {
        notaries: vec![notary.public()],
        tls_roots: fixture_roots(),
        tsa_roots: TsaRoots::default(),
    }
}

pub fn notary(limits: Limits) -> Arc<Notary> {
    Arc::new(Notary::new(
        SigningKey::generate().unwrap(),
        fixture_roots(),
        limits,
    ))
}

pub fn target(path: &str) -> Target {
    Target::parse(&format!("https://{SERVER_DOMAIN}{path}")).unwrap()
}

pub async fn capture_path(
    notary: &Arc<Notary>,
    path: &str,
    limits: Limits,
) -> anyhow::Result<Proof> {
    let (notary_side, prover_side) = tokio::io::duplex(1 << 23);
    let notary_task = tokio::spawn({
        let notary = Arc::clone(notary);
        async move { Box::pin(notary.notarize(notary_side)).await }
    });
    let (client, server) = tokio::io::duplex(1 << 16);
    tokio::spawn(tlsn_server_fixture::bind(server.compat()));

    let proof = capture(prover_side, client, &target(path), fixture_roots(), limits).await;
    let notarized = notary_task.await?;
    let proof = proof?;
    notarized?;
    Ok(proof)
}
