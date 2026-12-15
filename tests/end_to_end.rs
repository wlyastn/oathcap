//! Capture and verify against TLSNotary's test server over in-memory sockets

use std::sync::Arc;

use oathcap::{
    Limits,
    capture::{Target, capture},
    key::SigningKey,
    notary::Notary,
    proof::{Proof, ProofError},
};
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_DOMAIN};
use tokio_util::compat::TokioAsyncReadCompatExt;

const LIMITS: Limits = Limits {
    max_sent: 1 << 12,
    max_recv: 1 << 14,
};

fn fixture_roots() -> RootCertStore {
    RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    }
}

fn notary(limits: Limits) -> Arc<Notary> {
    Arc::new(Notary::new(
        SigningKey::generate().unwrap(),
        fixture_roots(),
        limits,
    ))
}

async fn capture_path(notary: &Arc<Notary>, path: &str, limits: Limits) -> anyhow::Result<Proof> {
    let (notary_side, prover_side) = tokio::io::duplex(1 << 23);
    let notary_task = tokio::spawn({
        let notary = Arc::clone(notary);
        async move { Box::pin(notary.notarize(notary_side)).await }
    });
    let (client, server) = tokio::io::duplex(1 << 16);
    tokio::spawn(tlsn_server_fixture::bind(server.compat()));

    let target = Target::parse(&format!("https://{SERVER_DOMAIN}{path}"))?;
    let proof = capture(prover_side, client, &target, fixture_roots(), limits).await;
    let notarized = notary_task.await?;
    let proof = proof?;
    notarized?;
    Ok(proof)
}

#[tokio::test(flavor = "multi_thread")]
async fn captures_and_verifies_a_page() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();

    let bytes = proof.to_bytes();
    let verified = Proof::from_bytes(&bytes)
        .unwrap()
        .verify(&[notary.public()], &fixture_roots())
        .unwrap();

    assert_eq!(verified.url, "https://test-server.io/formats/html");
    assert_eq!(verified.status, 200);
    assert_eq!(verified.notary, notary.public());
    // the test server's fixed 4kb.html page
    let body = String::from_utf8(verified.body).unwrap();
    assert_eq!(body.len(), 3742);
    assert!(body.starts_with("<!DOCTYPE html>"));
    assert!(body.contains("<h1>Herman Melville - Moby-Dick</h1>"));
    assert!(body.trim_end().ends_with("</html>"));
    assert!(
        verified
            .request
            .starts_with(b"GET /formats/html HTTP/1.1\r\n")
    );
    let age = chrono::Utc::now() - verified.time;
    assert!(age.num_seconds().abs() < 60, "time is {}", verified.time);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_page_is_captured_as_evidence() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/no-such-page", LIMITS)
        .await
        .unwrap();
    let verified = proof.verify(&[notary.public()], &fixture_roots()).unwrap();
    assert_eq!(verified.status, 404);
    assert_eq!(verified.url, "https://test-server.io/no-such-page");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_notary_you_did_not_trust() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let stranger = SigningKey::generate().unwrap().public();
    assert!(matches!(
        proof.verify(&[stranger], &fixture_roots()),
        Err(ProofError::UntrustedNotary(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_an_edited_page() {
    let notary = notary(LIMITS);
    let mut bytes = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap()
        .to_bytes();
    let needle = b"Herman Melville";
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("page text is in the file");
    bytes[at] = b'S';

    let result = Proof::from_bytes(&bytes)
        .unwrap()
        .verify(&[notary.public()], &fixture_roots());
    assert!(matches!(result, Err(ProofError::Invalid(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_server_certificate_outside_the_trusted_roots() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    // the test server's CA is not a public one
    let result = proof.verify(&[notary.public()], &RootCertStore::mozilla());
    assert!(matches!(result, Err(ProofError::Invalid(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn notary_refuses_sessions_over_its_limit() {
    let notary = notary(LIMITS);
    let greedy = Limits {
        max_recv: LIMITS.max_recv * 2,
        ..LIMITS
    };
    let error = capture_path(&notary, "/formats/html", greedy)
        .await
        .err()
        .expect("notary should refuse");
    assert!(format!("{error:#}").contains("limit"), "{error:#}");
}
