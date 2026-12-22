//! TLS 1.2 and 1.3 captures, and falling back from one to the other

mod common;

use std::sync::Mutex;

use common::{LIMITS, capture_over, capture_path, notary, trust};
use oathcap::{
    capture::either_version,
    proof::{Capture, ProofError, VerifiedCapture},
};
use tlsn::connection::TlsVersion;
use tlsn_server_fixture::{BOTH_VERSIONS, SupportedProtocolVersion, TLS12_ONLY, TLS13_ONLY};

/// Captures with the fallback from a server offering only `offered`, and
/// the versions tried in order
async fn capture_any(
    offered: &'static [&'static SupportedProtocolVersion],
    path: &str,
) -> (anyhow::Result<VerifiedCapture>, Vec<TlsVersion>) {
    let notary = notary(LIMITS);
    let tried = Mutex::new(Vec::new());
    let proof = either_version(|version| {
        tried.lock().unwrap().push(version);
        capture_over(&notary, path, LIMITS, offered, version)
    })
    .await;
    let verified = proof.and_then(|proof| {
        let bytes = Capture::from(proof).to_bytes();
        Ok(Capture::from_bytes(&bytes)?.verify(&trust(&notary))?)
    });
    (verified, tried.into_inner().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls13_capture_verifies() {
    let notary = notary(LIMITS);
    let proof = capture_over(
        &notary,
        "/formats/html",
        LIMITS,
        TLS13_ONLY,
        TlsVersion::V1_3,
    )
    .await
    .unwrap();
    let bytes = Capture::from(proof).to_bytes();
    assert_eq!(
        &bytes[8..10],
        &4u16.to_be_bytes(),
        "new captures are version 4"
    );

    let verified = Capture::from_bytes(&bytes)
        .unwrap()
        .verify(&trust(&notary))
        .unwrap()
        .proofs
        .remove(0);
    assert_eq!(verified.status, 200);
    assert!(String::from_utf8_lossy(&verified.body).contains("<html"));

    // the same proofs framed as version 3 are read with the old TLSNotary
    let mut relabelled = bytes.clone();
    relabelled[8..10].copy_from_slice(&3u16.to_be_bytes());
    assert!(matches!(
        Capture::from_bytes(&relabelled),
        Err(ProofError::Corrupt(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn both_versions_prove_the_same_response() {
    let notary = notary(LIMITS);
    let mut verified = Vec::new();
    for proof in [
        capture_path(&notary, "/formats/html", LIMITS).await,
        capture_over(
            &notary,
            "/formats/html",
            LIMITS,
            TLS13_ONLY,
            TlsVersion::V1_3,
        )
        .await,
    ] {
        let capture = Capture::from(proof.unwrap());
        verified.push(capture.verify(&trust(&notary)).unwrap().proofs.remove(0));
    }
    let [tls12, tls13] = verified.as_slice() else {
        unreachable!()
    };
    // the date header moves between the two, the rest is the same
    assert_eq!(tls12.request, tls13.request);
    assert_eq!(tls12.body, tls13.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn uses_tls12_when_the_server_takes_it() {
    let (capture, tried) = capture_any(BOTH_VERSIONS, "/formats/html").await;
    capture.unwrap();
    assert_eq!(tried, [TlsVersion::V1_2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn falls_back_to_tls13_when_the_server_refuses_tls12() {
    let (capture, tried) = capture_any(TLS13_ONLY, "/formats/html").await;
    capture.unwrap();
    assert_eq!(tried, [TlsVersion::V1_2, TlsVersion::V1_3]);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_failures_are_not_retried_over_tls13() {
    // a response over the limit, which TLS 1.3 wouldn't change
    let (capture, tried) = capture_any(TLS12_ONLY, "/bytes?size=20000").await;
    assert!(capture.is_err());
    assert_eq!(tried, [TlsVersion::V1_2]);
}
