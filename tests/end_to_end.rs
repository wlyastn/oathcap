//! Capture and verify against TLSNotary's test server over in-memory sockets

mod common;

use common::{LIMITS, capture_path, notary, trust};
use oathcap::{
    Limits,
    key::SigningKey,
    proof::{Capture, ProofError, Trust},
    timestamp::TimestampError,
};
use tlsn::webpki::RootCertStore;

#[tokio::test(flavor = "multi_thread")]
async fn captures_and_verifies_a_page() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();

    let bytes = Capture::from(proof).to_bytes();
    let verified = Capture::from_bytes(&bytes)
        .unwrap()
        .verify(&trust(&notary))
        .unwrap()
        .proofs
        .remove(0);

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
    let verified = proof.verify(&trust(&notary)).unwrap();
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
        proof.verify(&Trust {
            notaries: vec![stranger],
            ..trust(&notary)
        }),
        Err(ProofError::UntrustedNotary(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_an_edited_page() {
    let notary = notary(LIMITS);
    let mut bytes = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .map(Capture::from)
        .unwrap()
        .to_bytes();
    let needle = b"Herman Melville";
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("page text is in the file");
    bytes[at] = b'S';

    let result = Capture::from_bytes(&bytes).unwrap().verify(&trust(&notary));
    assert!(matches!(result, Err(ProofError::Edited)), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_server_certificate_outside_the_trusted_roots() {
    let notary = notary(LIMITS);
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    // the test server's CA is not a public one
    let result = proof.verify(&Trust {
        tls_roots: RootCertStore::mozilla(),
        ..trust(&notary)
    });
    assert!(
        matches!(result, Err(ProofError::UntrustedServer(_))),
        "{result:?}"
    );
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

#[tokio::test(flavor = "multi_thread")]
async fn version_one_files_still_verify() {
    let notary = notary(LIMITS);
    let v2 = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .map(Capture::from)
        .unwrap()
        .to_bytes();
    // v2 is magic, version, length, presentation; v1 is magic, version, presentation
    let len = u32::from_be_bytes(v2[10..14].try_into().unwrap()) as usize;
    let mut v1 = v2[..8].to_vec();
    v1.extend_from_slice(&1u16.to_be_bytes());
    v1.extend_from_slice(&v2[14..14 + len]);

    let verified = Capture::from_bytes(&v1)
        .unwrap()
        .verify(&trust(&notary))
        .unwrap()
        .proofs
        .remove(0);
    assert_eq!(verified.status, 200);
    assert!(verified.stamp.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timestamp_survives_the_file_and_must_cover_the_capture() {
    let notary = notary(LIMITS);
    let mut proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    // a real DigiCert token, but over some other data
    proof.set_timestamp(include_bytes!("data/digicert.tsr.token").to_vec());

    let digest = proof.digest();

    let reread = Capture::from_bytes(&Capture::from(proof).to_bytes()).unwrap();
    assert!(reread.proofs()[0].has_timestamp());
    assert_eq!(reread.proofs()[0].digest(), digest);
    assert!(matches!(
        reread.verify(&trust(&notary)),
        Err(ProofError::Timestamp(TimestampError::WrongData))
    ));
}
