//! Captures signed by more than one notary

mod common;

use std::{num::NonZeroUsize, sync::Arc};

use anyhow::bail;
use common::{LIMITS, capture_path, notary, trust};
use oathcap::{
    capture::capture_each,
    key::SigningKey,
    notary::Notary,
    proof::{Capture, ProofError, Trust},
};

/// Trusts these notaries and requires `require` of them
fn trust_all(notaries: &[&Arc<Notary>], require: usize) -> Trust {
    Trust {
        notaries: notaries.iter().map(|n| n.public()).collect(),
        require: NonZeroUsize::new(require).unwrap(),
        ..trust(notaries[0])
    }
}

/// The same page captured through each notary, in one file
async fn captured_by(notaries: &[&Arc<Notary>], path: &str) -> Capture {
    let mut proofs = Vec::new();
    for notary in notaries {
        proofs.push(capture_path(notary, path, LIMITS).await.unwrap());
    }
    let mut proofs = proofs.into_iter();
    let mut capture = Capture::from(proofs.next().unwrap());
    proofs.for_each(|proof| capture.add(proof));
    capture
}

fn round_trip(capture: &Capture) -> Capture {
    Capture::from_bytes(&capture.to_bytes()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_notaries_verify_together() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let capture = captured_by(&[&a, &b], "/formats/html").await;
    let bytes = capture.to_bytes();
    assert_eq!(bytes[8..10], 4u16.to_be_bytes());

    let verified = Capture::from_bytes(&bytes)
        .unwrap()
        .verify(&trust_all(&[&a, &b], 2))
        .unwrap();
    let signers: Vec<_> = verified.proofs.iter().map(|p| p.notary.clone()).collect();
    assert_eq!(signers, [a.public(), b.public()]);
    assert_eq!(verified.untrusted, Vec::<String>::new());
    assert!(verified.same_body());
    assert_eq!(
        verified.primary().url,
        "https://test-server.io/formats/html"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn one_notary_is_written_as_version_four() {
    let a = notary(LIMITS);
    let capture = captured_by(&[&a], "/formats/html").await;
    let bytes = capture.to_bytes();
    assert_eq!(bytes[8..10], 4u16.to_be_bytes());
    assert_eq!(bytes[10..14], 1u32.to_be_bytes(), "a count of one proof");
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_notaries_are_listed_and_not_counted() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let capture = captured_by(&[&a, &b], "/formats/html").await;

    let verified = round_trip(&capture).verify(&trust(&a)).unwrap();
    assert_eq!(verified.proofs.len(), 1);
    assert_eq!(verified.untrusted, [b.public().to_string()]);

    let stranger = SigningKey::generate().unwrap().public();
    let result = round_trip(&capture).verify(&Trust {
        notaries: vec![a.public(), stranger],
        require: NonZeroUsize::new(2).unwrap(),
        ..trust(&a)
    });
    assert!(
        matches!(
            result,
            Err(ProofError::TooFewNotaries {
                trusted: 1,
                required: 2
            })
        ),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_notary_twice_counts_once() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let capture = captured_by(&[&a, &a], "/formats/html").await;
    let result = round_trip(&capture).verify(&trust_all(&[&a, &b], 2));
    assert!(
        matches!(result, Err(ProofError::TooFewNotaries { trusted: 1, .. })),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_trusted_notary_at_all_is_untrusted() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let capture = captured_by(&[&a, &b], "/formats/html").await;
    let stranger = SigningKey::generate().unwrap().public();
    let result = round_trip(&capture).verify(&Trust {
        notaries: vec![stranger],
        ..trust(&a)
    });
    assert!(
        matches!(&result, Err(ProofError::UntrustedNotary(keys)) if keys.contains(", ")),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edited_second_proof_fails_the_whole_file() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let mut bytes = captured_by(&[&a, &b], "/formats/html").await.to_bytes();
    let needle = b"Herman Melville";
    let hits: Vec<_> = bytes
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| w == needle)
        .map(|(at, _)| at)
        .collect();
    let second = *hits.last().expect("page text is in the file");
    assert!(second > hits[0], "each proof holds its own copy");
    bytes[second] = b'S';

    // one trusted notary is enough, but a broken proof from any trusted one fails it
    let result = Capture::from_bytes(&bytes)
        .unwrap()
        .verify(&trust_all(&[&a, &b], 1));
    assert!(matches!(result, Err(ProofError::Edited)), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn notaries_must_have_captured_the_same_page() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let mut capture = Capture::from(capture_path(&a, "/formats/html", LIMITS).await.unwrap());
    capture.add(capture_path(&b, "/no-such-page", LIMITS).await.unwrap());
    let result = round_trip(&capture).verify(&trust_all(&[&a, &b], 1));
    assert!(
        matches!(result, Err(ProofError::DifferentPages(..))),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_short_multi_notary_file_says_so() {
    let (a, b) = (notary(LIMITS), notary(LIMITS));
    let bytes = captured_by(&[&a, &b], "/formats/html").await.to_bytes();
    for len in [12, 14, 20, bytes.len() / 2, bytes.len() - 1] {
        let result = Capture::from_bytes(&bytes[..len]);
        assert!(
            matches!(result, Err(ProofError::Truncated | ProofError::Corrupt(_))),
            "{len} bytes: {:?}",
            result.err()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notary_that_fails_is_reported_and_the_rest_kept() {
    let a = notary(LIMITS);
    let notaries = ["down".to_owned(), "up".to_owned()];
    let (capture, missed) = capture_each(&notaries, |name| {
        let a = &a;
        async move {
            if name == "down" {
                bail!("can't reach notary at down");
            }
            capture_path(a, "/formats/html", LIMITS).await
        }
    })
    .await
    .unwrap();
    assert_eq!(capture.proofs().len(), 1);
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0].notary, "down");

    let error = capture_each(&notaries, |name| async move {
        bail!("can't reach notary at {name}")
    })
    .await
    .err()
    .expect("no notary worked");
    assert!(format!("{error:#}").contains("down"), "{error:#}");
}
