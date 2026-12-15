//! Recording captures into an archive and comparing versions

mod common;

use std::time::Duration;

use common::{LIMITS, capture_path, fixture_roots, notary, target};
use oathcap::{
    archive::Archive,
    key::SigningKey,
    watch::{Outcome, compare, record},
};

fn temp_archive(name: &str) -> (Archive, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("oathcap-watch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    (Archive::new(&root), root)
}

#[tokio::test(flavor = "multi_thread")]
async fn first_capture_then_unchanged() {
    let notary = notary(LIMITS);
    let (archive, root) = temp_archive("unchanged");
    let page = target("/formats/html");

    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let first = record(
        &archive,
        &page,
        &proof,
        &[notary.public()],
        &fixture_roots(),
    )
    .unwrap();
    assert_eq!(first.outcome, Outcome::First);
    assert!(first.path.exists());

    // archive names have one-second resolution
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let second = record(
        &archive,
        &page,
        &proof,
        &[notary.public()],
        &fixture_roots(),
    )
    .unwrap();
    assert_eq!(second.outcome, Outcome::Unchanged);

    assert_eq!(archive.versions(&page).unwrap(), [first.path, second.path]);
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_disappears_is_a_change() {
    let notary = notary(LIMITS);
    let keys = [notary.public()];
    let page = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let gone = capture_path(&notary, "/no-such-page", LIMITS)
        .await
        .unwrap();
    let page = page.verify(&keys, &fixture_roots()).unwrap();
    let gone = gone.verify(&keys, &fixture_roots()).unwrap();

    let Outcome::Changed { status, text } = compare(&page, &gone) else {
        panic!("expected a change");
    };
    assert_eq!(status, Some((200, 404)));
    assert!(text.removed > 10, "{text:?}");
    assert_eq!(compare(&page, &page), Outcome::Unchanged);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_previous_capture_is_reported_and_kept() {
    let notary = notary(LIMITS);
    let (archive, root) = temp_archive("corrupt");
    let page = target("/formats/html");

    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let first = record(
        &archive,
        &page,
        &proof,
        &[notary.public()],
        &fixture_roots(),
    )
    .unwrap();
    let mut bytes = std::fs::read(&first.path).unwrap();
    bytes.truncate(bytes.len() / 2);
    std::fs::write(&first.path, bytes).unwrap();

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();
    let second = record(
        &archive,
        &page,
        &proof,
        &[notary.public()],
        &fixture_roots(),
    )
    .unwrap();
    assert!(
        matches!(second.outcome, Outcome::PreviousInvalid(_)),
        "{:?}",
        second.outcome
    );
    assert_eq!(archive.versions(&page).unwrap().len(), 2);
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_to_archive_what_does_not_verify() {
    let notary = notary(LIMITS);
    let (archive, root) = temp_archive("refuse");
    let page = target("/formats/html");
    let proof = capture_path(&notary, "/formats/html", LIMITS)
        .await
        .unwrap();

    let stranger = SigningKey::generate().unwrap().public();
    assert!(record(&archive, &page, &proof, &[stranger], &fixture_roots()).is_err());

    let elsewhere = target("/formats/json");
    let error = record(
        &archive,
        &elsewhere,
        &proof,
        &[notary.public()],
        &fixture_roots(),
    )
    .err()
    .expect("capture of another url must be refused");
    assert!(format!("{error:#}").contains("expected"), "{error:#}");

    assert_eq!(archive.versions(&page).unwrap().len(), 0);
    assert_eq!(archive.versions(&elsewhere).unwrap().len(), 0);
    assert!(!root.exists());
}
