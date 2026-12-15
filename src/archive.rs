//! Archive folder: a directory per URL holding one .oathcap file per capture

use std::{
    io,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::capture::Target;

const EXTENSION: &str = "oathcap";
const SLUG_MAX: usize = 60;

pub struct Archive {
    root: PathBuf,
}

impl Archive {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `<root>/<host>/<readable path>-<hash>`, the hash keeps paths that
    /// read the same apart
    pub fn dir(&self, target: &Target) -> PathBuf {
        let host = if target.port() == 443 {
            target.host().to_owned()
        } else {
            format!("{}_{}", target.host(), target.port())
        };
        let hash = hex::encode(&Sha256::digest(target.path().as_bytes())[..4]);
        self.root
            .join(host)
            .join(format!("{}-{hash}", slug(target.path())))
    }

    /// Captures of the target, oldest first
    pub fn versions(&self, target: &Target) -> io::Result<Vec<PathBuf>> {
        let dir = self.dir(target);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut versions = entries
            .map(|entry| entry.map(|e| e.path()))
            .filter(|path| {
                path.as_ref()
                    .map_or(true, |p| p.extension().is_some_and(|ext| ext == EXTENSION))
            })
            .collect::<io::Result<Vec<_>>>()?;
        // names are fixed-width UTC timestamps, so name order is time order
        versions.sort();
        Ok(versions)
    }

    /// Writes a capture taken at `time`. The file appears whole or not at
    /// all, and an existing capture is never replaced.
    pub fn store(&self, target: &Target, time: DateTime<Utc>, bytes: &[u8]) -> io::Result<PathBuf> {
        let dir = self.dir(target);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.{EXTENSION}", time.format("%Y%m%dT%H%M%SZ")));
        let temp = dir.join(format!(".{}.tmp", std::process::id()));
        std::fs::write(&temp, bytes)?;
        let linked = std::fs::hard_link(&temp, &path);
        std::fs::remove_file(&temp)?;
        linked.map(|()| path)
    }
}

fn slug(path: &str) -> String {
    let mut slug = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = &slug[..slug.len().min(SLUG_MAX)];
    if slug.is_empty() {
        "root".to_owned()
    } else {
        slug.trim_end_matches('-').to_owned()
    }
}

/// Name of the archive file without its directory, for display
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("oathcap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn target(url: &str) -> Target {
        Target::parse(url).unwrap()
    }

    #[test]
    fn readable_directory_per_url() {
        let archive = Archive::new("/a");
        let dir = archive.dir(&target("https://www.usa.gov/"));
        assert!(dir.starts_with("/a/www.usa.gov"));
        assert!(file_name(&dir).starts_with("root-"));
        let dir = archive.dir(&target("https://Example.com:8443/Policies/Privacy?v=2"));
        assert!(dir.starts_with("/a/example.com_8443"));
        assert!(file_name(&dir).starts_with("policies-privacy-v-2-"));
    }

    #[test]
    fn paths_that_slug_alike_stay_apart() {
        let archive = Archive::new("/a");
        assert_ne!(
            archive.dir(&target("https://x.org/a/b")),
            archive.dir(&target("https://x.org/a-b"))
        );
    }

    #[test]
    fn long_paths_are_cut() {
        let long = format!("https://x.org/{}", "segment/".repeat(40));
        let name = file_name(&Archive::new("/a").dir(&target(&long)));
        assert!(name.len() <= SLUG_MAX + 9, "{name}");
    }

    #[test]
    fn stores_in_time_order_and_never_overwrites() {
        let root = temp_root("store");
        let archive = Archive::new(&root);
        let page = target("https://x.org/");
        assert_eq!(archive.versions(&page).unwrap(), Vec::<PathBuf>::new());

        let later = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let earlier = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        archive.store(&page, later, b"second").unwrap();
        archive.store(&page, earlier, b"first").unwrap();
        let err = archive.store(&page, later, b"again").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let versions = archive.versions(&page).unwrap();
        let contents: Vec<_> = versions.iter().map(|p| std::fs::read(p).unwrap()).collect();
        assert_eq!(contents, [b"first".to_vec(), b"second".to_vec()]);
        let leftovers = std::fs::read_dir(archive.dir(&page)).unwrap().count();
        assert_eq!(leftovers, 2, "temporary file left behind");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
