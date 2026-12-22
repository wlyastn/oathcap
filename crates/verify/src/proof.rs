//! The .oathcap file and its offline verification

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use tlsn_core::{transcript::Transcript, webpki::RootCertStore};
use tlsn_formats::http::{Header, HttpTranscript};

use sha2::{Digest, Sha256};

use crate::{
    key::PublicKey,
    session::{Session, Signer, current, legacy},
    timestamp::{self, Stamp, TimestampError, TsaRoots},
};

const MAGIC: &[u8; 8] = b"OATHCAP\0";
/// 1: presentation only. 2: length-prefixed presentation, then an optional
/// RFC 3161 token over its SHA-256. 3: a count, then each proof as a
/// length-prefixed version 2 body. 4: laid out as 3, with presentations
/// from the TLSNotary version that supports TLS 1.3. 1 to 3 hold the older
/// presentations, which this build still verifies but no longer writes.
const VERSION: u16 = 4;

/// A timestamp may precede the notary's time by this much before the two
/// are taken to conflict, to allow for ordinary clock error
const CLOCK_TOLERANCE_SECS: i64 = 300;

/// Everything a verifier chooses to trust
pub struct Trust {
    pub notaries: Vec<PublicKey>,
    /// how many different trusted notaries must have signed a capture
    pub require: NonZeroUsize,
    /// roots for the website's certificate
    pub tls_roots: RootCertStore,
    pub tsa_roots: TsaRoots,
}

impl Trust {
    /// Any one of these notaries, Mozilla's website roots and the bundled
    /// timestamp root
    pub fn new(notaries: Vec<PublicKey>) -> Self {
        Self {
            notaries,
            require: NonZeroUsize::MIN,
            tls_roots: RootCertStore::mozilla(),
            tsa_roots: TsaRoots::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    #[error("not an oathcap file")]
    NotOathcap,
    #[error("oathcap file is cut short")]
    Truncated,
    #[error("oathcap file version {0} is not supported, this build reads version {VERSION}")]
    UnsupportedVersion(u16),
    #[error("corrupt oathcap file")]
    Corrupt(#[from] bincode::Error),
    #[error("signed by notary {0}, which is not one of the keys you trust")]
    UntrustedNotary(String),
    #[error("signed by {trusted} of the notaries you trust, and you require {required}")]
    TooFewNotaries { trusted: usize, required: usize },
    #[error("notaries captured different pages: {0} and {1}")]
    DifferentPages(String, String),
    #[error("the page doesn't match what the notary signed, so the file was changed or damaged")]
    Edited,
    #[error("the website's certificate isn't trusted: {0}")]
    UntrustedServer(String),
    #[error("proof is invalid: {0}")]
    Invalid(String),
    #[error("proof leaves part of the transcript redacted, which this version can't show")]
    Redacted,
    #[error("transcript is not a single HTTP request and response: {0}")]
    NotHttp(String),
    #[error("request was for host {host} but the TLS session was with {server}")]
    HostMismatch { server: String, host: String },
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    #[error("notary claims {notary}, but the page was already timestamped at {stamp}")]
    TimeConflict {
        notary: DateTime<Utc>,
        stamp: DateTime<Utc>,
    },
}

/// A notarized capture, as stored in a .oathcap file
pub struct Proof {
    presentation: Presentation,
    /// serialized presentation, the bytes the timestamp covers
    encoded: Vec<u8>,
    timestamp: Option<Vec<u8>>,
}

/// What a valid proof establishes
#[derive(Debug)]
pub struct Verified {
    pub url: String,
    /// when the notary saw the TLS session start
    pub time: DateTime<Utc>,
    pub status: u16,
    pub notary: PublicKey,
    /// raw HTTP request as sent
    pub request: Vec<u8>,
    /// raw HTTP response as received, chunking included
    pub response: Vec<u8>,
    /// response body with chunk framing removed
    pub body: Vec<u8>,
    pub content_type: Option<String>,
    /// independent timestamp, when the capture has one
    pub stamp: Option<Stamp>,
}

/// Which TLSNotary version wrote a file's presentations
#[derive(Clone, Copy)]
enum Format {
    /// file versions 1 to 3
    Legacy,
    Current,
}

/// A presentation from either TLSNotary version
enum Presentation {
    Legacy(legacy::Presentation),
    Current(current::Presentation),
}

impl Presentation {
    fn signer(&self) -> Signer<'_> {
        match self {
            Self::Legacy(p) => p.signer(),
            Self::Current(p) => p.signer(),
        }
    }

    fn verify(self, roots: &RootCertStore) -> Result<Session, ProofError> {
        match self {
            Self::Legacy(p) => p.verify(roots),
            Self::Current(p) => p.verify(roots),
        }
    }
}

impl Proof {
    pub fn new(presentation: tlsn_attestation::presentation::Presentation) -> Self {
        let encoded = bincode::serialize(&presentation).expect("presentation serializes");
        Self {
            presentation: Presentation::Current(presentation.into()),
            encoded,
            timestamp: None,
        }
    }

    /// Version 2 body: length-prefixed presentation, then the token if any
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&length(self.encoded.len()));
        out.extend_from_slice(&self.encoded);
        out.extend(self.timestamp.iter().flatten());
    }

    fn decode(body: &[u8], format: Format) -> Result<Self, ProofError> {
        let (len, rest) = split_length(body)?;
        let (encoded, token) = rest.split_at_checked(len).ok_or(ProofError::Truncated)?;
        Self::parse(encoded, (!token.is_empty()).then(|| token.to_vec()), format)
    }

    fn parse(
        encoded: &[u8],
        timestamp: Option<Vec<u8>>,
        format: Format,
    ) -> Result<Self, ProofError> {
        let presentation = match format {
            Format::Legacy => Presentation::Legacy(legacy::Presentation::decode(encoded)?),
            Format::Current => Presentation::Current(current::Presentation::decode(encoded)?),
        };
        Ok(Self {
            presentation,
            encoded: encoded.to_vec(),
            timestamp,
        })
    }

    /// Hex public key of the notary that signed this proof
    pub fn notary(&self) -> String {
        hex::encode(self.presentation.signer().key)
    }

    fn signed_by(&self, key: &PublicKey) -> bool {
        key.matches(&self.presentation.signer())
    }

    /// SHA-256 of the presentation, what a timestamp covers
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.encoded).into()
    }

    pub fn has_timestamp(&self) -> bool {
        self.timestamp.is_some()
    }

    pub fn set_timestamp(&mut self, token: Vec<u8>) {
        self.timestamp = Some(token);
    }

    /// Checks the notary's signature, the website's certificate and, when
    /// present, the timestamp
    pub fn verify(self, trust: &Trust) -> Result<Verified, ProofError> {
        let notary = trust
            .notaries
            .iter()
            .find(|key| self.signed_by(key))
            .cloned()
            .ok_or_else(|| ProofError::UntrustedNotary(self.notary()))?;
        let stamp = self
            .timestamp
            .as_deref()
            .map(|token| timestamp::verify(token, &self.digest(), &trust.tsa_roots))
            .transpose()?;

        let Session {
            server,
            time,
            sent: request,
            received: response,
        } = self.presentation.verify(&trust.tls_roots)?;

        let http = HttpTranscript::parse(&Transcript::new(request.clone(), response.clone()))
            .map_err(|e| ProofError::NotHttp(e.to_string()))?;
        let ([req], [res]) = (http.requests.as_slice(), http.responses.as_slice()) else {
            return Err(ProofError::NotHttp(format!(
                "{} requests and {} responses",
                http.requests.len(),
                http.responses.len()
            )));
        };
        let header = |headers: &[Header], name: &str| {
            headers
                .iter()
                .find(|h| h.name.as_str().eq_ignore_ascii_case(name))
                .map(|h| {
                    String::from_utf8_lossy(&h.value.as_bytes())
                        .trim()
                        .to_owned()
                })
        };
        let host = header(&req.headers, "host")
            .ok_or_else(|| ProofError::NotHttp("request has no Host header".into()))?;
        let content_type = header(&res.headers, "content-type");
        check_host(&server, &host)?;
        let status = res
            .status
            .code
            .as_str()
            .parse()
            .map_err(|_| ProofError::NotHttp("bad status code".into()))?;
        let body = res
            .body
            .as_ref()
            .map(|b| b.content_data().into_owned())
            .unwrap_or_default();
        let time = i64::try_from(time)
            .ok()
            .and_then(|secs| DateTime::from_timestamp(secs, 0))
            .ok_or_else(|| ProofError::Invalid("time out of range".into()))?;

        if let Some(stamp) = &stamp
            && (time - stamp.time).num_seconds() > CLOCK_TOLERANCE_SECS
        {
            return Err(ProofError::TimeConflict {
                notary: time,
                stamp: stamp.time,
            });
        }

        Ok(Verified {
            url: format!("https://{host}{}", req.request.target.as_str()),
            time,
            status,
            notary,
            request,
            response,
            body,
            content_type,
            stamp,
        })
    }
}

fn length(len: usize) -> [u8; 4] {
    u32::try_from(len).expect("under 4 GiB").to_be_bytes()
}

fn split_length(bytes: &[u8]) -> Result<(usize, &[u8]), ProofError> {
    let (len, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or(ProofError::Truncated)?;
    Ok((u32::from_be_bytes(*len) as usize, rest))
}

/// The contents of a .oathcap file: one proof from each notary that
/// captured the page
pub struct Capture {
    /// never empty
    proofs: Vec<Proof>,
}

/// What a valid capture establishes
#[derive(Debug)]
pub struct VerifiedCapture {
    /// one per trusted notary, never empty, in file order
    pub proofs: Vec<Verified>,
    /// notaries in the file you don't trust, not counted
    pub untrusted: Vec<String>,
}

impl VerifiedCapture {
    /// The first trusted proof, the one shown when there are several
    pub fn primary(&self) -> &Verified {
        &self.proofs[0]
    }

    /// Whether every trusted notary saw the same response body
    pub fn same_body(&self) -> bool {
        self.proofs.iter().all(|p| p.body == self.primary().body)
    }
}

impl From<Proof> for Capture {
    fn from(proof: Proof) -> Self {
        Self {
            proofs: vec![proof],
        }
    }
}

impl Capture {
    pub fn add(&mut self, proof: Proof) {
        self.proofs.push(proof);
    }

    pub fn proofs(&self) -> &[Proof] {
        &self.proofs
    }

    pub fn proofs_mut(&mut self) -> &mut [Proof] {
        &mut self.proofs
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&length(self.proofs.len()));
        for proof in &self.proofs {
            let mut body = Vec::new();
            proof.encode(&mut body);
            out.extend_from_slice(&length(body.len()));
            out.extend_from_slice(&body);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or(ProofError::NotOathcap)?;
        let (version, rest) = rest.split_first_chunk::<2>().ok_or(ProofError::Truncated)?;
        let version = u16::from_be_bytes(*version);
        let format = match version {
            1..=3 => Format::Legacy,
            VERSION => Format::Current,
            other => return Err(ProofError::UnsupportedVersion(other)),
        };
        let proofs = match version {
            1 => vec![Proof::parse(rest, None, format)?],
            2 => vec![Proof::decode(rest, format)?],
            _ => {
                let (count, mut rest) = split_length(rest)?;
                let mut proofs = Vec::new();
                for _ in 0..count {
                    let (len, after) = split_length(rest)?;
                    let (body, after) = after.split_at_checked(len).ok_or(ProofError::Truncated)?;
                    proofs.push(Proof::decode(body, format)?);
                    rest = after;
                }
                if proofs.is_empty() {
                    return Err(ProofError::Invalid("file holds no proofs".into()));
                }
                proofs
            }
        };
        Ok(Self { proofs })
    }

    /// Checks every proof from a trusted notary, then that enough different
    /// notaries signed and that they captured the same page
    pub fn verify(self, trust: &Trust) -> Result<VerifiedCapture, ProofError> {
        let mut proofs: Vec<Verified> = Vec::new();
        let mut untrusted = Vec::new();
        for proof in self.proofs {
            let trusted = trust.notaries.iter().any(|key| proof.signed_by(key));
            if trusted {
                proofs.push(proof.verify(trust)?);
            } else {
                untrusted.push(proof.notary());
            }
        }

        let mut signers: Vec<&PublicKey> = proofs.iter().map(|p| &p.notary).collect();
        signers.sort_by_key(ToString::to_string);
        signers.dedup();
        if signers.is_empty() {
            return Err(ProofError::UntrustedNotary(untrusted.join(", ")));
        }
        if signers.len() < trust.require.get() {
            return Err(ProofError::TooFewNotaries {
                trusted: signers.len(),
                required: trust.require.get(),
            });
        }
        if let Some(other) = proofs.iter().find(|p| p.url != proofs[0].url) {
            return Err(ProofError::DifferentPages(
                proofs[0].url.clone(),
                other.url.clone(),
            ));
        }
        Ok(VerifiedCapture { proofs, untrusted })
    }
}

/// The certificate proves who the server was, the Host header says which
/// site was asked for. A shared server could answer for a different site.
fn check_host(server: &str, host_header: &str) -> Result<(), ProofError> {
    let host = host_header.trim();
    let name = host.rsplit_once(':').map_or(host, |(name, _port)| name);
    if name.eq_ignore_ascii_case(server) {
        Ok(())
    } else {
        Err(ProofError::HostMismatch {
            server: server.to_owned(),
            host: host.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// usa.gov, captured through a local notary and stamped by DigiCert
    const USAGOV: &[u8] = include_bytes!("../../../tests/data/usagov.oathcap");
    const USAGOV_KEY: &str = include_str!("../../../tests/data/usagov.pub");

    fn trust() -> Trust {
        Trust::new(vec![USAGOV_KEY.parse().unwrap()])
    }

    #[test]
    fn a_real_capture_verifies() {
        let capture = Capture::from_bytes(USAGOV)
            .unwrap()
            .verify(&trust())
            .unwrap();
        assert_eq!(capture.untrusted, Vec::<String>::new());
        let [verified] = capture.proofs.as_slice() else {
            panic!("one proof expected");
        };
        assert_eq!(verified.url, "https://www.usa.gov/");
        assert_eq!(verified.status, 200);
        assert_eq!(verified.body.len(), 47765);
        let stamp = verified.stamp.as_ref().expect("capture is stamped");
        assert!(stamp.authority.contains("DigiCert"));
        assert!(stamp.time >= verified.time);
    }

    #[test]
    fn a_real_tls13_capture_verifies() {
        let bytes = include_bytes!("../../../tests/data/usagov-tls13.oathcap");
        assert_eq!(bytes[8..10], VERSION.to_be_bytes());
        let capture = Capture::from_bytes(bytes)
            .unwrap()
            .verify(&trust())
            .unwrap();
        let verified = capture.primary();
        assert_eq!(verified.url, "https://www.usa.gov/");
        assert_eq!(verified.status, 200);
        assert_eq!(verified.body.len(), 47948);
        assert!(verified.stamp.is_some());
    }

    #[test]
    fn a_real_two_notary_capture_verifies() {
        let bytes = include_bytes!("../../../tests/data/usagov-two.oathcap");
        let keys: Vec<PublicKey> = include_str!("../../../tests/data/usagov-two.pub")
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        let trust = Trust {
            require: NonZeroUsize::new(2).unwrap(),
            ..Trust::new(keys.clone())
        };
        let capture = Capture::from_bytes(bytes).unwrap().verify(&trust).unwrap();
        let signers: Vec<_> = capture.proofs.iter().map(|p| p.notary.clone()).collect();
        assert_eq!(signers, keys);
        assert!(capture.same_body());
        assert!(capture.proofs.iter().all(|p| p.stamp.is_some()));
        assert_eq!(capture.primary().url, "https://www.usa.gov/");
    }

    #[test]
    fn version_one_files_still_verify() {
        // v2 is magic, version, length, presentation, token; v1 is magic,
        // version, presentation
        let len = u32::from_be_bytes(USAGOV[10..14].try_into().unwrap()) as usize;
        let mut v1 = USAGOV[..8].to_vec();
        v1.extend_from_slice(&1u16.to_be_bytes());
        v1.extend_from_slice(&USAGOV[14..14 + len]);

        let verified = Capture::from_bytes(&v1)
            .unwrap()
            .verify(&trust())
            .unwrap()
            .proofs
            .remove(0);
        assert_eq!(verified.url, "https://www.usa.gov/");
        assert!(verified.stamp.is_none());
    }

    #[test]
    fn old_presentations_are_not_read_as_version_four() {
        // the usa.gov proof as it is, in a version 4 frame
        let body = &USAGOV[10..];
        let mut relabelled = MAGIC.to_vec();
        relabelled.extend_from_slice(&4u16.to_be_bytes());
        relabelled.extend_from_slice(&1u32.to_be_bytes());
        relabelled.extend_from_slice(&length(body.len()));
        relabelled.extend_from_slice(body);
        assert!(matches!(
            Capture::from_bytes(&relabelled),
            Err(ProofError::Corrupt(_))
        ));
    }

    #[test]
    fn a_cut_short_file_says_so() {
        for len in [9, 12, 100, 30_000, USAGOV.len() - 7000] {
            let result = Capture::from_bytes(&USAGOV[..len]);
            assert!(
                matches!(result, Err(ProofError::Truncated | ProofError::Corrupt(_))),
                "{len} bytes: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn host_must_match_the_server_name() {
        assert!(check_host("www.usa.gov", "www.usa.gov").is_ok());
        assert!(check_host("www.usa.gov", "WWW.USA.GOV").is_ok());
        assert!(check_host("example.com", "example.com:8443").is_ok());
        assert!(matches!(
            check_host("cdn.example.net", "www.usa.gov"),
            Err(ProofError::HostMismatch { .. })
        ));
        assert!(check_host("usa.gov", "www.usa.gov").is_err());
    }

    #[test]
    fn rejects_files_that_are_not_oathcap() {
        assert!(matches!(
            Capture::from_bytes(b"<html>"),
            Err(ProofError::NotOathcap)
        ));
        assert!(matches!(
            Capture::from_bytes(b"OATHCAP\0"),
            Err(ProofError::Truncated)
        ));
        let mut future = MAGIC.to_vec();
        future.extend_from_slice(&5u16.to_be_bytes());
        assert!(matches!(
            Capture::from_bytes(&future),
            Err(ProofError::UnsupportedVersion(5))
        ));
        let mut short = MAGIC.to_vec();
        short.extend_from_slice(&2u16.to_be_bytes());
        short.extend_from_slice(&100u32.to_be_bytes());
        short.extend_from_slice(&[0; 10]);
        assert!(matches!(
            Capture::from_bytes(&short),
            Err(ProofError::Truncated)
        ));
        let mut garbage = MAGIC.to_vec();
        garbage.extend_from_slice(&1u16.to_be_bytes());
        garbage.extend_from_slice(&[0xff; 16]);
        assert!(matches!(
            Capture::from_bytes(&garbage),
            Err(ProofError::Corrupt(_))
        ));
    }
}
