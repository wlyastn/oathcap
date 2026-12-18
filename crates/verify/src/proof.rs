//! The .oathcap file and its offline verification

use chrono::{DateTime, Utc};
use tlsn_attestation::{
    CryptoProvider,
    connection::ServerIdentityProofError,
    presentation::{Presentation, PresentationError, PresentationOutput},
};
use tlsn_core::{
    transcript::{Transcript, TranscriptProofError},
    webpki::{RootCertStore, ServerCertVerifier},
};
use tlsn_formats::http::{Header, HttpTranscript};

use sha2::{Digest, Sha256};

use crate::{
    key::PublicKey,
    timestamp::{self, Stamp, TimestampError, TsaRoots},
};

const MAGIC: &[u8; 8] = b"OATHCAP\0";
/// 1: presentation only. 2: length-prefixed presentation, then an optional
/// RFC 3161 token over its SHA-256.
const VERSION: u16 = 2;

/// A timestamp may precede the notary's time by this much before the two
/// are taken to conflict, to allow for ordinary clock error
const CLOCK_TOLERANCE_SECS: i64 = 300;

/// Everything a verifier chooses to trust
pub struct Trust {
    pub notaries: Vec<PublicKey>,
    /// roots for the website's certificate
    pub tls_roots: RootCertStore,
    pub tsa_roots: TsaRoots,
}

impl Trust {
    /// Mozilla's website roots and the bundled timestamp root
    pub fn new(notaries: Vec<PublicKey>) -> Self {
        Self {
            notaries,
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

/// Names the presentation failures a reader can act on. TLSNotary keeps the
/// kind private, so it's read from the type of the source error.
fn presentation_error(error: &PresentationError) -> ProofError {
    let source = std::error::Error::source(error);
    if source.is_some_and(<dyn std::error::Error>::is::<TranscriptProofError>) {
        ProofError::Edited
    } else if let Some(identity) = source.and_then(|s| s.downcast_ref::<ServerIdentityProofError>())
    {
        ProofError::UntrustedServer(identity.to_string())
    } else {
        ProofError::Invalid(error.to_string())
    }
}

impl Proof {
    pub fn new(presentation: Presentation) -> Self {
        let encoded = bincode::serialize(&presentation).expect("presentation serializes");
        Self {
            presentation,
            encoded,
            timestamp: None,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let len = u32::try_from(self.encoded.len()).expect("presentation under 4 GiB");
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.encoded);
        out.extend(self.timestamp.iter().flatten());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or(ProofError::NotOathcap)?;
        let (version, rest) = rest.split_first_chunk::<2>().ok_or(ProofError::Truncated)?;
        let (encoded, timestamp) = match u16::from_be_bytes(*version) {
            1 => (rest, None),
            2 => {
                let (len, rest) = rest.split_first_chunk::<4>().ok_or(ProofError::Truncated)?;
                let len = u32::from_be_bytes(*len) as usize;
                let (encoded, token) = rest.split_at_checked(len).ok_or(ProofError::Truncated)?;
                (encoded, (!token.is_empty()).then(|| token.to_vec()))
            }
            other => return Err(ProofError::UnsupportedVersion(other)),
        };
        Ok(Self {
            presentation: bincode::deserialize(encoded)?,
            encoded: encoded.to_vec(),
            timestamp,
        })
    }

    /// Hex public key of the notary that signed this proof
    pub fn notary(&self) -> String {
        hex::encode(&self.presentation.verifying_key().data)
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
            .find(|key| key.matches(self.presentation.verifying_key()))
            .cloned()
            .ok_or_else(|| ProofError::UntrustedNotary(self.notary()))?;
        let stamp = self
            .timestamp
            .as_deref()
            .map(|token| timestamp::verify(token, &self.digest(), &trust.tsa_roots))
            .transpose()?;

        let provider = CryptoProvider {
            cert: ServerCertVerifier::new(&trust.tls_roots)
                .map_err(|e| ProofError::Invalid(e.to_string()))?,
            ..Default::default()
        };
        let PresentationOutput {
            server_name,
            connection_info,
            transcript,
            ..
        } = self
            .presentation
            .verify(&provider)
            .map_err(|e| presentation_error(&e))?;

        let server = server_name
            .ok_or_else(|| ProofError::Invalid("server identity not proven".into()))?
            .to_string();
        let transcript = transcript.ok_or(ProofError::Redacted)?;
        if !transcript.is_complete() {
            return Err(ProofError::Redacted);
        }
        let request = transcript
            .sent_unsafe(transcript.len_sent())
            .map_err(|e| ProofError::Invalid(e.to_string()))?;
        let response = transcript
            .received_unsafe(transcript.len_received())
            .map_err(|e| ProofError::Invalid(e.to_string()))?;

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
        let time = i64::try_from(connection_info.time)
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
        let verified = Proof::from_bytes(USAGOV).unwrap().verify(&trust()).unwrap();
        assert_eq!(verified.url, "https://www.usa.gov/");
        assert_eq!(verified.status, 200);
        assert_eq!(verified.body.len(), 47765);
        let stamp = verified.stamp.expect("capture is stamped");
        assert!(stamp.authority.contains("DigiCert"));
        assert!(stamp.time >= verified.time);
    }

    #[test]
    fn a_cut_short_file_says_so() {
        for len in [9, 12, 100, 30_000, USAGOV.len() - 7000] {
            let result = Proof::from_bytes(&USAGOV[..len]);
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
            Proof::from_bytes(b"<html>"),
            Err(ProofError::NotOathcap)
        ));
        assert!(matches!(
            Proof::from_bytes(b"OATHCAP\0"),
            Err(ProofError::Truncated)
        ));
        let mut future = MAGIC.to_vec();
        future.extend_from_slice(&3u16.to_be_bytes());
        assert!(matches!(
            Proof::from_bytes(&future),
            Err(ProofError::UnsupportedVersion(3))
        ));
        let mut short = MAGIC.to_vec();
        short.extend_from_slice(&VERSION.to_be_bytes());
        short.extend_from_slice(&100u32.to_be_bytes());
        short.extend_from_slice(&[0; 10]);
        assert!(matches!(
            Proof::from_bytes(&short),
            Err(ProofError::Truncated)
        ));
        let mut garbage = MAGIC.to_vec();
        garbage.extend_from_slice(&1u16.to_be_bytes());
        garbage.extend_from_slice(&[0xff; 16]);
        assert!(matches!(
            Proof::from_bytes(&garbage),
            Err(ProofError::Corrupt(_))
        ));
    }
}
