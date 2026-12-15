//! The .oathcap file and its offline verification

use chrono::{DateTime, Utc};
use tlsn::{
    attestation::{
        CryptoProvider,
        presentation::{Presentation, PresentationOutput},
    },
    transcript::Transcript,
    verifier::ServerCertVerifier,
    webpki::RootCertStore,
};
use tlsn_formats::http::{Header, HttpTranscript};

use crate::key::PublicKey;

const MAGIC: &[u8; 8] = b"OATHCAP\0";
const VERSION: u16 = 1;

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    #[error("not an oathcap file")]
    NotOathcap,
    #[error("oathcap file version {0} is not supported, this build reads version {VERSION}")]
    UnsupportedVersion(u16),
    #[error("corrupt oathcap file: {0}")]
    Corrupt(#[from] bincode::Error),
    #[error("signed by notary {0}, which is not one of the keys you trust")]
    UntrustedNotary(String),
    #[error("proof is invalid: {0}")]
    Invalid(String),
    #[error("proof leaves part of the transcript redacted, which this version can't show")]
    Redacted,
    #[error("transcript is not a single HTTP request and response: {0}")]
    NotHttp(String),
    #[error("request was for host {host} but the TLS session was with {server}")]
    HostMismatch { server: String, host: String },
}

/// A notarized capture, as stored in a .oathcap file
pub struct Proof(Presentation);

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
}

impl Proof {
    pub(crate) fn new(presentation: Presentation) -> Self {
        Self(presentation)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend(bincode::serialize(&self.0).expect("presentation serializes"));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or(ProofError::NotOathcap)?;
        let (version, body) = rest.split_at_checked(2).ok_or(ProofError::NotOathcap)?;
        let version = u16::from_be_bytes([version[0], version[1]]);
        if version != VERSION {
            return Err(ProofError::UnsupportedVersion(version));
        }
        Ok(Self(bincode::deserialize(body)?))
    }

    /// Hex public key of the notary that signed this proof
    pub fn notary(&self) -> String {
        hex::encode(&self.0.verifying_key().data)
    }

    /// Checks the proof against the trusted notary keys and the given CA roots
    pub fn verify(
        self,
        trusted: &[PublicKey],
        roots: &RootCertStore,
    ) -> Result<Verified, ProofError> {
        let notary = trusted
            .iter()
            .find(|key| key.matches(self.0.verifying_key()))
            .cloned()
            .ok_or_else(|| ProofError::UntrustedNotary(self.notary()))?;

        let provider = CryptoProvider {
            cert: ServerCertVerifier::new(roots).map_err(|e| ProofError::Invalid(e.to_string()))?,
            ..Default::default()
        };
        let PresentationOutput {
            server_name,
            connection_info,
            transcript,
            ..
        } = self
            .0
            .verify(&provider)
            .map_err(|e| ProofError::Invalid(e.to_string()))?;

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

        Ok(Verified {
            url: format!("https://{host}{}", req.request.target.as_str()),
            time,
            status,
            notary,
            request,
            response,
            body,
            content_type,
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
            Err(ProofError::NotOathcap)
        ));
        let mut future = MAGIC.to_vec();
        future.extend_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            Proof::from_bytes(&future),
            Err(ProofError::UnsupportedVersion(2))
        ));
        let mut garbage = MAGIC.to_vec();
        garbage.extend_from_slice(&VERSION.to_be_bytes());
        garbage.extend_from_slice(&[0xff; 16]);
        assert!(matches!(
            Proof::from_bytes(&garbage),
            Err(ProofError::Corrupt(_))
        ));
    }
}
