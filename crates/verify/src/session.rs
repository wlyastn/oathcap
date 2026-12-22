//! The TLS session a notary attested, read with whichever TLSNotary version
//! signed it. The two versions share an API but sign different bytes, so
//! the same code is compiled once against each.

use crate::proof::ProofError;

/// A notary-signed TLS session, before the HTTP inside it is read
pub(crate) struct Session {
    pub server: String,
    /// seconds since the epoch, when the notary saw the session start
    pub time: u64,
    pub sent: Vec<u8>,
    pub received: Vec<u8>,
}

/// The key a presentation names as its signer
pub(crate) struct Signer<'a> {
    pub p256: bool,
    pub key: &'a [u8],
}

macro_rules! tlsn_version {
    ($module:ident, $core:ident, $attestation:ident) => {
        pub(crate) mod $module {
            use $attestation::{
                CryptoProvider,
                connection::ServerIdentityProofError,
                presentation::{Presentation as Signed, PresentationError, PresentationOutput},
                signing::KeyAlgId,
            };
            use $core::{
                transcript::TranscriptProofError,
                webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
            };

            use super::{ProofError, Session, Signer};

            pub(crate) struct Presentation(Signed);

            impl From<Signed> for Presentation {
                fn from(signed: Signed) -> Self {
                    Self(signed)
                }
            }

            impl Presentation {
                pub(crate) fn decode(bytes: &[u8]) -> Result<Self, bincode::Error> {
                    bincode::deserialize(bytes).map(Self)
                }

                pub(crate) fn signer(&self) -> Signer<'_> {
                    let key = self.0.verifying_key();
                    Signer {
                        p256: key.alg == KeyAlgId::P256,
                        key: &key.data,
                    }
                }

                /// Checks the notary's signature and the website's certificate
                /// against `roots`, and that the whole transcript is revealed
                pub(crate) fn verify(
                    self,
                    roots: &tlsn_core::webpki::RootCertStore,
                ) -> Result<Session, ProofError> {
                    let roots = RootCertStore {
                        roots: roots
                            .roots
                            .iter()
                            .map(|c| CertificateDer(c.0.clone()))
                            .collect(),
                    };
                    let provider = CryptoProvider {
                        cert: ServerCertVerifier::new(&roots)
                            .map_err(|e| ProofError::Invalid(e.to_string()))?,
                        ..Default::default()
                    };
                    let PresentationOutput {
                        server_name,
                        connection_info,
                        transcript,
                        ..
                    } = self.0.verify(&provider).map_err(|e| error(&e))?;

                    let server = server_name
                        .ok_or_else(|| ProofError::Invalid("server identity not proven".into()))?
                        .to_string();
                    let transcript = transcript.ok_or(ProofError::Redacted)?;
                    if !transcript.is_complete() {
                        return Err(ProofError::Redacted);
                    }
                    Ok(Session {
                        server,
                        time: connection_info.time,
                        sent: transcript
                            .sent_unsafe(transcript.len_sent())
                            .map_err(|e| ProofError::Invalid(e.to_string()))?,
                        received: transcript
                            .received_unsafe(transcript.len_received())
                            .map_err(|e| ProofError::Invalid(e.to_string()))?,
                    })
                }
            }

            /// Names the failures a reader can act on. TLSNotary keeps the
            /// kind private, so it's read from the type of the source error.
            fn error(error: &PresentationError) -> ProofError {
                let source = std::error::Error::source(error);
                if source.is_some_and(<dyn std::error::Error>::is::<TranscriptProofError>) {
                    ProofError::Edited
                } else if let Some(identity) =
                    source.and_then(|s| s.downcast_ref::<ServerIdentityProofError>())
                {
                    ProofError::UntrustedServer(identity.to_string())
                } else {
                    ProofError::Invalid(error.to_string())
                }
            }
        }
    };
}

tlsn_version!(legacy, tlsn_core_legacy, tlsn_attestation_legacy);
tlsn_version!(current, tlsn_core, tlsn_attestation);
