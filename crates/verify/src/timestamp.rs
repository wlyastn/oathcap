//! RFC 3161 timestamps: a third party's signed statement that some data
//! existed at a given time, so a capture's time doesn't rest on the notary's
//! clock alone

use chrono::{DateTime, Utc};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use const_oid::ObjectIdentifier;
use der::{Any, Decode, Encode, Sequence, asn1::OctetString};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::AlgorithmIdentifierOwned;
use webpki::{EndEntityCert, KeyUsage, ring as algs};
use x509_cert::{Certificate, ext::pkix::SubjectKeyIdentifier};
use x509_tsp::TstInfo;

/// DigiCert Trusted Root G4, SHA-256 fingerprint
/// 552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988.
/// Not in Mozilla's TLS store, which only covers website certificates.
const DIGICERT_ROOT: &[u8] = include_bytes!("roots/digicert-trusted-root-g4.der");

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const ID_SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// id-kp-timeStamping, 1.3.6.1.5.5.7.3.8, as DER content bytes
const KP_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

#[derive(Debug, thiserror::Error)]
pub enum TimestampError {
    #[error("malformed timestamp: {0}")]
    Malformed(String),
    #[error("timestamp is for different data")]
    WrongData,
    #[error("timestamp signature is invalid")]
    BadSignature,
    #[error("timestamp signer is not a trusted timestamp authority: {0}")]
    Untrusted(String),
    #[error("timestamp uses {0}, which isn't supported")]
    Unsupported(String),
}

impl From<der::Error> for TimestampError {
    fn from(e: der::Error) -> Self {
        Self::Malformed(e.to_string())
    }
}

/// Roots a timestamp authority's chain must end at
pub struct TsaRoots(Vec<TrustAnchor<'static>>);

impl TsaRoots {
    /// The bundled DigiCert root plus any extra DER certificates
    pub fn with(extra: &[Vec<u8>]) -> Result<Self, TimestampError> {
        std::iter::once(DIGICERT_ROOT)
            .chain(extra.iter().map(Vec::as_slice))
            .map(|der| {
                webpki::anchor_from_trusted_cert(&CertificateDer::from(der))
                    .map(|anchor| anchor.to_owned())
                    .map_err(|e| TimestampError::Malformed(format!("root certificate: {e:?}")))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl Default for TsaRoots {
    fn default() -> Self {
        Self::with(&[]).expect("bundled root parses")
    }
}

/// What a valid timestamp establishes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub time: DateTime<Utc>,
    /// subject of the certificate that signed it
    pub authority: String,
}

/// Nonce a token answers, to match it to its request
pub fn nonce(token: &[u8]) -> Result<Option<Vec<u8>>, TimestampError> {
    Ok(tst_info(&signed_data(token)?)?
        .nonce
        .map(|n| n.as_bytes().to_vec()))
}

/// Checks a token covers `digest` and was signed by a timestamp authority
/// whose chain ends at one of `roots`
pub fn verify(token: &[u8], digest: &[u8; 32], roots: &TsaRoots) -> Result<Stamp, TimestampError> {
    let content = signed_data(token)?;
    let info = tst_info(&content)?;
    if info.message_imprint.hash_algorithm.oid != SHA256 {
        return Err(TimestampError::Unsupported(
            info.message_imprint.hash_algorithm.oid.to_string(),
        ));
    }
    if info.message_imprint.hashed_message.as_bytes() != digest {
        return Err(TimestampError::WrongData);
    }

    let [signer] = content.signer_infos.0.as_slice() else {
        return Err(TimestampError::Malformed(
            "expected exactly one signer".into(),
        ));
    };
    let certs = certificates(&content)?;
    let (signer_cert, signer_der) = certs
        .iter()
        .find(|(cert, _)| identifies(&signer.sid, cert))
        .ok_or_else(|| TimestampError::Malformed("signer certificate missing".into()))?;

    check_signed_attributes(signer, &content, signer_der)?;
    check_signature(signer, signer_der)?;

    let time = info.gen_time.to_unix_duration();
    let end_entity = CertificateDer::from(signer_der.as_slice());
    let end_entity = EndEntityCert::try_from(&end_entity)
        .map_err(|e| TimestampError::Malformed(format!("{e:?}")))?;
    let intermediates: Vec<_> = certs
        .iter()
        .map(|(_, der)| CertificateDer::from(der.as_slice()))
        .collect();
    // chain is checked as of the stamp's own time, so it stays valid after
    // the authority's certificate expires
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &roots.0,
            &intermediates,
            UnixTime::since_unix_epoch(time),
            KeyUsage::required(KP_TIME_STAMPING),
            None,
            None,
        )
        .map_err(|e| TimestampError::Untrusted(format!("{e:?}")))?;

    let time = i64::try_from(time.as_secs())
        .ok()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .ok_or_else(|| TimestampError::Malformed("time out of range".into()))?;
    Ok(Stamp {
        time,
        authority: signer_cert.tbs_certificate.subject.to_string(),
    })
}

fn signed_data(token: &[u8]) -> Result<SignedData, TimestampError> {
    let info = ContentInfo::from_der(token)?;
    if info.content_type != ID_SIGNED_DATA {
        return Err(TimestampError::Malformed("not CMS signed data".into()));
    }
    Ok(info.content.decode_as()?)
}

fn tst_info(content: &SignedData) -> Result<TstInfo, TimestampError> {
    let encap = &content.encap_content_info;
    if encap.econtent_type != ID_CT_TST_INFO {
        return Err(TimestampError::Malformed("content is not TSTInfo".into()));
    }
    Ok(TstInfo::from_der(econtent(content)?)?)
}

/// DER bytes of the `TSTInfo`, as the signature covers them
fn econtent(content: &SignedData) -> Result<&[u8], TimestampError> {
    let econtent = content
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| TimestampError::Malformed("no TSTInfo".into()))?;
    Ok(econtent
        .decode_as::<der::asn1::OctetStringRef<'_>>()?
        .as_bytes())
}

fn certificates(content: &SignedData) -> Result<Vec<(Certificate, Vec<u8>)>, TimestampError> {
    content
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert),
            CertificateChoices::Other(_) => None,
        })
        .map(|cert| Ok((cert.clone(), cert.to_der()?)))
        .collect()
}

fn identifies(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == tbs.issuer && id.serial_number == tbs.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs
            .extensions
            .iter()
            .flatten()
            .filter(|ext| ext.extn_id == ID_SUBJECT_KEY_IDENTIFIER)
            .filter_map(|ext| SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok())
            .any(|ski| ski == *id),
    }
}

/// The signature covers the signed attributes, which must in turn pin the
/// `TSTInfo` and, when present, the signer's certificate
fn check_signed_attributes(
    signer: &SignerInfo,
    content: &SignedData,
    signer_der: &[u8],
) -> Result<(), TimestampError> {
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| TimestampError::Malformed("no signed attributes".into()))?;
    let value = |oid: ObjectIdentifier| {
        attrs
            .iter()
            .find(|a| a.oid == oid)
            .and_then(|a| a.values.iter().next())
    };

    let content_type = value(ID_CONTENT_TYPE)
        .ok_or_else(|| TimestampError::Malformed("no content type attribute".into()))?
        .decode_as::<ObjectIdentifier>()?;
    if content_type != ID_CT_TST_INFO {
        return Err(TimestampError::Malformed(
            "content type attribute mismatch".into(),
        ));
    }

    let message_digest = value(ID_MESSAGE_DIGEST)
        .ok_or_else(|| TimestampError::Malformed("no message digest attribute".into()))?
        .decode_as::<OctetString>()?;
    if message_digest.as_bytes() != hash(&signer.digest_alg, econtent(content)?)?.as_slice() {
        return Err(TimestampError::BadSignature);
    }

    if let Some(signing_cert) = value(ID_SIGNING_CERTIFICATE_V2) {
        let signing_cert = signing_cert.decode_as::<SigningCertificateV2>()?;
        let first = signing_cert
            .certs
            .first()
            .ok_or_else(|| TimestampError::Malformed("empty signing certificate".into()))?;
        let alg = first
            .hash_algorithm
            .clone()
            .unwrap_or(AlgorithmIdentifierOwned {
                oid: SHA256,
                parameters: None,
            });
        if first.cert_hash.as_bytes() != hash(&alg, signer_der)?.as_slice() {
            return Err(TimestampError::Malformed(
                "signing certificate attribute names another certificate".into(),
            ));
        }
    }
    Ok(())
}

fn check_signature(signer: &SignerInfo, signer_der: &[u8]) -> Result<(), TimestampError> {
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| TimestampError::Malformed("no signed attributes".into()))?;
    // signed as a SET OF, not with the [0] tag it carries inside SignerInfo
    let message = attrs.to_der()?;
    let digest = signer.digest_alg.oid;
    let sig_alg = signer.signature_algorithm.oid;
    let candidates: &[&dyn SignatureVerificationAlgorithm] = match (sig_alg, digest) {
        (RSA_ENCRYPTION | SHA256_WITH_RSA, SHA256) => &[algs::RSA_PKCS1_2048_8192_SHA256],
        (RSA_ENCRYPTION | SHA384_WITH_RSA, SHA384) => &[algs::RSA_PKCS1_2048_8192_SHA384],
        (RSA_ENCRYPTION | SHA512_WITH_RSA, SHA512) => &[algs::RSA_PKCS1_2048_8192_SHA512],
        (ECDSA_WITH_SHA256, SHA256) => &[algs::ECDSA_P256_SHA256, algs::ECDSA_P384_SHA256],
        (ECDSA_WITH_SHA384, SHA384) => &[algs::ECDSA_P256_SHA384, algs::ECDSA_P384_SHA384],
        _ => {
            return Err(TimestampError::Unsupported(format!(
                "signature {sig_alg} with digest {digest}"
            )));
        }
    };
    let cert = CertificateDer::from(signer_der);
    let cert =
        EndEntityCert::try_from(&cert).map_err(|e| TimestampError::Malformed(format!("{e:?}")))?;
    let signature = signer.signature.as_bytes();
    candidates
        .iter()
        .any(|alg| cert.verify_signature(*alg, &message, signature).is_ok())
        .then_some(())
        .ok_or(TimestampError::BadSignature)
}

fn hash(alg: &AlgorithmIdentifierOwned, data: &[u8]) -> Result<Vec<u8>, TimestampError> {
    Ok(match alg.oid {
        SHA256 => Sha256::digest(data).to_vec(),
        SHA384 => Sha384::digest(data).to_vec(),
        SHA512 => Sha512::digest(data).to_vec(),
        other => return Err(TimestampError::Unsupported(format!("digest {other}"))),
    })
}

/// RFC 5035 `SigningCertificateV2`
#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<Any>,
}

/// RFC 5035 `ESSCertIDv2`, the algorithm defaults to SHA-256 when absent
#[derive(Sequence)]
struct EssCertIdV2 {
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<Any>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // a real DigiCert token over SHA-256 of tests/data/stamped.bin
    const TOKEN: &[u8] = include_bytes!("../../../tests/data/digicert.tsr.token");
    const STAMPED: &[u8] = include_bytes!("../../../tests/data/stamped.bin");

    fn digest() -> [u8; 32] {
        Sha256::digest(STAMPED).into()
    }

    #[test]
    fn verifies_a_real_token() {
        let stamp = verify(TOKEN, &digest(), &TsaRoots::default()).unwrap();
        assert!(stamp.authority.contains("DigiCert"), "{}", stamp.authority);
        assert_eq!(stamp.time.to_rfc3339(), "2026-12-15T14:43:53+00:00");
    }

    #[test]
    fn rejects_other_data() {
        let mut other = digest();
        other[0] ^= 1;
        assert!(matches!(
            verify(TOKEN, &other, &TsaRoots::default()),
            Err(TimestampError::WrongData)
        ));
    }

    #[test]
    fn rejects_any_flipped_byte() {
        // every byte of the TSTInfo and signature is covered; a flip must
        // never verify, though it may fail as malformed rather than bad
        for i in (0..TOKEN.len()).step_by(7) {
            let mut token = TOKEN.to_vec();
            token[i] ^= 0x01;
            if let Ok(stamp) = verify(&token, &digest(), &TsaRoots::default()) {
                // flips inside certificate fields webpki ignores can't change
                // what was signed or when
                assert_eq!(
                    stamp,
                    verify(TOKEN, &digest(), &TsaRoots::default()).unwrap(),
                    "byte {i}"
                );
            }
        }
    }

    #[test]
    fn rejects_an_authority_outside_the_roots() {
        // a root that never issued the DigiCert timestamp chain
        let no_roots = TsaRoots(Vec::new());
        assert!(matches!(
            verify(TOKEN, &digest(), &no_roots),
            Err(TimestampError::Untrusted(_))
        ));
    }

    #[test]
    fn rejects_a_forged_signature() {
        let content = signed_data(TOKEN).unwrap();
        let signature = content.signer_infos.0.as_slice()[0]
            .signature
            .as_bytes()
            .to_vec();
        let at = TOKEN
            .windows(signature.len())
            .position(|w| w == signature)
            .unwrap();
        let mut token = TOKEN.to_vec();
        token[at + signature.len() / 2] ^= 0x01;
        assert!(matches!(
            verify(&token, &digest(), &TsaRoots::default()),
            Err(TimestampError::BadSignature)
        ));
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            verify(b"not a token", &digest(), &TsaRoots::default()),
            Err(TimestampError::Malformed(_))
        ));
    }
}
