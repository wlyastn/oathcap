//! .oathcap verification for the browser, nothing leaves the page

use std::{error::Error, num::NonZeroUsize};

use oathcap_verify::{
    key::PublicKey,
    proof::{Capture, Trust, Verified, VerifiedCapture},
};
use wasm_bindgen::prelude::*;

/// What a verified capture shows. The page is the first trusted notary's.
#[wasm_bindgen(getter_with_clone)]
pub struct Report {
    pub url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// one per trusted notary, in file order
    pub signers: Vec<Signer>,
    /// notaries in the file that weren't trusted, not counted
    pub untrusted: Vec<String>,
    /// whether every trusted notary saw byte for byte the same body
    pub same_body: bool,
}

/// One trusted notary's part in a capture
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct Signer {
    pub notary: String,
    /// notary time, RFC 3339
    pub time: String,
    /// timestamp time, RFC 3339, when this proof has one
    pub stamp_time: Option<String>,
    pub stamp_authority: Option<String>,
}

impl From<&Verified> for Signer {
    fn from(verified: &Verified) -> Self {
        Self {
            notary: verified.notary.to_string(),
            time: verified.time.to_rfc3339(),
            stamp_time: verified.stamp.as_ref().map(|s| s.time.to_rfc3339()),
            stamp_authority: verified.stamp.as_ref().map(|s| s.authority.clone()),
        }
    }
}

impl From<VerifiedCapture> for Report {
    fn from(capture: VerifiedCapture) -> Self {
        let signers = capture.proofs.iter().map(Signer::from).collect();
        let same_body = capture.same_body();
        let primary = capture.proofs.into_iter().next().expect("never empty");
        Self {
            url: primary.url,
            status: primary.status,
            content_type: primary.content_type,
            body: primary.body,
            signers,
            untrusted: capture.untrusted,
            same_body,
        }
    }
}

/// Verifies a .oathcap file against notary keys separated by whitespace or
/// commas, `require` of which must have signed it
#[wasm_bindgen]
pub fn verify(file: &[u8], notary_keys: &str, require: usize) -> Result<Report, JsError> {
    let notaries = notary_keys
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|key| !key.is_empty())
        .map(str::parse)
        .collect::<Result<Vec<PublicKey>, _>>()
        .map_err(|e| JsError::new(&e.to_string()))?;
    if notaries.is_empty() {
        return Err(JsError::new("enter the public key of a notary you trust"));
    }
    let require = NonZeroUsize::new(require)
        .filter(|n| n.get() <= notaries.len())
        .ok_or_else(|| {
            JsError::new(&format!(
                "can't require {require} notaries out of {} keys",
                notaries.len()
            ))
        })?;
    let capture = Capture::from_bytes(file).map_err(|e| JsError::new(&chain(&e)))?;
    let verified = capture
        .verify(&Trust {
            require,
            ..Trust::new(notaries)
        })
        .map_err(|e| JsError::new(&chain(&e)))?;
    Ok(verified.into())
}

/// An error and its causes, the way the CLI prints them on one line
fn chain(error: &dyn Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    message
}
