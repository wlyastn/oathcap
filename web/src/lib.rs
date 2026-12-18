//! .oathcap verification for the browser, nothing leaves the page

use oathcap_verify::{
    key::PublicKey,
    proof::{Proof, Trust, Verified},
};
use std::error::Error;

use wasm_bindgen::prelude::*;

/// What a verified capture shows
#[wasm_bindgen(getter_with_clone)]
pub struct Report {
    pub url: String,
    /// notary time, RFC 3339
    pub time: String,
    pub status: u16,
    pub notary: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// timestamp time, RFC 3339, when the capture has one
    pub stamp_time: Option<String>,
    pub stamp_authority: Option<String>,
}

impl From<Verified> for Report {
    fn from(verified: Verified) -> Self {
        Self {
            url: verified.url,
            time: verified.time.to_rfc3339(),
            status: verified.status,
            notary: verified.notary.to_string(),
            content_type: verified.content_type,
            body: verified.body,
            stamp_time: verified.stamp.as_ref().map(|s| s.time.to_rfc3339()),
            stamp_authority: verified.stamp.map(|s| s.authority),
        }
    }
}

/// Verifies a .oathcap file against notary keys separated by whitespace or
/// commas
#[wasm_bindgen]
pub fn verify(file: &[u8], notary_keys: &str) -> Result<Report, JsError> {
    let notaries = notary_keys
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|key| !key.is_empty())
        .map(str::parse)
        .collect::<Result<Vec<PublicKey>, _>>()
        .map_err(|e| JsError::new(&e.to_string()))?;
    if notaries.is_empty() {
        return Err(JsError::new("enter the public key of a notary you trust"));
    }
    let proof = Proof::from_bytes(file).map_err(|e| JsError::new(&chain(&e)))?;
    let verified = proof
        .verify(&Trust::new(notaries))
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
