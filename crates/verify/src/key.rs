//! Notary public keys: secp256r1, shown as hex

use std::{fmt, str::FromStr};

use tlsn_attestation::signing::{KeyAlgId, VerifyingKey};

#[derive(Debug, thiserror::Error)]
#[error("not a valid secp256r1 public key")]
pub struct InvalidPublicKey;

/// Public key of a notary, uncompressed SEC1 bytes as TLSNotary encodes it
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_sec1(bytes: Vec<u8>) -> Result<Self, InvalidPublicKey> {
        let uncompressed = bytes.len() == 65 && bytes[0] == 4;
        uncompressed.then_some(Self(bytes)).ok_or(InvalidPublicKey)
    }

    pub(crate) fn matches(&self, key: &VerifyingKey) -> bool {
        key.alg == KeyAlgId::P256 && key.data == self.0
    }
}

impl FromStr for PublicKey {
    type Err = InvalidPublicKey;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_sec1(hex::decode(text.trim()).map_err(|_| InvalidPublicKey)?)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_uncompressed_keys() {
        let key = format!("04{}", "11".repeat(64));
        assert_eq!(key.parse::<PublicKey>().unwrap().to_string(), key);
        assert!("02".parse::<PublicKey>().is_err());
        assert!("zz".parse::<PublicKey>().is_err());
        assert!(
            format!("04{}", "11".repeat(32))
                .parse::<PublicKey>()
                .is_err()
        );
        assert!(
            format!("02{}", "11".repeat(64))
                .parse::<PublicKey>()
                .is_err()
        );
    }
}
