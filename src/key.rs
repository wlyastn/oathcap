//! Notary keys: secp256r1, stored and shown as hex

use std::{fmt, fs::OpenOptions, io::Write, path::Path, str::FromStr};

use tlsn::attestation::signing::{KeyAlgId, Secp256r1Signer, Signer, VerifyingKey};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("not a valid secp256r1 {0} key")]
    Invalid(&'static str),
    #[error("no randomness available: {0}")]
    Random(getrandom::Error),
    #[error("{path}: {source}")]
    File {
        path: String,
        source: std::io::Error,
    },
}

/// Secret key a notary signs attestations with
pub struct SigningKey([u8; 32]);

impl SigningKey {
    pub fn generate() -> Result<Self, KeyError> {
        loop {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).map_err(KeyError::Random)?;
            // a random scalar is out of range with probability about 2^-32
            if Secp256r1Signer::new(&bytes).is_ok() {
                return Ok(Self(bytes));
            }
        }
    }

    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        let bytes: [u8; 32] = hex::decode(text.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(KeyError::Invalid("secret"))?;
        Secp256r1Signer::new(&bytes).map_err(|_| KeyError::Invalid("secret"))?;
        Ok(Self(bytes))
    }

    pub fn read(path: &Path) -> Result<Self, KeyError> {
        let text = std::fs::read_to_string(path).map_err(|source| KeyError::File {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_hex(&text)
    }

    /// Writes the key to a new file readable only by the owner, never overwriting
    pub fn write_new(&self, path: &Path) -> Result<(), KeyError> {
        let file_error = |source| KeyError::File {
            path: path.display().to_string(),
            source,
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(file_error)?;
        writeln!(file, "{}", hex::encode(self.0)).map_err(file_error)
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.signer().verifying_key().data)
    }

    pub(crate) fn signer(&self) -> Secp256r1Signer {
        Secp256r1Signer::new(&self.0).expect("validated on construction")
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.public())
    }
}

/// Public key of a notary, uncompressed SEC1 bytes as TLSNotary encodes it
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub(crate) fn matches(&self, key: &VerifyingKey) -> bool {
        key.alg == KeyAlgId::P256 && key.data == self.0
    }
}

impl FromStr for PublicKey {
    type Err = KeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(text.trim()).map_err(|_| KeyError::Invalid("public"))?;
        let uncompressed = bytes.len() == 65 && bytes[0] == 4;
        uncompressed
            .then_some(Self(bytes))
            .ok_or(KeyError::Invalid("public"))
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
    fn hex_round_trip_keeps_the_public_key() {
        let key = SigningKey::generate().unwrap();
        let again = SigningKey::from_hex(&hex::encode(key.0)).unwrap();
        assert_eq!(key.public(), again.public());
        let public: PublicKey = key.public().to_string().parse().unwrap();
        assert_eq!(public, key.public());
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(SigningKey::from_hex("00").is_err());
        assert!(SigningKey::from_hex(&"00".repeat(32)).is_err());
        assert!(SigningKey::from_hex(&"ff".repeat(32)).is_err());
        assert!("02".parse::<PublicKey>().is_err());
        assert!(
            format!("04{}", "11".repeat(32))
                .parse::<PublicKey>()
                .is_err()
        );
    }

    #[test]
    fn debug_hides_the_secret() {
        let key = SigningKey::generate().unwrap();
        assert!(!format!("{key:?}").contains(&hex::encode(key.0)));
    }

    #[test]
    fn write_new_refuses_to_overwrite() {
        let dir = std::env::temp_dir().join(format!("oathcap-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notary.key");
        let _ = std::fs::remove_file(&path);
        let key = SigningKey::generate().unwrap();
        key.write_new(&path).unwrap();
        assert!(key.write_new(&path).is_err());
        assert_eq!(SigningKey::read(&path).unwrap().public(), key.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
