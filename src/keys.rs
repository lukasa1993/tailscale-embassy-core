//! Typed machine/node key material and storage lifecycle.

use core::fmt;

use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Rng, RngError, Storage};

const KEY_BYTES: usize = 32;
const HEX_BYTES: usize = KEY_BYTES * 2;

macro_rules! public_key {
    ($name:ident, $prefix:literal) => {
        #[doc = concat!("A Tailscale ", $prefix, " public key.")]
        #[derive(Clone, Copy, Eq, Hash, PartialEq)]
        pub struct $name([u8; KEY_BYTES]);

        impl $name {
            /// Construct from raw X25519 public bytes.
            pub const fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
                Self(bytes)
            }

            /// Return the raw public bytes.
            pub const fn as_bytes(&self) -> &[u8; KEY_BYTES] {
                &self.0
            }

            /// Write the canonical prefixed lowercase-hex representation.
            pub fn write_prefixed(&self, out: &mut [u8]) -> Result<usize, KeyFormatError> {
                write_prefixed($prefix.as_bytes(), &self.0, out)
            }

            /// Parse a canonical prefixed lowercase-hex representation.
            pub fn parse(value: &str) -> Result<Self, KeyFormatError> {
                parse_prefixed(value, $prefix).map(Self)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    };
}

macro_rules! private_key {
    ($name:ident, $public:ident) => {
        #[doc = concat!("Private key corresponding to [`", stringify!($public), "`].")]
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; KEY_BYTES]);

        impl $name {
            /// Construct from persisted raw private bytes.
            pub const fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
                Self(bytes)
            }

            /// Generate a key using the mandatory caller entropy source.
            pub fn generate(rng: &mut impl Rng) -> Result<Self, RngError> {
                let mut bytes = [0u8; KEY_BYTES];
                rng.fill(&mut bytes)?;
                Ok(Self(bytes))
            }

            /// Derive the corresponding public key.
            pub fn public(&self) -> $public {
                let secret = StaticSecret::from(self.0);
                $public::from_bytes(X25519Public::from(&secret).to_bytes())
            }

            /// Expose raw private bytes for a protected storage backend.
            ///
            /// Callers must not format, log, or retain the returned value longer
            /// than required by the storage transaction.
            pub const fn storage_bytes(&self) -> &[u8; KEY_BYTES] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(REDACTED)"))
            }
        }
    };
}

public_key!(MachinePublicKey, "mkey:");
public_key!(NodePublicKey, "nodekey:");
public_key!(DiscoPublicKey, "discokey:");
private_key!(MachinePrivateKey, MachinePublicKey);
private_key!(NodePrivateKey, NodePublicKey);
private_key!(DiscoPrivateKey, DiscoPublicKey);

/// Persisted identity keys.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct KeySet {
    /// Long-lived control-plane machine identity.
    pub machine: MachinePrivateKey,
    /// WireGuard/DERP node identity.
    pub node: NodePrivateKey,
}

impl KeySet {
    /// Generate both keys from one caller-owned CSPRNG.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, RngError> {
        Ok(Self {
            machine: MachinePrivateKey::generate(rng)?,
            node: NodePrivateKey::generate(rng)?,
        })
    }

    /// Load the atomic key set or generate and persist it on first boot.
    pub async fn load_or_generate<S: Storage>(
        storage: &mut S,
        rng: &mut impl Rng,
    ) -> Result<Self, KeyLifecycleError<S::Error>> {
        if let Some(keys) = storage
            .load_keys()
            .await
            .map_err(KeyLifecycleError::Storage)?
        {
            return Ok(keys);
        }

        let keys = Self::generate(rng).map_err(KeyLifecycleError::Entropy)?;
        storage
            .store_keys(&keys)
            .await
            .map_err(KeyLifecycleError::Storage)?;
        Ok(keys)
    }
}

/// Key loading/generation failure.
#[derive(Debug, Eq, PartialEq)]
pub enum KeyLifecycleError<E> {
    /// Persistent storage failed.
    Storage(E),
    /// Secure entropy was unavailable.
    Entropy(RngError),
}

/// Public-key text encoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyFormatError {
    /// The destination buffer is too small.
    BufferTooSmall,
    /// The textual prefix does not match the key type.
    Prefix,
    /// The hexadecimal key has the wrong length.
    Length,
    /// A non-lowercase-hex byte was found.
    Hex,
}

fn write_prefixed(
    prefix: &[u8],
    key: &[u8; KEY_BYTES],
    out: &mut [u8],
) -> Result<usize, KeyFormatError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let required = prefix.len() + HEX_BYTES;
    if out.len() < required {
        return Err(KeyFormatError::BufferTooSmall);
    }
    out[..prefix.len()].copy_from_slice(prefix);
    for (i, byte) in key.iter().copied().enumerate() {
        out[prefix.len() + i * 2] = HEX[(byte >> 4) as usize];
        out[prefix.len() + i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    Ok(required)
}

fn parse_prefixed(value: &str, prefix: &str) -> Result<[u8; KEY_BYTES], KeyFormatError> {
    let encoded = value.strip_prefix(prefix).ok_or(KeyFormatError::Prefix)?;
    if encoded.len() != HEX_BYTES {
        return Err(KeyFormatError::Length);
    }
    let mut key = [0u8; KEY_BYTES];
    for (i, pair) in encoded.as_bytes().chunks_exact(2).enumerate() {
        key[i] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Ok(key)
}

fn hex_nibble(byte: u8) -> Result<u8, KeyFormatError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(KeyFormatError::Hex),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_key_roundtrip() {
        let key = NodePublicKey::from_bytes([0xab; 32]);
        let mut text = [0u8; 72];
        let len = key.write_prefixed(&mut text).unwrap();
        let text = core::str::from_utf8(&text[..len]).unwrap();
        assert_eq!(text.len(), 72);
        assert_eq!(NodePublicKey::parse(text).unwrap(), key);
        assert!(matches!(
            NodePublicKey::parse("mkey:abab"),
            Err(KeyFormatError::Prefix)
        ));
    }
}
