//! X25519 with [`aws_lc_rs`], whose assembly is about twice as fast as `x25519-dalek`.

use crate::PublicKey;
use alloc::sync::Arc;
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use zeroize::Zeroizing;

/// An X25519 private key with its public key.
///
/// `aws-lc` computes the public key when it loads a private key, so keeping it costs nothing.
#[derive(Clone)]
pub(crate) struct X25519Secret {
    bytes: Zeroizing<[u8; 32]>,
    key: Arc<PrivateKey>,
    public: PublicKey,
}

impl X25519Secret {
    pub(crate) fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        let key = PrivateKey::from_private_key(&X25519, &*bytes)
            .expect("any 32 bytes are an X25519 private key");
        let public = key
            .compute_public_key()
            .expect("the public key of a loaded X25519 key is known");
        let public = <[u8; 32]>::try_from(public.as_ref())
            .expect("X25519 public keys are 32 bytes")
            .into();

        Self {
            bytes,
            key: Arc::new(key),
            public,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Returns the shared secret with `public`, or `None` if it is all zeros because `public` is
    /// a low-order point.
    ///
    /// `aws-lc` fails the agreement for an all-zero shared secret, and any 32 bytes parse as an
    /// X25519 public key, so a failure means exactly that.
    pub(crate) fn diffie_hellman(&self, public: &PublicKey) -> Option<Zeroizing<[u8; 32]>> {
        agree(
            &self.key,
            UnparsedPublicKey::new(&X25519, public.as_bytes()),
            (),
            |shared| Ok(Zeroizing::new(shared.try_into().map_err(|_| ())?)),
        )
        .ok()
    }
}
