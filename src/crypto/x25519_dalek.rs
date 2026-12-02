//! X25519 with [`x25519_dalek`].

use crate::PublicKey;
use zeroize::Zeroizing;

/// An X25519 private key, zeroized on drop.
#[derive(Clone)]
pub(crate) struct X25519Secret(x25519_dalek::StaticSecret);

impl X25519Secret {
    pub(crate) fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(x25519_dalek::StaticSecret::from(*bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Computes the public key, which costs a base-point multiplication.
    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey::from(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }

    /// Returns the shared secret with `public`, or `None` if it is all zeros because `public` is
    /// a low-order point.
    #[expect(
        clippy::disallowed_methods,
        reason = "Called through the validating `dh` wrapper."
    )]
    pub(crate) fn diffie_hellman(&self, public: &PublicKey) -> Option<Zeroizing<[u8; 32]>> {
        let shared = self
            .0
            .diffie_hellman(&x25519_dalek::PublicKey::from(public.to_bytes()));

        shared
            .was_contributory()
            .then(|| Zeroizing::new(shared.to_bytes()))
    }
}
