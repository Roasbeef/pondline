//! BIP 340 Schnorr signatures over secp256k1, for the `primitives` package.
//!
//! OTP's `crypto` has no Schnorr signature on any curve, so the classical
//! half of Pondline's hybrid signature comes from here (ADR-021). This crate
//! holds no cryptography of its own. It checks sizes, calls libsecp256k1
//! through the `secp256k1` crate, and converts the result.
//!
//! Three pure functions cross the boundary. The same inputs always give the
//! same output, because a crypto operation must never advance hidden state
//! (`docs/spec.md` section 5.3). What libsecp256k1 does keep is the blinding
//! of its context, which the crate seeds again after every signature. It hides
//! the secret's arithmetic from timing and changes no result. Every call is far below the
//! millisecond a NIF may spend on a normal scheduler: the longest input the
//! protocol signs is a handshake transcript of about 14 KB.
//!
//! Failures return `{error, nil}` or `false` and never carry an input, since
//! the inputs include secret keys.

use rustler::{Binary, Encoder, Env, NewBinary, Term};
use secp256k1::{schnorr, Keypair, SecretKey, XOnlyPublicKey};

mod atoms {
    rustler::atoms! { ok, error, nil }
}

/// `{ok, Bytes}`, or `{error, nil}` when there is nothing to return.
fn answer<'a>(env: Env<'a>, bytes: Option<&[u8]>) -> Term<'a> {
    match bytes {
        Some(bytes) => {
            let mut binary = NewBinary::new(env, bytes.len());
            binary.as_mut_slice().copy_from_slice(bytes);
            (atoms::ok(), Binary::from(binary)).encode(env)
        }
        None => (atoms::error(), atoms::nil()).encode(env),
    }
}

/// The key pair of a 32-byte secret, or nothing when the secret has another
/// size, is zero, or is not below the group order.
fn keypair(secret: &[u8]) -> Option<Keypair> {
    let bytes: [u8; 32] = secret.try_into().ok()?;
    let mut secret = SecretKey::from_secret_bytes(bytes).ok()?;
    let pair = Keypair::from_secret_key(&secret);
    secret.non_secure_erase();
    Some(pair)
}

/// The 32-byte x-only public key of a secret (BIP 340, `PubKey(sk)`).
#[rustler::nif]
fn public<'a>(env: Env<'a>, secret: Binary) -> Term<'a> {
    let public = keypair(secret.as_slice()).map(|mut pair| {
        let bytes = pair.x_only_public_key().0.to_byte_array();
        pair.non_secure_erase();
        bytes
    });

    answer(env, public.as_ref().map(|bytes| bytes.as_slice()))
}

/// The 64-byte signature of a message of any length (BIP 340, `Sign`).
///
/// `aux` is the 32 bytes of auxiliary randomness. The caller supplies it, so
/// production passes fresh bytes from the CSPRNG and the simulation passes
/// bytes that replay. A repeated `aux` is safe: the nonce also depends on
/// the secret and the message.
#[rustler::nif]
fn sign<'a>(env: Env<'a>, secret: Binary, message: Binary, aux: Binary) -> Term<'a> {
    let signature = match (keypair(secret.as_slice()), aux.as_slice().try_into()) {
        (Some(mut pair), Ok(aux)) => {
            let aux: [u8; 32] = aux;
            let signature = schnorr::sign_with_aux_rand(message.as_slice(), &pair, &aux);
            pair.non_secure_erase();
            Some(signature.to_byte_array())
        }
        _ => None,
    };

    answer(env, signature.as_ref().map(|bytes| bytes.as_slice()))
}

/// Whether a signature is valid (BIP 340, `Verify`). A key that is not the
/// x coordinate of a point, or an input of the wrong size, is `false`.
#[rustler::nif]
fn verify(public: Binary, message: Binary, signature: Binary) -> bool {
    let key = public
        .as_slice()
        .try_into()
        .ok()
        .and_then(|bytes: [u8; 32]| XOnlyPublicKey::from_byte_array(bytes).ok());
    let signature: Option<[u8; 64]> = signature.as_slice().try_into().ok();

    match (key, signature) {
        (Some(key), Some(signature)) => {
            let signature = schnorr::Signature::from_byte_array(signature);
            schnorr::verify(&signature, message.as_slice(), &key).is_ok()
        }
        _ => false,
    }
}

rustler::init!("primitives_schnorr_nif");
