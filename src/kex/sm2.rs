//! openEuler `sm2-sm3` key exchange implementing `SM2KAP_compute_key` from
//! `src-openeuler/openssh` (`kexsm2.c`).

use std::ops::Deref;

use byteorder::{BigEndian, ByteOrder};
use digest::Digest;
use elliptic_curve::{Generate, Group};
use elliptic_curve::ops::Reduce;
use elliptic_curve::sec1::ToSec1Point;
use log::debug;
use sm2::{FieldBytes, ProjectivePoint, PublicKey, Scalar, SecretKey, U256};
use sm3::Sm3;
use ssh_encoding::{Encode, Writer};
use zeroize::Zeroizing;

use super::{KexAlgorithm, SharedSecret as KexSharedSecret, encode_mpint};
use crate::kex::{KexAlgorithmImplementor, KexType, compute_keys};
use crate::mac;
use crate::session::Exchange;
use crate::{CryptoVec, Error, cipher, msg};

// openEuler `kexsm2.c` (`SM2KAP_compute_key`) uses raw byte values 1..=8
// repeated twice (NOT ASCII "1234567812345678") as the KAP user ID.
const KEX_SM2_ID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];

// SM2 curve (`sm2p256v1`) domain parameters in big-endian 32-byte form.
const SM2_A: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
];
const SM2_B: [u8; 32] = [
    0x28, 0xE9, 0xFA, 0x9E, 0x9D, 0x9F, 0x5E, 0x34, 0x4D, 0x5A, 0x9E, 0x4B, 0xCF, 0x65, 0x09, 0xA7,
    0xF3, 0x97, 0x89, 0xF5, 0x15, 0xAB, 0x8F, 0x92, 0xDD, 0xBC, 0xBD, 0x41, 0x4D, 0x94, 0x0E, 0x93,
];
const SM2_XG: [u8; 32] = [
    0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
    0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7,
];
const SM2_YG: [u8; 32] = [
    0xBC, 0x37, 0x36, 0xA2, 0xF4, 0xF6, 0x77, 0x9C, 0x59, 0xBD, 0xCE, 0xE3, 0x6B, 0x69, 0x21, 0x53,
    0xD0, 0xA9, 0x87, 0x7C, 0xC6, 0x2A, 0x47, 0x40, 0x02, 0xDF, 0x32, 0xE5, 0x21, 0x39, 0xF0, 0xA0,
];

pub struct Sm2Sm3KexType {}

impl KexType for Sm2Sm3KexType {
    fn make(&self) -> KexAlgorithm {
        Sm2Sm3Kex {
            local_secret: None,
            shared_secret: None,
        }
        .into()
    }
}

#[doc(hidden)]
pub struct Sm2Sm3Kex {
    local_secret: Option<SecretKey>,
    shared_secret: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for Sm2Sm3Kex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Sm2Sm3Kex {{ local_secret: [hidden], shared_secret: [hidden] }}"
        )
    }
}

/// Compute `2^127 + (x mod 2^127)` for a 32-byte big-endian affine x coordinate.
fn sm2_kap_x_bar(x_be: &[u8]) -> Scalar {
    let mut bytes = [0u8; 32];
    // Bit 127 is the MSB (0x80) of byte index 16 in a 32-byte big-endian integer.
    bytes[16] = (x_be[16] & 0x7f) | 0x80;
    bytes[17..32].copy_from_slice(&x_be[17..32]);
    let field_bytes = FieldBytes::from(bytes);
    Scalar::reduce(&U256::from_be_slice(&field_bytes))
}

/// Compute `Z = SM3(ENTL || ID || a || b || xG || yG || xA || yA)`.
fn sm2_kex_z_digest(pubkey: &PublicKey) -> Result<[u8; 32], Error> {
    let sec1 = pubkey.as_affine().to_sec1_point(false);
    let raw = sec1.as_bytes();
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(Error::Inconsistent);
    }
    let entl = ((KEX_SM2_ID.len() * 8) as u16).to_be_bytes();
    let mut hasher = Sm3::new();
    hasher.update(entl);
    hasher.update(KEX_SM2_ID);
    hasher.update(SM2_A);
    hasher.update(SM2_B);
    hasher.update(SM2_XG);
    hasher.update(SM2_YG);
    hasher.update(&raw[1..33]);
    hasher.update(&raw[33..65]);
    Ok(hasher.finalize().into())
}

/// Exact port of openEuler `kexsm2.c::SM2KAP_compute_key` for 32-byte output.
fn sm2_kap_compute_shared_secret(
    self_secret: &SecretKey,
    peer_pubkey: &PublicKey,
    is_server: bool,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let self_pubkey = self_secret.public_key();
    let self_sec1 = self_pubkey.as_affine().to_sec1_point(false);
    let peer_sec1 = peer_pubkey.as_affine().to_sec1_point(false);
    let self_raw = self_sec1.as_bytes();
    let peer_raw = peer_sec1.as_bytes();
    if self_raw.len() != 65 || peer_raw.len() != 65 {
        return Err(Error::Inconsistent);
    }

    let x_self = sm2_kap_x_bar(&self_raw[1..33]);
    let x_peer = sm2_kap_x_bar(&peer_raw[1..33]);

    // In `SM2KAP_compute_key`, the ephemeral key serves as both static and
    // ephemeral key, and the SM2 curve cofactor h is 1:
    //   t = (d_self + x_self * d_self) mod n = (1 + x_self) * d_self
    //   UorV = [t] (Q_peer + [x_peer] Q_peer) = [t * (1 + x_peer)] Q_peer
    let d_self = *self_secret.to_nonzero_scalar();
    let t = (Scalar::ONE + x_self) * d_self;
    let combined = (Scalar::ONE + x_peer) * t;
    let u_or_v = ProjectivePoint::from(peer_pubkey.as_affine()) * combined;
    if bool::from(u_or_v.is_identity()) {
        return Err(Error::Inconsistent);
    }

    let u_sec1 = u_or_v.to_affine().to_sec1_point(false);
    let u_raw = u_sec1.as_bytes();
    if u_raw.len() != 65 || u_raw[0] != 0x04 {
        return Err(Error::Inconsistent);
    }

    let (z_client, z_server) = if is_server {
        (sm2_kex_z_digest(peer_pubkey)?, sm2_kex_z_digest(&self_pubkey)?)
    } else {
        (sm2_kex_z_digest(&self_pubkey)?, sm2_kex_z_digest(peer_pubkey)?)
    };

    // GM/T 0003-2012 KDF for 32-byte output (single block, counter = 1, empty SharedInfo).
    let mut kdf = Sm3::new();
    kdf.update(&u_raw[1..65]);
    kdf.update(z_client);
    kdf.update(z_server);
    kdf.update(1u32.to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&kdf.finalize());
    Ok(out)
}

impl KexAlgorithmImplementor for Sm2Sm3Kex {
    fn skip_exchange(&self) -> bool {
        false
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        debug!("sm2-sm3 server_dh");

        let client_pubkey = {
            if payload.first() != Some(&msg::KEX_ECDH_INIT) {
                return Err(Error::Inconsistent);
            }
            if payload.len() < 5 {
                return Err(Error::Inconsistent);
            }
            let pubkey_len = BigEndian::read_u32(&payload[1..5]) as usize;
            if payload.len() < 5 + pubkey_len {
                return Err(Error::Inconsistent);
            }
            PublicKey::from_sec1_bytes(&payload[5..(5 + pubkey_len)])
                .map_err(|_| Error::Inconsistent)?
        };

        let server_secret = SecretKey::generate_from_rng(&mut rand::rng());
        let server_pubkey = server_secret.public_key();

        exchange.server_ephemeral.clear();
        exchange
            .server_ephemeral
            .extend_from_slice(server_pubkey.as_affine().to_sec1_point(false).as_bytes());

        let shared = sm2_kap_compute_shared_secret(&server_secret, &client_pubkey, true)?;
        self.shared_secret = Some(shared);
        Ok(())
    }

    fn client_dh(
        &mut self,
        client_ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), Error> {
        let client_secret = SecretKey::generate_from_rng(&mut rand::rng());
        let client_pubkey = client_secret.public_key();
        let pubkey_bytes = client_pubkey.as_affine().to_sec1_point(false);

        client_ephemeral.clear();
        client_ephemeral.extend_from_slice(pubkey_bytes.as_bytes());

        msg::KEX_ECDH_INIT.encode(writer)?;
        pubkey_bytes.as_bytes().encode(writer)?;

        self.local_secret = Some(client_secret);
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey: &[u8]) -> Result<(), Error> {
        let local_secret = self.local_secret.take().ok_or(Error::KexInit)?;
        let peer_pubkey =
            PublicKey::from_sec1_bytes(remote_pubkey).map_err(|_| Error::KexInit)?;
        self.shared_secret = Some(sm2_kap_compute_shared_secret(
            &local_secret,
            &peer_pubkey,
            false,
        )?);
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        self.shared_secret.as_ref().map(|s| s.as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, Error> {
        buffer.clear();
        exchange.client_id.deref().encode(buffer)?;
        exchange.server_id.deref().encode(buffer)?;
        exchange.client_kex_init.deref().encode(buffer)?;
        exchange.server_kex_init.deref().encode(buffer)?;

        buffer.extend(key);
        exchange.client_ephemeral.deref().encode(buffer)?;
        exchange.server_ephemeral.deref().encode(buffer)?;

        if let Some(ref shared) = self.shared_secret {
            encode_mpint(shared.as_slice(), buffer)?;
        }

        let mut hasher = Sm3::new();
        hasher.update(&buffer);
        Ok(hasher.finalize().to_vec())
    }

    fn compute_keys(
        &self,
        session_id: &[u8],
        exchange_hash: &[u8],
        remote_to_local_cipher: cipher::Name,
        local_to_remote_cipher: cipher::Name,
        remote_to_local_mac: mac::Name,
        local_to_remote_mac: mac::Name,
        is_server: bool,
    ) -> Result<crate::kex::cipher::CipherPair, Error> {
        let shared_secret = self
            .shared_secret
            .as_ref()
            .map(|x| KexSharedSecret::from_mpint(x.as_slice()))
            .transpose()?;

        compute_keys::<Sm3>(
            shared_secret.as_ref(),
            session_id,
            exchange_hash,
            remote_to_local_cipher,
            local_to_remote_cipher,
            remote_to_local_mac,
            local_to_remote_mac,
            is_server,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sm2_sm3_kex_client_and_server_derive_identical_shared_secret() {
        let client_secret = SecretKey::generate_from_rng(&mut rand::rng());
        let server_secret = SecretKey::generate_from_rng(&mut rand::rng());
        let client_pub = client_secret.public_key();
        let server_pub = server_secret.public_key();

        let client_shared =
            sm2_kap_compute_shared_secret(&client_secret, &server_pub, false).unwrap();
        let server_shared =
            sm2_kap_compute_shared_secret(&server_secret, &client_pub, true).unwrap();

        assert_eq!(client_shared.as_slice(), server_shared.as_slice());

        // Swapping roles reverses Z_client || Z_server, so the derived key must differ.
        let swapped = sm2_kap_compute_shared_secret(&client_secret, &server_pub, true).unwrap();
        assert_ne!(client_shared.as_slice(), swapped.as_slice());
    }
}
