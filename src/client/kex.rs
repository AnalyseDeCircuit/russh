use core::fmt;
use std::cell::RefCell;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use bytes::Bytes;
use log::{debug, error, warn};
use ssh_encoding::{Decode, Encode};
use ssh_key::{Algorithm, Certificate, Mpint, PublicKey, Signature};

use super::IncomingSshPacket;
use crate::client::{Config, NewKeys};
use crate::kex::dh::groups::DhGroup;
use crate::kex::{KEXES, KexAlgorithm, KexAlgorithmImplementor, KexCause, KexProgress};
use crate::keys::agent::AgentSessionBinding;
use crate::keys::key::parse_public_key;
use crate::negotiation::{Names, Select};
use crate::parsing::ensure_end;
use crate::session::Exchange;
use crate::sshbuffer::PacketWriter;
use crate::{CryptoVec, Error, SshId, msg, negotiation, strict_kex_violation};

thread_local! {
    static HASH_BUFFER: RefCell<CryptoVec> = RefCell::new(CryptoVec::new());
}

// RFC 4253 §7.1, §8. The verifier takes the algorithm from the signature
// blob, so it accepts an RSA key when ed25519 was negotiated, and an ssh-rsa
// (SHA-1) signature when rsa-sha2-512 was.
fn matches_negotiated_host_key_algorithm(
    negotiated: &Algorithm,
    host_key: &PublicKey,
    signature: &Signature,
) -> bool {
    let key_type_matches = match (negotiated, host_key.algorithm()) {
        // An RSA key's algorithm has no hash. Only the signature's does.
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (negotiated, presented) => *negotiated == presented,
    };
    key_type_matches && signature.algorithm() == *negotiated
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum ClientKexState {
    Created,
    WaitingForGexReply {
        names: Names,
        kex: KexAlgorithm,
    },
    WaitingForDhReply {
        // both KexInit and DH init sent
        names: Names,
        kex: KexAlgorithm,
    },
    WaitingForNewKeys {
        server_host_key: PublicKey,
        server_host_certificate: Option<Certificate>,
        agent_session_binding: Option<AgentSessionBinding>,
        newkeys: NewKeys,
    },
}

pub(crate) struct ClientKex {
    exchange: Exchange,
    cause: KexCause,
    state: ClientKexState,
    config: Arc<Config>,
}

impl Debug for ClientKex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ClientKex");
        s.field("cause", &self.cause);
        match self.state {
            ClientKexState::Created => {
                s.field("state", &"created");
            }
            ClientKexState::WaitingForGexReply { .. } => {
                s.field("state", &"waiting for GEX response");
            }
            ClientKexState::WaitingForDhReply { .. } => {
                s.field("state", &"waiting for DH response");
            }
            ClientKexState::WaitingForNewKeys { .. } => {
                s.field("state", &"waiting for NEWKEYS");
            }
        }
        s.finish()
    }
}

impl ClientKex {
    pub fn new(
        config: Arc<Config>,
        client_sshid: &SshId,
        server_sshid: &[u8],
        cause: KexCause,
    ) -> Self {
        let exchange = Exchange::new(client_sshid.as_kex_hash_bytes(), server_sshid);
        Self {
            config,
            exchange,
            cause,
            state: ClientKexState::Created,
        }
    }

    /// `Created` is "our KEXINIT is out, the peer's has not arrived".
    pub fn peer_kexinit_received(&self) -> bool {
        !matches!(self.state, ClientKexState::Created)
    }

    /// Whether strict kex was negotiated, as soon as the peer's KEXINIT has
    /// been read (i.e. before the exchange completes).
    pub fn strict_kex(&self) -> bool {
        match self.state {
            ClientKexState::Created => false,
            ClientKexState::WaitingForGexReply { ref names, .. }
            | ClientKexState::WaitingForDhReply { ref names, .. } => names.strict_kex(),
            ClientKexState::WaitingForNewKeys { ref newkeys, .. } => newkeys.names.strict_kex(),
        }
    }

    pub fn kexinit(&mut self, output: &mut PacketWriter) -> Result<(), Error> {
        self.exchange.client_kex_init =
            negotiation::write_kex(&self.config.preferred, output, None)?;

        Ok(())
    }

    pub fn step(
        mut self,
        input: Option<&mut IncomingSshPacket>,
        output: &mut PacketWriter,
    ) -> Result<KexProgress<Self>, Error> {
        match self.state {
            ClientKexState::Created => {
                // At this point we expect to read the KEXINIT from the other side

                let Some(input) = input else {
                    return Err(Error::KexInit);
                };
                if input.buffer.first() != Some(&msg::KEXINIT) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                let names = {
                    // read algorithms from packet.
                    self.exchange.server_kex_init = input.buffer.clone().into();
                    negotiation::Client::read_kex(
                        &input.buffer,
                        &self.config.preferred,
                        None,
                        None,
                        &self.cause,
                    )?
                };
                debug!("negotiated algorithms: {names:?}");

                // seqno has already been incremented after read()
                if names.strict_kex() && !self.cause.is_rekey() && input.seqn.0 != 1 {
                    return Err(strict_kex_violation(
                        msg::KEXINIT,
                        input.seqn.0 as usize - 1,
                    ));
                }

                let mut kex = KEXES.get(&names.kex).ok_or(Error::UnknownAlgo)?.make();

                if kex.skip_exchange() {
                    // Non-standard no-kex exchange
                    let newkeys = compute_keys(
                        Vec::new(),
                        kex,
                        names,
                        self.exchange.clone(),
                        self.cause.session_id(),
                    )?;

                    output.write_packet(|w| {
                        msg::NEWKEYS.encode(w)?;
                        Ok(())
                    })?;

                    return Ok(KexProgress::Done {
                        server_host_certificate: None,
                        agent_session_binding: None,
                        newkeys,
                        server_host_key: None,
                    });
                }

                if kex.is_dh_gex() {
                    output.write_packet(|w| {
                        kex.client_dh_gex_init(&self.config.gex, w)?;
                        Ok(())
                    })?;

                    self.state = ClientKexState::WaitingForGexReply { names, kex };
                } else {
                    output.write_packet(|w| {
                        kex.client_dh(&mut self.exchange.client_ephemeral, w)?;
                        Ok(())
                    })?;

                    self.state = ClientKexState::WaitingForDhReply { names, kex };
                }

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn: false,
                })
            }
            ClientKexState::WaitingForGexReply { names, mut kex } => {
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if input.buffer.first() != Some(&msg::KEX_DH_GEX_GROUP) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                #[allow(clippy::indexing_slicing)] // length checked
                let mut r = &input.buffer[1..];

                let prime = Mpint::decode(&mut r)?;
                let generator = Mpint::decode(&mut r)?;
                ensure_end(&r)?;
                debug!("received gex group: prime={prime}, generator={generator}");

                let group = DhGroup {
                    prime: prime.as_bytes().to_vec().into(),
                    generator: generator.as_bytes().to_vec().into(),
                };

                if group.bit_size() < self.config.gex.min_group_size
                    || group.bit_size() > self.config.gex.max_group_size
                {
                    warn!(
                        "DH prime size ({} bits) not within requested range",
                        group.bit_size()
                    );
                    return Err(Error::KexInit);
                }

                let exchange = &mut self.exchange;
                exchange.gex = Some((self.config.gex.clone(), group.clone()));
                kex.dh_gex_set_group(group)?;
                output.write_packet(|w| {
                    kex.client_dh(&mut exchange.client_ephemeral, w)?;
                    Ok(())
                })?;
                self.state = ClientKexState::WaitingForDhReply { names, kex };

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn: false,
                })
            }
            ClientKexState::WaitingForDhReply { mut names, mut kex } => {
                // At this point, we've sent ECDH_INTI and
                // are waiting for the ECDH_REPLY from the server.

                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if names.ignore_guessed {
                    // Ignore the next packet if (1) it follows and (2) it's not the correct guess.
                    debug!("ignoring guessed kex");
                    names.ignore_guessed = false;
                    self.state = ClientKexState::WaitingForDhReply { names, kex };
                    return Ok(KexProgress::NeedsReply {
                        kex: self,
                        reset_seqn: false,
                    });
                }

                if input.buffer.first()
                    != Some(match kex.is_dh_gex() {
                        true => &msg::KEX_DH_GEX_REPLY,
                        false => &msg::KEX_ECDH_REPLY,
                    })
                {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                #[allow(clippy::indexing_slicing)] // length checked
                let r = &mut &input.buffer[1..];

                // The raw blob is kept as well as the parsed key. It is what
                // goes into the exchange hash below: for a certificate the
                // parsed form is only the key *inside* it, and re-encoding that
                // would hash something the server never sent — a failure that
                // looks like a bad signature and is computed entirely locally,
                // so there is nothing on the wire to compare against.
                let server_host_key_blob = Bytes::decode(r)?;
                let server_host_certificate = if names.host_key_is_certificate {
                    crate::keys::key::check_cert_nesting(&server_host_key_blob)?;
                    Some(Certificate::from_bytes(&server_host_key_blob)?)
                } else {
                    None
                };
                let server_host_key = match &server_host_certificate {
                    // The certificate's own signature is checked by the client
                    // against its trusted authorities, not here; what the key
                    // exchange is signed with is the key the certificate
                    // contains. The two are separate proofs and collapsing them
                    // would accept a certificate nobody vouched for.
                    Some(certificate) => PublicKey::new(certificate.public_key().clone(), ""),
                    None => parse_public_key(&server_host_key_blob)?,
                };
                debug!(
                    "received server host key: {:?} (certificate: {})",
                    server_host_key.to_openssh(),
                    server_host_certificate.is_some()
                );

                let server_ephemeral = Bytes::decode(r)?;
                self.exchange
                    .server_ephemeral
                    .extend_from_slice(&server_ephemeral);
                kex.compute_shared_secret(&self.exchange.server_ephemeral)?;

                let mut pubkey_vec = Vec::new();
                server_host_key_blob.encode(&mut pubkey_vec)?;

                let exchange = &self.exchange;
                let hash = HASH_BUFFER.with({
                    |buffer| {
                        let mut buffer = buffer.borrow_mut();
                        buffer.clear();
                        kex.compute_exchange_hash(&pubkey_vec, exchange, &mut buffer)
                    }
                })?;

                let signature_blob = Bytes::decode(r)?;
                let signature = decode_server_signature(&signature_blob)?;
                ensure_end(r)?;

                if !matches_negotiated_host_key_algorithm(&names.key, &server_host_key, &signature)
                {
                    debug!(
                        "server host key ({}) or signature ({}) is not of the negotiated algorithm ({})",
                        server_host_key.algorithm(),
                        signature.algorithm(),
                        names.key
                    );
                    return Err(Error::WrongServerSig);
                }

                check_server_host_key_length(&server_host_key)?;

                if let Err(e) =
                    signature::Verifier::verify(&server_host_key, hash.as_ref(), &signature)
                {
                    debug!("wrong server sig: {e:?}");
                    return Err(Error::WrongServerSig);
                }

                let agent_session_binding = (!self.cause.is_rekey()).then(|| {
                    AgentSessionBinding::new(
                        server_host_key_blob.to_vec(),
                        CryptoVec::from(&hash[..]),
                        signature_blob.to_vec(),
                    )
                });
                let newkeys = compute_keys(
                    hash,
                    kex,
                    names,
                    self.exchange.clone(),
                    self.cause.session_id(),
                )?;

                output.write_packet(|w| {
                    msg::NEWKEYS.encode(w)?;
                    Ok(())
                })?;

                let reset_seqn = newkeys.names.strict_kex() || self.cause.is_strict_rekey();

                self.state = ClientKexState::WaitingForNewKeys {
                    server_host_key,
                    server_host_certificate,
                    agent_session_binding,
                    newkeys,
                };

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn,
                })
            }
            ClientKexState::WaitingForNewKeys {
                server_host_key,
                server_host_certificate,
                agent_session_binding,
                newkeys,
            } => {
                // At this point the exchange is complete
                // and we're waiting for a KEWKEYS packet
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if input.buffer.first() != Some(&msg::NEWKEYS) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::Kex);
                }

                #[allow(clippy::indexing_slicing, reason = "length checked")]
                let r = &input.buffer[1..];
                ensure_end(&r)?;

                Ok(KexProgress::Done {
                    server_host_certificate,
                    agent_session_binding,
                    newkeys,
                    server_host_key: Some(server_host_key),
                })
            }
        }
    }
}

fn decode_server_signature(blob: &[u8]) -> Result<Signature, Error> {
    let mut reader = blob;
    let algorithm = ssh_key::Algorithm::decode(&mut reader)?;
    if !matches!(algorithm, ssh_key::Algorithm::Ecdsa { .. }) {
        let mut reader = blob;
        let signature = Signature::decode(&mut reader)?;
        ensure_end(&reader)?;
        return Ok(signature);
    }

    // Older Huawei VRP peers pad ECDSA scalars with redundant zero bytes.
    // Normalize only these wire integers, never the host key or exchange
    // transcript. Signature::new still enforces curve sizes, and the caller
    // verifies the resulting signature against the original exchange hash.
    let data = Bytes::decode(&mut reader)?;
    ensure_end(&reader)?;
    let mut reader = data.as_ref();
    let mut normalized = Vec::new();
    for _ in 0..2 {
        let scalar = Bytes::decode(&mut reader)?;
        if scalar.first().is_some_and(|byte| byte & 0x80 != 0) {
            return Err(ssh_key::Error::FormatEncoding.into());
        }
        Mpint::from_positive_bytes(&scalar).encode(&mut normalized)?;
    }
    ensure_end(&reader)?;
    Ok(Signature::new(algorithm, normalized)?)
}

#[cfg(test)]
mod server_signature_tests {
    use super::*;
    use hex_literal::hex;
    use signature::{Signer, Verifier};
    use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};

    fn wire_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        r.encode(&mut data).unwrap();
        s.encode(&mut data).unwrap();
        let mut blob = Vec::new();
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }
        .encode(&mut blob)
        .unwrap();
        data.encode(&mut blob).unwrap();
        blob
    }

    #[test]
    fn captured_huawei_ecdsa_signature_decodes_to_the_same_scalars() {
        let r = hex!("003b14e93b3c004e5ed3ed20ea784e324e3412544b3e70067610a75400a1b58551");
        let s = hex!("0000dae41a520e9c1843d1302626f0c38c8a7b979e4510da0e9ff4331718aa8b2985");
        let signature = decode_server_signature(&wire_signature(&r, &s)).unwrap();
        let expected = wire_signature(&r[1..], &s[1..]);
        assert_eq!(
            signature,
            Signature::decode(&mut expected.as_slice()).unwrap()
        );
    }

    #[test]
    fn padded_signature_still_requires_a_valid_signature_for_the_exchange() {
        let key = PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let message = b"synthetic SSH exchange hash";
        let signature: Signature = key.try_sign(message).unwrap();
        let mut data = signature.as_bytes();
        let mut r = vec![0, 0];
        r.extend(Vec::<u8>::decode(&mut data).unwrap());
        let mut s = vec![0, 0];
        s.extend(Vec::<u8>::decode(&mut data).unwrap());
        let signature = decode_server_signature(&wire_signature(&r, &s)).unwrap();
        Verifier::verify(key.public_key(), message, &signature).unwrap();
        assert!(
            Verifier::verify(key.public_key(), b"different exchange hash", &signature).is_err()
        );
    }

    #[test]
    fn negative_oversized_and_trailing_signature_data_are_rejected() {
        for (r, s) in [(vec![0x80], vec![1]), (vec![1; 33], vec![1])] {
            assert!(decode_server_signature(&wire_signature(&r, &s)).is_err());
        }
        let mut blob = wire_signature(&[1], &[1]);
        blob.push(0);
        assert!(decode_server_signature(&blob).is_err());
        let mut data = Vec::new();
        [1u8].as_slice().encode(&mut data).unwrap();
        [1u8].as_slice().encode(&mut data).unwrap();
        data.push(0);
        let mut blob = Vec::new();
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }
        .encode(&mut blob)
        .unwrap();
        data.encode(&mut blob).unwrap();
        assert!(decode_server_signature(&blob).is_err());
    }
}

fn compute_keys(
    hash: Vec<u8>,
    kex: KexAlgorithm,
    names: Names,
    exchange: Exchange,
    session_id: Option<&CryptoVec>,
) -> Result<NewKeys, Error> {
    let session_id_ref: &[u8] = match session_id {
        Some(sid) => sid,
        None => &hash,
    };
    // Now computing keys.
    let c = kex.compute_keys(
        session_id_ref,
        &hash,
        names.cipher,
        names.server_mac,
        names.client_mac,
        false,
    )?;
    // The session_id stored in NewKeys is sensitive key material
    // (used in key derivation), so keep it as CryptoVec.
    // On initial exchange the exchange hash becomes the session_id;
    // on rekey we already have it as CryptoVec.
    let session_id_cv = match session_id {
        Some(s) => s.clone(),
        None => {
            let mut cv = CryptoVec::new();
            cv.extend(&hash);
            cv
        }
    };
    Ok(NewKeys {
        exchange,
        names,
        kex,
        key: 0,
        cipher: c,
        session_id: session_id_cv,
    })
}

pub(crate) fn check_server_host_key_length(server_host_key: &PublicKey) -> Result<(), Error> {
    #[cfg(feature = "rsa")]
    if let ssh_key::public::KeyData::Rsa(rsa_key) = server_host_key.key_data() {
        // Compute exact modulus bit width (matching rsa::PublicKey::new's
        // bit_width_vartime check rather than ssh_key's byte-aligned key_size)
        // so undersized/oversized RSA keys report an explicit key-length error
        // instead of being collapsed into Error::WrongServerSig.
        let bits = rsa_key
            .n()
            .as_positive_bytes()
            .and_then(|bytes| {
                let (&first, rest) = bytes.split_first()?;
                Some((u8::BITS as usize - first.leading_zeros() as usize) + rest.len() * 8)
            })
            .unwrap_or(0);
        let min_bits = rsa::PublicKey::MIN_SIZE;
        let max_bits = rsa::PublicKey::MAX_SIZE;
        if bits < min_bits || bits > max_bits {
            return Err(Error::InvalidServerKeyLength {
                bits,
                min_bits,
                max_bits,
            });
        }
    }
    #[cfg(not(feature = "rsa"))]
    let _ = server_host_key;
    Ok(())
}

#[cfg(test)]
mod negotiated_host_key_algorithm_tests {
    use ssh_key::{Algorithm, HashAlg, PrivateKey, Signature};

    use super::matches_negotiated_host_key_algorithm;

    fn ed25519() -> (PrivateKey, Signature) {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let signature = signature::Signer::try_sign(&key, b"hash").unwrap();
        (key, signature)
    }

    #[test]
    fn accepts_the_negotiated_algorithm() {
        let (key, signature) = ed25519();
        assert!(matches_negotiated_host_key_algorithm(
            &Algorithm::Ed25519,
            key.public_key(),
            &signature
        ));
    }

    #[test]
    fn rejects_a_key_of_another_type() {
        let (key, signature) = ed25519();
        for negotiated in [
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::SkEd25519,
        ] {
            assert!(!matches_negotiated_host_key_algorithm(
                &negotiated,
                key.public_key(),
                &signature
            ));
        }
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn rejects_an_rsa_signature_with_another_hash() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Rsa { hash: None }).unwrap();
        let ssh_key::private::KeypairData::Rsa(keypair) = key.key_data() else {
            unreachable!()
        };
        let sign = |hash| -> Signature {
            signature::Signer::try_sign(&(keypair, hash), b"hash".as_slice()).unwrap()
        };
        let sha512 = Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        };

        assert!(matches_negotiated_host_key_algorithm(
            &sha512,
            key.public_key(),
            &sign(Some(HashAlg::Sha512))
        ));
        for hash in [None, Some(HashAlg::Sha256)] {
            assert!(!matches_negotiated_host_key_algorithm(
                &sha512,
                key.public_key(),
                &sign(hash)
            ));
        }
        assert!(!matches_negotiated_host_key_algorithm(
            &Algorithm::Rsa { hash: None },
            key.public_key(),
            &sign(Some(HashAlg::Sha512))
        ));
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn rejects_undersized_rsa_host_keys_with_invalid_key_length() {
        use ssh_key::{Mpint, PublicKey, public::RsaPublicKey};

        // Exact 1000-bit modulus (125 bytes starting with 0xBD, matching Huawei VRP S5720).
        let mut n_1000 = vec![0x55u8; 125];
        n_1000[0] = 0xBD;
        n_1000[124] |= 1;
        let key_1000 = PublicKey::new(
            ssh_key::public::KeyData::Rsa(
                RsaPublicKey::new(
                    Mpint::from_positive_bytes(&[0x01, 0x00, 0x01]),
                    Mpint::from_positive_bytes(&n_1000),
                )
                .unwrap(),
            ),
            "",
        );
        assert!(matches!(
            super::check_server_host_key_length(&key_1000),
            Err(crate::Error::InvalidServerKeyLength {
                bits: 1000,
                min_bits: 1024,
                max_bits: 8192,
            })
        ));

        // 1023-bit modulus (128 bytes starting with 0x7F): byte-aligned key_size()
        // would report 1024, while exact bit width is 1023 and rejected by rsa::PublicKey::new.
        let mut n_1023 = vec![0xFFu8; 128];
        n_1023[0] = 0x7F;
        let key_1023 = PublicKey::new(
            ssh_key::public::KeyData::Rsa(
                RsaPublicKey::new(
                    Mpint::from_positive_bytes(&[0x01, 0x00, 0x01]),
                    Mpint::from_positive_bytes(&n_1023),
                )
                .unwrap(),
            ),
            "",
        );
        assert!(matches!(
            super::check_server_host_key_length(&key_1023),
            Err(crate::Error::InvalidServerKeyLength {
                bits: 1023,
                min_bits: 1024,
                max_bits: 8192,
            })
        ));

        // 1024-bit modulus (128 bytes starting with 0x80) is accepted.
        let mut n_1024 = vec![0x00u8; 128];
        n_1024[0] = 0x80;
        n_1024[127] = 1;
        let key_1024 = PublicKey::new(
            ssh_key::public::KeyData::Rsa(
                RsaPublicKey::new(
                    Mpint::from_positive_bytes(&[0x01, 0x00, 0x01]),
                    Mpint::from_positive_bytes(&n_1024),
                )
                .unwrap(),
            ),
            "",
        );
        assert!(super::check_server_host_key_length(&key_1024).is_ok());
    }
}
