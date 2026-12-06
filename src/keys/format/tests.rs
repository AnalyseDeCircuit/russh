#[cfg(any(feature = "key-ecdsa", feature = "key-encryption"))]
use ssh_key::Algorithm;
#[cfg(feature = "key-encryption")]
use ssh_key::PrivateKey;

#[cfg(feature = "key-encryption")]
use crate::keys::pkcs8::{decode_pkcs8, encode_pkcs8_encrypted};

#[cfg(feature = "key-ecdsa")]
use super::decode_secret_key;

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_private_key() {
    let key = r#"-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDBNK0jwKqqf8zkM+Z2l++9r8bzdTS/XCoB4N1J07dPxpByyJyGbhvIy
1kLvY2gIvlmgBwYFK4EEACKhZANiAAQvPxAK2RhvH/k5inDa9oMxUZPvvb9fq8G3
9dKW1tS+ywhejnKeu/48HXAXgx2g6qMJjEPpcTy/DaYm12r3GTaRzOBQmxSItStk
lpQg5vf23Fc9fFrQ9AnQKrb1dgTkoxQ=
-----END EC PRIVATE KEY-----"#;
    decode_secret_key(key, None).unwrap();
}

#[cfg(feature = "key-encryption")]
#[test]
fn test_pkcs8_roundtrip() {
    let password = b"SomePassword";
    let original_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();

    let encrypted = encode_pkcs8_encrypted(password, 10, &original_key).unwrap();
    let decrypted = decode_pkcs8(&encrypted, Some(password)).unwrap();
    assert_eq!(decrypted, original_key);
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_private_key_with_full_domain_params() {
    // This key uses full EC domain parameters instead of a named curve OID.
    // Generated with: openssl ecparam -name prime256v1 -genkey -param_enc explicit -noout
    // The sec1 crate cannot parse this format; our fallback parser handles it.
    let key = "-----BEGIN EC PRIVATE KEY-----\n\
MIIBaAIBAQQguoBiuFhw88aF2jBBK9zZAxFL3fTXmSnjUt2usONDS+SggfowgfcC\n\
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////\n\
MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr\n\
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE\n\
axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W\n\
K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8\n\
YyVRAgEBoUQDQgAEqZqnpFc/+9yfQh7B/sx5dms/sccAtE+PoGTqAa4y399K1S0H\n\
b6KBhA+L9No0qBbsdpwaMewJChyf5AIft0Un3A==\n\
-----END EC PRIVATE KEY-----";
    let result = decode_secret_key(key, None);
    assert!(result.is_ok(), "Failed to parse EC key with full domain params: {:?}", result.err());
    let pk = result.unwrap();
    assert_eq!(pk.algorithm(), Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP256,
    });
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_p521_private_key_with_full_domain_params() {
    // P-521 key with full EC domain parameters (not named curve OID).
    // Generated with: openssl ecparam -name secp521r1 -genkey -param_enc explicit -noout
    let key = "-----BEGIN EC PRIVATE KEY-----\n\
MIICngIBAQRCAH2esSsV6PlGdsc5TekzHNtyj0vhHfok5t0UCXu08hL3ZYqe7JKP\n\
EjUiuV0NWoo++Zy3juTEB+nssQhOBd4DOBpmoIIBxzCCAcMCAQEwTQYHKoZIzj0B\n\
AQJCAf//////////////////////////////////////////////////////////\n\
////////////////////////////MIGfBEIB////////////////////////////\n\
//////////////////////////////////////////////////////////wEQgBR\n\
lT65YY4cmh+SmiGgtoVA7qLacluZsxXzuLSJkY7xCeFWGTlR7H6TexZSwL07sb8H\n\
NXPfiD0sNPHvRR/Ua1A/AAMVANCeiAApHLhTlsxnFzkyhKqg2mS6BIGFBADGhY4G\n\
twQE6c2ePstmI5W0QpxkgTkFP7Uh+CivYGtNPbqhS1537+dZKP4dwSei/6jeM0iz\n\
wYVqQpv5fn4xwuW9ZgEYOSlqeJo7wARcil+0LH0b2Zj1RElXm0RoF6+9Fyc+ZiyX\n\
7nKZXvQmQMVQuQE/rQdhNTxwhqJywkCIvpR2n9FmUAJCAf//////////////////\n\
////////////////////////+lGGh4O/L5Zrf8wBSPcJpdA7tcm4iZxHrrtvtx6R\n\
OGQJAgEBoYGJA4GGAAQAtGyQsquetaPetft29sZ1SxWcegQj59V3cSLSaQYpjesA\n\
ERfIfoSaPbVtCanBcJ4xIPvxaarrGhWCj1B3mjmSDv4B1DDMQiD6jggxZrzg+kRC\n\
vVH8f9/FHwjQjBWEtctiQzPShusqnD5I3hTBBbX/qh0XaLcLMz0bA0o/HHQ+0xUw\n\
Aak=\n\
-----END EC PRIVATE KEY-----";
    let result = decode_secret_key(key, None);
    assert!(result.is_ok(), "Failed to parse P-521 key with full domain params: {:?}", result.err());
    let pk = result.unwrap();
    assert_eq!(pk.algorithm(), Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP521,
    });
}

#[cfg(feature = "key-ecdsa")]
#[test]
fn test_ec_malformed_der_returns_error() {
    // Completely invalid data — not valid SEC1 or PKCS#8
    let result = decode_secret_key("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----", None);
    assert!(result.is_err(), "Should fail on malformed DER");

    // Truncated SEC1 key
    let result = decode_secret_key("-----BEGIN EC PRIVATE KEY-----\nMIIBaAIBAQQg\n-----END EC PRIVATE KEY-----", None);
    assert!(result.is_err(), "Should fail on truncated key");
}

#[cfg(feature = "guomi")]
mod sm2 {
    use std::sync::Arc;

    use hex_literal::hex;
    use signature::Verifier;
    use ssh_encoding::{Decode, Encode};
    use ssh_key::{LineEnding, PublicKey, Signature, private::KeypairData};

    use super::*;
    use crate::helpers::sign_with_hash_alg;
    use crate::keys::key::{PrivateKeyWithHashAlg, parse_public_key};

    // One test-only key exported using OpenSSL 3 in all four PEM forms.
    const PKCS8: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBG0wawIBAQQglN4HwkIs7IKgCBDE
/ycK0AyNOeX2fIBcTYyGjcAkk/KhRANCAASxUNsIVzaMj2H3NbfoZKpmKq+e1NrV
p1DnlcwBpbPNUgqxuOULGTBNjTiDd2CUmoI+9ocmhmZAWBDCANVYTnSZ
-----END PRIVATE KEY-----";

    // PEM_write_bio_ECPrivateKey uses the EC label; OpenSSL 3's CLI uses SM2.
    const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIJTeB8JCLOyCoAgQxP8nCtAMjTnl9nyAXE2Mho3AJJPyoAoGCCqBHM9V
AYItoUQDQgAEsVDbCFc2jI9h9zW36GSqZiqvntTa1adQ55XMAaWzzVIKsbjlCxkw
TY04g3dglJqCPvaHJoZmQFgQwgDVWE50mQ==
-----END EC PRIVATE KEY-----";

    const SEC1_ENCRYPTED: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,4F76F6CD466772953C49C35F209C2407

S3gph3KQ8LfhHkEG4IV04rM2YubExblV+y4veMyqXAPlm8pz4LmwtaDeEo06Necc
/cBp8RKKqub2gV12IXaq5BAQH3FsoYudnhj+dkUb5StXVoABdYJA3SSYW0NGDzAS
fmMI19WUF+tWkVzKkPC5O5ouSxPpYe2riAz1XXdxJWM=
-----END EC PRIVATE KEY-----";

    const PKCS8_ENCRYPTED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDe1eC5/WWXAPnuWN6p
hLa5AgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQu7zGwkmyQcCcGHSF
phcc4gSBkGOtZHPl7JyKMmvHYejNe9cBX/hnn2AILrog2eRStxJqmlGzot7GKCXQ
rRNyF04AhIpiJlrFQ35RY03wU1yxed5PJHEvVplY3eW+P5fBy6lKrQJ3HeouETHY
yFPhaHwmTQnX+WVrB9PwFdXYV9asEcOP6WDh+3Fnx1U64T0CEDpg0qCKE5sf6sJH
Dhe8xNMo+A==
-----END ENCRYPTED PRIVATE KEY-----";

    const PASSWORD: &str = "guomi-test";
    const PUBLIC_BLOB: [u8; 83] = hex!(
        "00000003736d32 00000003736d32 00000041
         04b150db0857368c8f61f735b7e864aa662aaf9ed4dad5a750e795cc01a5b3cd52
         0ab1b8e50b19304d8d38837760949a823ef687268666405810c200d5584e7499"
    );

    #[test]
    fn decodes_sec1_and_pkcs8_pem() {
        let public = parse_public_key(&PUBLIC_BLOB).unwrap();
        for (pem, pass) in [
            (SEC1, None),
            (SEC1_ENCRYPTED, Some(PASSWORD)),
            (PKCS8, None),
            (PKCS8_ENCRYPTED, Some(PASSWORD)),
        ] {
            let key = decode_secret_key(pem, pass).unwrap();
            assert_eq!(key.algorithm(), Algorithm::Sm2);
            assert_eq!(key.public_key(), &public);
        }
        for encrypted in [SEC1_ENCRYPTED, PKCS8_ENCRYPTED] {
            assert!(matches!(
                decode_secret_key(encrypted, None),
                Err(crate::keys::Error::KeyIsEncrypted)
            ));
            assert!(decode_secret_key(encrypted, Some("wrong password")).is_err());
        }
        let openssl_sec1 = SEC1.replace("EC PRIVATE KEY", "SM2 PRIVATE KEY");
        assert_eq!(
            decode_secret_key(&openssl_sec1, None).unwrap().public_key(),
            &public
        );
    }

    #[test]
    fn openssh_keypair_uses_sm2_curve_name_and_positive_mpint() {
        let key = decode_secret_key(SEC1, None).unwrap();
        assert_eq!(key.public_key().to_bytes().unwrap(), PUBLIC_BLOB);
        let mut wire = PUBLIC_BLOB.to_vec();
        wire.extend(hex!(
            "00000021 0094de07c2422cec82a00810c4ff270ad00c8d39e5f67c805c4d8c868dc02493f2"
        ));
        assert_eq!(key.key_data().encode_vec().unwrap(), wire);
        let mut decoder = ssh_encoding::Decoder::new(wire.as_slice()).unwrap();
        assert_eq!(&KeypairData::decode(&mut decoder).unwrap(), key.key_data());
        decoder.ensure_finished().unwrap();

        // Each field is valid by itself, but the scalar no longer matches the public point.
        *wire.last_mut().unwrap() ^= 1;
        let mut decoder = ssh_encoding::Decoder::new(wire.as_slice()).unwrap();
        assert!(KeypairData::decode(&mut decoder).is_err());
    }

    #[test]
    fn random_openssh_key_round_trips_with_and_without_passphrase() {
        let mut rng = rand::rng();
        let key = PrivateKey::random(&mut rng, Algorithm::Sm2).unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        assert_eq!(decode_secret_key(&pem, None).unwrap(), key);

        let encrypted = key.encrypt(&mut rng, PASSWORD).unwrap();
        let pem = encrypted.to_openssh(LineEnding::LF).unwrap();
        assert_eq!(decode_secret_key(&pem, Some(PASSWORD)).unwrap(), key);
    }

    #[test]
    fn ssh_signatures_use_der_and_the_openeuler_user_id() {
        let message = b"openEuler SM2 SSH signature";
        let key = decode_secret_key(PKCS8, None).unwrap();
        let public = PublicKey::from_bytes(&PUBLIC_BLOB).unwrap();

        // OpenSSL pkeyutl -sign -rawin -digest sm3 -pkeyopt distid:1234567812345678
        let openssl_signature = hex!(
            "00000003736d32 00000046
             304402207d2bf2a3054b49025a01be93ffae0b3c9465a44781afb8ff6bc9bd198d0d4eaa
             02200abda90e8b5ac9d5ae7a75eb02c2a0fedfbe24ed971006f257e5f08fe22d1be5"
        );
        let mut sig_decoder = ssh_encoding::Decoder::new(openssl_signature.as_slice()).unwrap();
        let signature = Signature::decode(&mut sig_decoder).unwrap();
        Verifier::verify(&public, message, &signature).unwrap();
        assert!(Verifier::verify(&public, b"other message", &signature).is_err());

        let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
        let wire = sign_with_hash_alg(&key, message).unwrap();
        let mut reader = ssh_encoding::Decoder::new(wire.as_slice()).unwrap();
        assert_eq!(Vec::<u8>::decode(&mut reader).unwrap().as_slice(), b"sm2");
        let der = Vec::<u8>::decode(&mut reader).unwrap();
        reader.ensure_finished().unwrap();
        let raw = ::sm2::dsa::Signature::from_der(&der).unwrap();
        let verifier = ::sm2::dsa::VerifyingKey::from_sec1_bytes(
            "1234567812345678",
            &PUBLIC_BLOB[18..],
        )
        .unwrap();
        verifier.verify(message, &raw).unwrap();
        let mut wire_decoder = ssh_encoding::Decoder::new(wire.as_slice()).unwrap();
        let signature = Signature::decode(&mut wire_decoder).unwrap();
        Verifier::verify(&public, message, &signature).unwrap();
        let mpints = hex!("00000001 01 00000001 02");
        assert!(Signature::new(Algorithm::Sm2, mpints.as_slice()).is_err());
    }
}
