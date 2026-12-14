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

#[cfg(all(feature = "key-encryption", feature = "key-rsa"))]
mod legacy_pem {
    use crate::keys::{Error, decode_secret_key};

    // One disposable RSA key exported by OpenSSL 3 with rsa -traditional.
    // Fixed inputs keep the tests independent of the reader's KDF and cipher code.
    const AES128: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,9960F4F3EE80C72518B74DD33728A3FD

/nhrUyhwPuRLMPRm509/kwvKXiol2wQLtddsr2jBNbX0sFo/iFET6ct12lNBYx0k
f7sPRf0B/VPP6gkKyIn4mqSaLWfgH5o8BjEQ0F13vvRpPcmTf4Btt6wmvSHH7MXF
3ET6B9wq73OAKh8FAioOXY1DlBOtvBzlai7bE0PpcDVEAM8vWM5Kd2rgSda1QCTC
oZnGnUk5yMu45CLCcXVvfrrRhEBjvwzlEHie+nUWVPa1I/9ARmrXArG+YA6qJq2l
FivfIJN1Q2FFd2S823l7//EnpV0mzAsSYQFBii/8hhdzAc6RAmpOTmnyQQpKN/hn
qpPYcN9AmI483WQ1GdRWFJ7QuEmvyp01jdJnN09TEtDki6Fvaf1JUjuKWgaYoEnc
7kgh7qQLswlr6Am8TDCBUBiZzORQCbChUob+kDDj5L943ReTJejH2gFNqsyJeg43
XFV1Tjb7qkGGHFdKV/4TkP6buM8oPraqRIWdBnIQlM8bfWmnghJyOlZmHo2bLXWZ
8mY7LgzzlB7ADaST3V9c0ULfn/ZVKBw2tRJTOh+jnTRb9/I/qnvBXU/E5tgmOPcB
wmg5cdhPTm7+uymHkZHu5X8CWCYXE0mb0di7bJfuGjs6xq+6F1OFU+/s+clfwZ5w
QX2b975sd7BfCh+zjxcp+Eece+n2aZO6z95Yr+jHDIOXnPeHMlsl1GaFgBxhNZur
KTj2VNibioY370wE1iqsKFOjurK+xWkNH7602nsTaDsl2O4OPrz2hapZDJh66jjm
sUWgKg4h3Mrk5iaQkVJqRDUq+67HfVw5f0mzvCQWUo+XPMA9PggSEDRG64wm8ps/
-----END RSA PRIVATE KEY-----";

    const AES192: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-192-CBC,FBD2C5AC435AEA709C2A64E980C3CDFD

jgbsiKdMuoIwNhNoXi4B0gB1v7ux0/ioBxSHoLGAx2XRY2jNQ0wId5IcWYvWBqS3
hyBCRO3NltuR+Wj4KH4hAX+tW17NYYaoh3jwXZlW8arKrkTqV3kPXpYyoejXR8Zl
FERR2DoFNzus7Xrd1e7Hs7M6c53BeDWZJsxaJ9KN7diaOhPm3O/6n0hT5NLGzH0N
pPNMh+tXZhlEArhBft8LCMzHZzOMm04YbsE/Gbxby5N33vsuDYKCIkiQdbizYIh3
QktUwDxpoHu0UJfuQb4+stSvFAE7JRS/u85EIMJdcJVB3FIu6znECbsLD1lCveX5
qC+jLoXqPklLdeVG9O8wZU6+U5ryEdgunrqIDcNcD7PJDaVJSmldz4tyQ1zXmUvu
MReNaebfQfae/D16PBoJotLg23AG3fVDOG3RsOS8FsoEvjgkUxH0DCEVHfMnOQw5
d8M95fAXn1+v+koEwf3YydF3bQXVFJO9oPCgaMPnrIILMsGW6IeufIVuS5KFB/ky
qD/ndeUCitWcaRy6S6ExkYGolh5fEhA3O5sA0EkLSDmCZAqQeO4EPl4z2zyPeK/r
vusGG7RLWdF+XxHSuYb3dWmz+m0RkxhimJGy9GgXUKo5qBXgAVsuVjR1YsY9Xojr
urBdoxTH0xQkJw853x8X3OL+YMJqPwdwXotikGV/qCVR3lndhJnNla1iOgjBpdCP
oBUhTwc4jm6/+KcIWz+9XoSbtgdKahPD57Lnm/GJiUXRumw4BwyqkENOTSCakjwl
fUVIS/WnjDIYv4mc8mvbc+cLT9NBvWMO2IYnM3g9+TTzYDFl3NCTJBJv2qq6mITq
-----END RSA PRIVATE KEY-----";

    const AES256: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,767BF9B36A66AAC029DF0570157F620C

2XjcA78pmayXdfvkT7Q2Nns4EiN9qwvVTP94TN+SdIMF18LDYJaG2lg2oHs8FcyJ
cT187MrLBZw6ABixi2x1YA4inyxbZh4cFFIwpKgI0PK8MSPVUcIFW4VutgilOl5h
POV/ODryMstC33B4H8lZEGsqoKg6a7vCENsf8LPZJ7ezoFrvY+m2hv1BpkUGFtJg
isHOhXajeZ+HjcwaSSL09jYrPNffjBjwL7miAbJMkEV6qxQ0uG/YtVjAsHpeKggZ
0CWNFMDGy7bysJrFpGhN+JnKEAYvUIGQK/ivPzqjy/Pv8zUGEw0Rn/42iOrc4JO1
KRSyxZClR9ryh3lAseHgFESAFxL8ZOcWigZAqDB3pNOK0RpViCMm7pt/HUkaL9Sw
+NmPadw7W24y7lNbdmIxPOrkghBD9l9KFK5DT81WqNIrx/05sz8MCe+pqT1Pxhnm
+pZgFEQH5a0bfiJ/m6N8wFu4GW7js6H/MNaZOgqY1SoVI5RkPLVemruJ2uuv9l+S
8BvMx9Ii5mGJNoBpezesP+13GfoKN7/zubHddMCTowGiEl4kCShuVJoXjbWS9UtT
uC6UravPRe5WSFVmf0FhzScOLsBKF8NHoqejJr4Y0VkCz77SDDq/IwzmUrLXLEHa
nY7AxB2V0UCgcXBHvWeqIj2+Ny1q49WFEytq+Ixz4epeYoFM69wIFYLKIAXbqtR2
eQItDJXWhy5OC+2raJnT4qVU6S1onl9Ex48/jnkZZqVrCTAmH/iQlTk3YeHPCnXa
6ndI7Ky1D/CqO8743iU8VyqPL24W+432Wmmmpiwui/A27o0eCPFDfvAA/ypK5D9a
-----END RSA PRIVATE KEY-----";

    #[cfg(feature = "cipher-3des")]
    const TDES: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,F041EFDCDC60E0C8

8NVBR5wSioJKmG+25qcqT+XK7Z2d42nt93a6cqTrsP/Q6w60SzLjUScQWIWnRYCS
95/urptthnDk5uuByAp1CJOw5bKiAovMku0MUI0+t0WSgaC4owDLNi1cqfDH0W/l
mD2l63h40IsyoM60FXH6ycXn+yCNmrW7QN96/gV0BuHsRVmywFb6tORa1peZMYGl
W5nu4O+o9Uxy6ikLY+ZOdEng41+kObdpWBu8eS5A8wT+AXze1SYRP7R8ybvYlrcb
w2yJe1ZbUkIGGA4/yu7Jzb0fD8fRCRtUA8Kar01btVQ5n6rozWHvjJh9yw1X8P0I
Zw6t5CrOcvAT9GFzD9HLB90absjmSoAuvDAtFxHLSKbmcZu92G1S6RXF1kwYR+4A
9Vdfg+/iJ5LWhlaGkTGvxQ/qIStRXX2KbQTB6qCyFCcQzX/x0xxwz5/Whuf18W+j
0W3wDej2fdDvPVtMVDUIdRU62VhLIQT87AHGtbWKwdnLx5E0j4BTNAGMO9J1xAQh
weKnnba6h220yr49URIQBvEsjCOvxwOkVlGTd5DVS6ZKXiVh50J2cgRel1x7oKIP
0jQH2IKwZqrc/Qeb/wvNksKIG38zruvJi5naO4czsqRRwk0J12htnW5XA3DrVOfp
TWiiDPSdBlge/bcbNEQLSouz71Vl4KfCq8KUHxoXtISNaIokaiS2X+Qp/Hc6Xojv
gfo6lTalkfZklVKDLS8bQb1BBaNcG06AHhQkewSOFjNcnkIMK5LYuREuzuF1jVmC
IvgqDTVuMn2Ybp4p5HH012EC7w7ZBiynOs1jC1q7BdYdKTUC57OqHQ==
-----END RSA PRIVATE KEY-----";

    #[test]
    fn decrypts_openssl_rsa_keys() {
        let password = Some("pem-test");
        let expected = decode_secret_key(AES128, password).unwrap();
        assert!(expected.algorithm().is_rsa());
        for pem in [
            AES128,
            AES192,
            AES256,
            #[cfg(feature = "cipher-3des")]
            TDES,
        ] {
            let crlf = pem.replace('\n', "\r\n");
            assert_eq!(decode_secret_key(&crlf, password).unwrap(), expected);
        }
    }

    #[test]
    fn accepts_spaced_headers_and_markers() {
        let pem = AES192
            .replace("Proc-Type: 4,ENCRYPTED", " pRoC-tYpe : 4 , encrypted ")
            .replace("DEK-Info: AES-192-CBC,", " dek-info : aes-192-cbc , ")
            .replace("-----BEGIN", "  -----BEGIN")
            .replace("-----END", "  -----END")
            .replace("KEY-----", "KEY-----  ");
        assert!(
            decode_secret_key(&pem, Some("pem-test"))
                .unwrap()
                .algorithm()
                .is_rsa()
        );
    }

    #[test]
    fn requires_the_correct_passphrase() {
        assert!(decode_secret_key(AES256, Some("wrong")).is_err());
        for pem in [
            AES256.to_owned(),
            AES256.replace("Proc-Type: 4,ENCRYPTED\n", ""),
        ] {
            assert!(matches!(
                decode_secret_key(&pem, None),
                Err(Error::KeyIsEncrypted)
            ));
        }
    }

    #[test]
    fn proc_type_alone_never_reaches_der_decoding() {
        for label in ["RSA PRIVATE KEY", "PRIVATE KEY"] {
            let pem = format!(
                "-----BEGIN {label}-----\r\n proc-type : 4 , Encrypted \r\n\r\nAAAA\r\n-----END {label}-----"
            );
            assert!(matches!(
                decode_secret_key(&pem, None),
                Err(Error::KeyIsEncrypted)
            ));
            assert!(matches!(
                decode_secret_key(&pem, Some("pem-test")),
                Err(Error::InvalidParameters)
            ));
        }
    }

    #[test]
    fn unsupported_cipher_takes_precedence_over_missing_password() {
        for cipher in [
            "DES-CBC",
            #[cfg(not(feature = "cipher-3des"))]
            "DES-EDE3-CBC",
        ] {
            let pem = AES128.replace(
                "AES-128-CBC,9960F4F3EE80C72518B74DD33728A3FD",
                &format!("{cipher},0123456789ABCDEF"),
            );
            for password in [None, Some("pem-test")] {
                assert!(matches!(
                    decode_secret_key(&pem, password),
                    Err(Error::UnsupportedKeyType { key_type_string, .. }) if key_type_string.contains(cipher)
                ));
            }
        }
    }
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
