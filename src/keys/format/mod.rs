use std::io::Write;

#[cfg(all(feature = "key-rsa", feature = "key-encryption"))]
use data_encoding::HEXLOWER_PERMISSIVE;
use data_encoding::BASE64_MIME;
use ssh_key::PrivateKey;

use super::is_base64_char;
use crate::keys::Error;

pub mod openssh;

#[cfg(test)]
mod tests;

pub use self::openssh::*;

#[cfg(all(feature = "key-rsa", feature = "key-encryption"))]
pub mod pkcs5;
#[cfg(all(feature = "key-rsa", feature = "key-encryption"))]
pub use self::pkcs5::*;

pub mod pkcs8;

#[cfg(all(feature = "key-rsa", feature = "key-encryption"))]
const AES_128_CBC: &str = "DEK-Info: AES-128-CBC,";

#[cfg(all(feature = "key-rsa", feature = "key-encryption"))]
#[derive(Clone, Copy, Debug)]
/// AES encryption key.
pub enum Encryption {
    /// Key for AES128
    Aes128Cbc([u8; 16]),
    /// Key for AES256
    Aes256Cbc([u8; 16]),
}

#[derive(Clone, Debug)]
enum Format {
    #[cfg(feature = "key-rsa")]
    Rsa,
    Openssh,
    Sec1,
    Pkcs8Encrypted,
    Pkcs8,
}

/// Decode a secret key, possibly deciphering it with the supplied
/// password.
pub fn decode_secret_key(secret: &str, password: Option<&str>) -> Result<PrivateKey, Error> {
    if secret.trim().starts_with("PuTTY-User-Key-File-") {
        #[cfg(feature = "key-encryption")]
        return Ok(PrivateKey::from_ppk(secret, password.map(Into::into))?);
        #[cfg(not(feature = "key-encryption"))]
        return Err(Error::CouldNotReadKey);
    }
    let mut format = None;
    let mut legacy_encryption = None;
    let secret = {
        let mut started = false;
        let mut sec = String::new();
        for l in secret.lines() {
            if started {
                if l.starts_with("-----END ") {
                    break;
                }
                if l.chars().all(is_base64_char) {
                    sec.push_str(l)
                } else {
                    #[cfg(feature = "key-encryption")]
                    if l.starts_with(AES_128_CBC) {
                        let iv_: Vec<u8> = HEXLOWER_PERMISSIVE
                            .decode(l.split_at(AES_128_CBC.len()).1.as_bytes())?;
                        if iv_.len() != 16 {
                            return Err(Error::CouldNotReadKey);
                        }
                        let mut iv = [0; 16];
                        iv.clone_from_slice(&iv_);
                        legacy_encryption = Some(Encryption::Aes128Cbc(iv));
                    }
                }
            }
            if l == "-----BEGIN OPENSSH PRIVATE KEY-----" {
                started = true;
                format = Some(Format::Openssh);
            } else if l == "-----BEGIN RSA PRIVATE KEY-----" {
                #[cfg(feature = "key-rsa")]
                {
                    started = true;
                    format = Some(Format::Rsa);
                }
                #[cfg(not(feature = "key-rsa"))]
                {
                    return Err(Error::UnsupportedKeyType {
                        key_type_string: "RSA".to_string(),
                        key_type_raw: vec![],
                    });
                }
            } else if l == "-----BEGIN ENCRYPTED PRIVATE KEY-----" {
                started = true;
                format = Some(Format::Pkcs8Encrypted);
            } else if l == "-----BEGIN PRIVATE KEY-----" {
                started = true;
                format = Some(Format::Pkcs8);
            } else if l == "-----BEGIN EC PRIVATE KEY-----"
                || (cfg!(feature = "guomi") && l == "-----BEGIN SM2 PRIVATE KEY-----")
            {
                started = true;
                format = Some(Format::Sec1);
            }
        }
        sec
    };

    let secret = BASE64_MIME.decode(secret.as_bytes())?;
    if let Some(enc) = legacy_encryption {
        if matches!(format, Some(Format::Sec1)) {
            let decrypted = pkcs5::decrypt_legacy_pem(&secret, password, enc)?;
            return self::pkcs8::decode_pkcs8(&decrypted, None);
        }
        return decode_pkcs5(&secret, password, enc);
    }

    match format {
        Some(Format::Openssh) => decode_openssh(&secret, password),
        #[cfg(feature = "key-rsa")]
        Some(Format::Rsa) => Ok(decode_rsa_pkcs1_der(&secret)?.into()),
        Some(Format::Pkcs8Encrypted) => {
            let password = password.ok_or(Error::KeyIsEncrypted)?;
            self::pkcs8::decode_pkcs8(&secret, Some(password.as_bytes()))
        }
        Some(Format::Sec1 | Format::Pkcs8) => self::pkcs8::decode_pkcs8(&secret, None),
        None => Err(Error::CouldNotReadKey),
    }
}

pub fn encode_pkcs8_pem<W: Write>(key: &PrivateKey, mut w: W) -> Result<(), Error> {
    let x = self::pkcs8::encode_pkcs8(key)?;
    w.write_all(b"-----BEGIN PRIVATE KEY-----\n")?;
    w.write_all(BASE64_MIME.encode(&x).as_bytes())?;
    w.write_all(b"\n-----END PRIVATE KEY-----\n")?;
    Ok(())
}

#[cfg(feature = "key-encryption")]
pub fn encode_pkcs8_pem_encrypted<W: Write>(
    key: &PrivateKey,
    pass: &[u8],
    rounds: u32,
    mut w: W,
) -> Result<(), Error> {
    let x = self::pkcs8::encode_pkcs8_encrypted(pass, rounds, key)?;
    w.write_all(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")?;
    w.write_all(BASE64_MIME.encode(&x).as_bytes())?;
    w.write_all(b"\n-----END ENCRYPTED PRIVATE KEY-----\n")?;
    Ok(())
}

#[cfg(feature = "key-rsa")]
fn decode_rsa_pkcs1_der(secret: &[u8]) -> Result<ssh_key::private::RsaKeypair, Error> {
    use std::convert::TryInto;

    use pkcs1::DecodeRsaPrivateKey;

    Ok(rsa::PrivateKey::from_pkcs1_der(secret)?.try_into()?)
}
