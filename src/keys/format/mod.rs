use std::io::Write;

#[cfg(feature = "key-encryption")]
use data_encoding::HEXLOWER_PERMISSIVE;
use data_encoding::BASE64_MIME;
use ssh_key::PrivateKey;

use super::is_base64_char;
use crate::keys::Error;

pub mod openssh;

#[cfg(test)]
mod tests;

pub use self::openssh::*;

#[cfg(feature = "key-encryption")]
pub mod pkcs5;
#[cfg(feature = "key-encryption")]
pub use self::pkcs5::*;

pub mod pkcs8;

/// Traditional PEM ciphers and their IVs, for import only.
#[cfg(feature = "key-encryption")]
#[derive(Clone, Copy, Debug)]
pub enum Encryption {
    Aes128Cbc([u8; 16]),
    Aes192Cbc([u8; 16]),
    Aes256Cbc([u8; 16]),
    #[cfg(feature = "cipher-3des")]
    DesEde3Cbc([u8; 8]),
}

fn unsupported_cipher(name: &str) -> Error {
    Error::UnsupportedKeyType {
        key_type_string: format!("PEM cipher {name}"),
        key_type_raw: name.as_bytes().to_vec(),
    }
}

#[cfg(feature = "key-encryption")]
fn parse_dek_info(value: &str) -> Result<Encryption, Error> {
    fn iv<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
        HEXLOWER_PERMISSIVE
            .decode(hex.trim().as_bytes())
            .map_err(|_| Error::InvalidParameters)?
            .try_into()
            .map_err(|_| Error::InvalidParameters)
    }

    let (name, hex) = value.split_once(',').ok_or(Error::InvalidParameters)?;
    match name.trim().to_ascii_uppercase().as_str() {
        "AES-128-CBC" => Ok(Encryption::Aes128Cbc(iv(hex)?)),
        "AES-192-CBC" => Ok(Encryption::Aes192Cbc(iv(hex)?)),
        "AES-256-CBC" => Ok(Encryption::Aes256Cbc(iv(hex)?)),
        #[cfg(feature = "cipher-3des")]
        "DES-EDE3-CBC" => Ok(Encryption::DesEde3Cbc(iv(hex)?)),
        other => Err(unsupported_cipher(other)),
    }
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
    let mut encrypted = false;
    let mut dek_info = None;
    let secret = {
        let mut sec = String::new();
        for l in secret.lines().map(str::trim) {
            if format.is_some() {
                if l.starts_with("-----END ") {
                    break;
                }
                if let Some((name, value)) = l.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("Proc-Type") {
                        encrypted |= value.split_once(',').is_some_and(|(version, kind)| {
                            version.trim() == "4" && kind.trim().eq_ignore_ascii_case("ENCRYPTED")
                        });
                    } else if name.trim().eq_ignore_ascii_case("DEK-Info")
                        && dek_info.replace(value.trim()).is_some()
                    {
                        return Err(Error::InvalidParameters);
                    }
                } else if l.chars().all(is_base64_char) {
                    sec.push_str(l);
                }
                continue;
            }
            if l == "-----BEGIN OPENSSH PRIVATE KEY-----" {
                format = Some(Format::Openssh);
            } else if l == "-----BEGIN RSA PRIVATE KEY-----" {
                #[cfg(feature = "key-rsa")]
                {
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
                format = Some(Format::Pkcs8Encrypted);
            } else if l == "-----BEGIN PRIVATE KEY-----" {
                format = Some(Format::Pkcs8);
            } else if l == "-----BEGIN EC PRIVATE KEY-----"
                || (cfg!(feature = "guomi") && l == "-----BEGIN SM2 PRIVATE KEY-----")
            {
                format = Some(Format::Sec1);
            }
        }
        sec
    };

    // Either header rules out plaintext DER, even if the other header is missing.
    #[cfg(not(feature = "key-encryption"))]
    if let Some(info) = dek_info {
        let name = info.split_once(',').map_or(info, |(name, _)| name);
        return Err(unsupported_cipher(name.trim()));
    }
    #[cfg(feature = "key-encryption")]
    let legacy_encryption = dek_info.map(parse_dek_info).transpose()?;
    if encrypted || dek_info.is_some() {
        password.ok_or(Error::KeyIsEncrypted)?;
        if dek_info.is_none() {
            return Err(Error::InvalidParameters);
        }
    }

    let secret = BASE64_MIME.decode(secret.as_bytes())?;
    #[cfg(feature = "key-encryption")]
    let secret = match legacy_encryption {
        Some(enc) => pkcs5::decrypt_legacy_pem(&secret, password, enc)?,
        None => zeroize::Zeroizing::new(secret),
    };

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
