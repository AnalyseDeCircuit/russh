use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use aes::{Aes128, Aes192, Aes256};
use cbc::Decryptor;
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use super::Encryption;
use crate::keys::Error;

/// Decode a secret key in the PKCS#5 format, possibly deciphering it
/// using the supplied password.
pub fn decode_pkcs5(
    secret: &[u8],
    password: Option<&str>,
    enc: Encryption,
) -> Result<PrivateKey, Error> {
    let decrypted = decrypt_legacy_pem(secret, password, enc)?;
    #[cfg(feature = "key-rsa")]
    {
        super::decode_rsa_pkcs1_der(&decrypted).map(Into::into)
    }
    #[cfg(not(feature = "key-rsa"))]
    {
        let _ = decrypted;
        Err(Error::UnsupportedKeyType {
            key_type_string: "RSA".to_string(),
            key_type_raw: vec![],
        })
    }
}

pub(super) fn decrypt_legacy_pem(
    secret: &[u8],
    password: Option<&str>,
    enc: Encryption,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let pass = password.ok_or(Error::KeyIsEncrypted)?.as_bytes();
    match enc {
        Encryption::Aes128Cbc(iv) => decrypt_cbc::<Decryptor<Aes128>>(secret, pass, &iv),
        Encryption::Aes192Cbc(iv) => decrypt_cbc::<Decryptor<Aes192>>(secret, pass, &iv),
        Encryption::Aes256Cbc(iv) => decrypt_cbc::<Decryptor<Aes256>>(secret, pass, &iv),
        #[cfg(feature = "cipher-3des")]
        Encryption::DesEde3Cbc(iv) => decrypt_cbc::<Decryptor<des::TdesEde3>>(secret, pass, &iv),
    }
}

fn decrypt_cbc<D: BlockModeDecrypt + KeyIvInit>(
    secret: &[u8],
    pass: &[u8],
    iv: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Traditional PEM uses EVP_BytesToKey(MD5, 1) only for the key.
    // The header supplies the entire CBC IV, but only its first eight bytes are salt.
    let digest = |previous: &[u8]| {
        let mut context = md5::Context::new();
        context.consume(previous);
        context.consume(pass);
        context.consume(&iv[..8]);
        Zeroizing::new(context.finalize().0)
    };
    let mut key = Zeroizing::new([0u8; 32]);
    let (d1, d2) = key.split_at_mut(16);
    d1.copy_from_slice(&*digest(&[]));
    if D::key_size() > 16 {
        d2.copy_from_slice(&*digest(d1));
    }

    let cipher =
        D::new_from_slices(&key[..D::key_size()], iv).map_err(|_| Error::InvalidParameters)?;
    let mut decrypted = Zeroizing::new(secret.to_vec());
    let len = cipher.decrypt_padded::<Pkcs7>(&mut decrypted)?.len();
    decrypted.truncate(len);
    Ok(decrypted)
}
