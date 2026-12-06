use aes::*;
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
    use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};

    let pass = password.ok_or(Error::KeyIsEncrypted)?;
    let Encryption::Aes128Cbc(iv) = enc else {
        return Err(Error::InvalidParameters);
    };

    // OpenSSH uses OpenSSL's traditional PEM key derivation with AES-128-CBC.
    let mut context = md5::Context::new();
    context.consume(pass.as_bytes());
    context.consume(iv.split_at(8).0);
    let key = Zeroizing::new(context.finalize().0);

    let cipher = cbc::Decryptor::<Aes128>::new((&*key).into(), (&iv).into());
    let mut decrypted = Zeroizing::new(secret.to_vec());
    let len = cipher.decrypt_padded::<Pkcs7>(&mut decrypted)?.len();
    decrypted.truncate(len);
    Ok(decrypted)
}
