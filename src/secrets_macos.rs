//! macOS Keychain-backed encryption for account and proxy data.
//!
//! The encryption key is kept in the user's login Keychain; the encrypted
//! records remain in NabyTune's Application Support directory.

use std::sync::Mutex;

use anyhow::{anyhow, ensure, Context as _, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use security_framework::passwords::{get_generic_password, set_generic_password};

const SEALED: &[u8] = b"NabyTune sealed 1\n";
const SERVICE: &str = "com.nabytune.player";
const ACCOUNT: &str = "storage-key";
type Key = [u8; 32];

pub fn protect(data: &[u8], seal: bool) -> Result<Vec<u8>> {
    if seal {
        seal_with(&key(true)?, data)
    } else {
        ensure!(data.starts_with(SEALED), "Unknown secret format. Please sign in or save your settings again.");
        open_with(&key(false)?, data)
    }
}

fn cipher(key: &Key) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| anyhow!("the Keychain key is not usable"))?))
}

fn seal_with(key: &Key, data: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(|_| anyhow!("no random numbers"))?;
    let mut body = data.to_vec();
    cipher(key)?.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(SEALED), &mut body)
        .map_err(|_| anyhow!("couldn't encrypt"))?;
    Ok([SEALED, &nonce, &body].concat())
}

fn open_with(key: &Key, data: &[u8]) -> Result<Vec<u8>> {
    let rest = &data[SEALED.len()..];
    ensure!(rest.len() > NONCE_LEN, "the file is cut short");
    let (nonce, body) = rest.split_at(NONCE_LEN);
    let mut body = body.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("the file is cut short"))?;
    let length = cipher(key)?.open_in_place(nonce, Aad::from(SEALED), &mut body)
        .map_err(|_| anyhow!("the file doesn't match the Keychain key"))?.len();
    body.truncate(length);
    Ok(body)
}

fn key(create: bool) -> Result<Key> {
    static KEY: Mutex<Option<Key>> = Mutex::new(None);
    let mut known = KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(key) = *known { return Ok(key); }
    let key = match get_generic_password(SERVICE, ACCOUNT) {
        Ok(secret) => secret.try_into().map_err(|_| anyhow!("the Keychain key is damaged"))?,
        Err(error) if create => {
            let mut generated = [0; 32];
            SystemRandom::new().fill(&mut generated).map_err(|_| anyhow!("no random numbers"))?;
            set_generic_password(SERVICE, ACCOUNT, &generated).with_context(|| format!("Could not save the NabyTune key in the macOS Keychain: {error}"))?;
            generated
        }
        Err(error) => return Err(anyhow!("Could not open the NabyTune key in the macOS Keychain: {error}")),
    };
    *known = Some(key);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens() {
        let file = seal_with(&[7; 32], b"SAPISID=secret").unwrap();
        assert!(file.starts_with(SEALED) && !String::from_utf8_lossy(&file).contains("secret"));
        assert_eq!(open_with(&[7; 32], &file).unwrap(), b"SAPISID=secret");
        assert!(open_with(&[8; 32], &file).is_err());
    }
}
