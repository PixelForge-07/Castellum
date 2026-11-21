//! Key generation and encrypted key storage.
//!
//! - The *vault key* (32 bytes) is what will encrypt the user's data.
//! - The master password is never stored. It is stretched with Argon2id into a
//!   wrapping key, and the vault key is stored encrypted under that.
//! - Unlocking means decrypting: a wrong password fails the authentication tag.

use std::{
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"CSTL";
const VERSION: u8 = 1; // bump if the file layout or Argon2 settings ever change
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

// Argon2id cost: 64 MiB, 3 passes, 1 lane (roughly a second on a typical PC)
const ARGON_MEM_KIB: u32 = 64 * 1024;
const ARGON_PASSES: u32 = 3;
const ARGON_LANES: u32 = 1;

// File: magic | version | kind | pw_salt | key_salt | nonce | ciphertext+tag
const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN + SALT_LEN + NONCE_LEN; // 50
const FILE_LEN: usize = HEADER_LEN + KEY_LEN + TAG_LEN; // 98

/// What the user chose on the key setup screen.
pub enum KeyChoice {
    /// A randomly generated key (shown to the user so they can save it).
    Random(Zeroizing<[u8; KEY_LEN]>),
    /// A key the user typed. Stretched with Argon2id before use.
    Custom(Zeroizing<String>),
}

impl KeyChoice {
    fn kind(&self) -> u8 {
        match self {
            KeyChoice::Random(_) => 0,
            KeyChoice::Custom(_) => 1,
        }
    }
}

#[derive(Debug)]
pub enum VaultError {
    AlreadyExists,
    NotFound,
    NothingToSave,
    WrongPassword,
    Corrupt,
    Io(io::Error),
    Crypto(&'static str),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::AlreadyExists => write!(f, "A vault already exists on this device."),
            VaultError::NotFound => write!(f, "No vault was found on this device."),
            VaultError::NothingToSave => write!(f, "Nothing to save. Go back and choose a key again."),
            VaultError::WrongPassword => write!(f, "Wrong password, or the vault file is damaged."),
            VaultError::Corrupt => write!(f, "The vault file is damaged or from a different version."),
            VaultError::Io(e) => write!(f, "Could not read or write the vault: {e}"),
            VaultError::Crypto(msg) => write!(f, "Encryption error: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<io::Error> for VaultError {
    fn from(e: io::Error) -> Self {
        VaultError::Io(e)
    }
}

// ------------------------------------------------------------------ key generation

/// Generates a random 256-bit key.
pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
    let mut os_bytes = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut os_bytes[..]).expect("OS randomness unavailable");

    let mut hasher = blake3::Hasher::new();
    hasher.update(&os_bytes[..]); // the real entropy

    // Adds very little, but doesn't hurt
    if let Ok(components) = sysinfo::Components::new_with_refreshed_list() {
        for component in &components {
            if let Some(t) = component.temperature() {
                hasher.update(&t.to_le_bytes());
            }
        }
    }

    let key: [u8; KEY_LEN] = hasher.finalize().into();
    Zeroizing::new(key)
}

/// 64 hex characters as 8 groups of 8, two groups per line, so it fits the card.
pub fn format_key(key: &[u8; KEY_LEN]) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let groups: Vec<&str> = (0..8).map(|i| &hex[i * 8..(i + 1) * 8]).collect();
    groups
        .chunks(2)
        .map(|pair| pair.join("-"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Same key as `format_key`, but on two lines (4 groups each) for wide layouts.
/// used for displaying access key to `access key` window, previous `format_key` will likely
/// not be used a second time.
pub fn format_key_wide(key: &[u8; KEY_LEN]) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let groups: Vec<&str> = (0..8).map(|i| &hex[i * 8..(i + 1) * 8]).collect();
    groups
        .chunks(4)
        .map(|row| row.join("-"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ------------------------------------------------------------------ storage

pub fn vault_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Castellum")
        .join("vault.bin")
}

#[allow(dead_code)] // will be used by the login screen
pub fn vault_exists() -> bool {
    vault_path().exists()
}

/// Saves the vault key, encrypted under a key derived from `password`.
/// Refuses to overwrite an existing vault.
pub fn create_vault(path: &Path, choice: &KeyChoice, password: &str) -> Result<(), VaultError> {
    if path.exists() {
        return Err(VaultError::AlreadyExists);
    }

    let pw_salt = random_bytes::<SALT_LEN>();
    let key_salt = random_bytes::<SALT_LEN>();
    let nonce = random_bytes::<NONCE_LEN>();

    // The key that will encrypt the user's data
    let vault_key: Zeroizing<[u8; KEY_LEN]> = match choice {
        KeyChoice::Random(k) => k.clone(),
        KeyChoice::Custom(text) => stretch(text.as_bytes(), &key_salt)?,
    };

    // Header is authenticated, so tampering with it makes decryption fail
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(choice.kind());
    header.extend_from_slice(&pw_salt);
    header.extend_from_slice(&key_salt);
    header.extend_from_slice(&nonce);

    let wrap_key = stretch(password.as_bytes(), &pw_salt)?;
    let sealed = cipher(&wrap_key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &vault_key[..], aad: &header[..] },
        )
        .map_err(|_| VaultError::Crypto("encryption failed"))?;

    let mut file_bytes = header;
    file_bytes.extend_from_slice(&sealed);
    write_private(path, &file_bytes)
}

/// Returns the vault key if `password` is correct. Not used by the UI yet.
#[allow(dead_code)]
pub fn unlock_vault(path: &Path, password: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(VaultError::NotFound),
        Err(e) => return Err(e.into()),
    };
    if data.len() != FILE_LEN || data[..4] != MAGIC[..] || data[4] != VERSION {
        return Err(VaultError::Corrupt);
    }

    let (header, sealed) = data.split_at(HEADER_LEN);
    let pw_salt: [u8; SALT_LEN] = header[6..6 + SALT_LEN].try_into().map_err(|_| VaultError::Corrupt)?;
    let nonce = &header[6 + 2 * SALT_LEN..];

    let wrap_key = stretch(password.as_bytes(), &pw_salt)?;
    let plain = cipher(&wrap_key)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: header })
        .map_err(|_| VaultError::WrongPassword)?;
    let plain = Zeroizing::new(plain);

    let key: [u8; KEY_LEN] = plain[..].try_into().map_err(|_| VaultError::Corrupt)?;
    Ok(Zeroizing::new(key))
}

// ------------------------------------------------------------------ helpers

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

/// Turns a password (or custom key) into a 32-byte key with Argon2id.
fn stretch(secret: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(ARGON_MEM_KIB, ARGON_PASSES, ARGON_LANES, Some(KEY_LEN))
        .map_err(|_| VaultError::Crypto("invalid Argon2 settings"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(secret, salt, &mut out[..])
        .map_err(|_| VaultError::Crypto("key derivation failed"))?;
    Ok(out)
}

fn cipher(key: &[u8; KEY_LEN]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).expect("key is 32 bytes")
}

/// Writes via a temp file and rename. On Unix the file is readable by the owner only.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let dir = std::env::temp_dir().join(format!("castellum-test-{}", std::process::id()));
        let path = dir.join("vault.bin");

        let key = generate_key();
        let original = *key;
        let choice = KeyChoice::Random(key);

        create_vault(&path, &choice, "correct horse battery").unwrap();
        assert!(matches!(create_vault(&path, &choice, "x"), Err(VaultError::AlreadyExists)));

        let got = unlock_vault(&path, "correct horse battery").unwrap();
        assert_eq!(*got, original);
        assert!(matches!(unlock_vault(&path, "wrong password"), Err(VaultError::WrongPassword)));

        let _ = fs::remove_dir_all(&dir);
    }
}