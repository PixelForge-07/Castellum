//! Key generation and encrypted storage.
//!
//! Two files live in the app's data folder:
//!
//! - `vault.bin`: the *vault key*, encrypted under a key derived from the master
//!   password (Argon2id). The password itself is never stored.
//! - `passwords.bin`: the saved passwords, encrypted under the *vault key*
//!   (ChaCha20-Poly1305). It is rewritten on every change.
//!
//! Anyone holding the vault key can decrypt `passwords.bin` without the password,
//! so the key must be guarded like a master secret.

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
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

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

// vault.bin: magic | version | kind | pw_salt | key_salt | nonce | ciphertext+tag
const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN + SALT_LEN + NONCE_LEN; // 50
const FILE_LEN: usize = HEADER_LEN + KEY_LEN + TAG_LEN; // 98

// passwords.bin: magic | version | nonce | ciphertext+tag
const DATA_MAGIC: &[u8; 4] = b"CSTD";
const DATA_VERSION: u8 = 1;
const DATA_HEADER_LEN: usize = 4 + 1 + NONCE_LEN; // 17
const PAD_TO: usize = 1024; // plaintext is padded so the file size doesn't reveal the entry count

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

/// One saved login.
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub website: String,
    pub username: String,
    pub password: String,
}

// Wipe the text from memory when an entry is dropped
impl Drop for Entry {
    fn drop(&mut self) {
        self.website.zeroize();
        self.username.zeroize();
        self.password.zeroize();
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
            VaultError::Corrupt => write!(f, "A Castellum data file is damaged or from a different version."),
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

    // Optional extra input: adds very little, but doesn't hurt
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
pub fn format_key_wide(key: &[u8; KEY_LEN]) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let groups: Vec<&str> = (0..8).map(|i| &hex[i * 8..(i + 1) * 8]).collect();
    groups
        .chunks(4)
        .map(|row| row.join("-"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ------------------------------------------------------------------ vault key storage

pub fn vault_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Castellum")
        .join("vault.bin")
}

/// Where the encrypted password list lives, next to `vault.bin`.
pub fn data_path() -> PathBuf {
    vault_path().with_file_name("passwords.bin")
}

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

/// Returns the vault key if `password` is correct.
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

// ------------------------------------------------------------------ saved passwords

/// Reads and decrypts the saved passwords. A missing file means no passwords yet.
pub fn load_entries(key: &[u8; KEY_LEN]) -> Result<Vec<Entry>, VaultError> {
    load_entries_at(&data_path(), key)
}

/// Encrypts the full list under the vault key and replaces the file on disk.
pub fn save_entries(key: &[u8; KEY_LEN], entries: &[Entry]) -> Result<(), VaultError> {
    save_entries_at(&data_path(), key, entries)
}

fn load_entries_at(path: &Path, key: &[u8; KEY_LEN]) -> Result<Vec<Entry>, VaultError> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    if data.len() < DATA_HEADER_LEN + TAG_LEN || data[..4] != DATA_MAGIC[..] || data[4] != DATA_VERSION {
        return Err(VaultError::Corrupt);
    }

    let (header, sealed) = data.split_at(DATA_HEADER_LEN);
    let nonce = &header[5..];
    let plain = cipher(key)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: header })
        .map_err(|_| VaultError::Corrupt)?;
    let plain = Zeroizing::new(plain);

    serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt)
}

fn save_entries_at(path: &Path, key: &[u8; KEY_LEN], entries: &[Entry]) -> Result<(), VaultError> {
    let json = Zeroizing::new(
        serde_json::to_vec(entries).map_err(|_| VaultError::Crypto("could not serialize the list"))?,
    );

    // Pad with spaces (valid JSON whitespace) up to a multiple of PAD_TO bytes.
    // The buffer is sized up front so it never reallocates and leaves a stray copy behind.
    let padded_len = json.len().div_ceil(PAD_TO).max(1) * PAD_TO;
    let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
    plain.extend_from_slice(&json);
    plain.resize(padded_len, b' ');

    // A fresh random nonce on every save
    let nonce = random_bytes::<NONCE_LEN>();
    let mut file_bytes = Vec::with_capacity(DATA_HEADER_LEN + padded_len + TAG_LEN);
    file_bytes.extend_from_slice(DATA_MAGIC);
    file_bytes.push(DATA_VERSION);
    file_bytes.extend_from_slice(&nonce);

    let sealed = cipher(key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &plain[..], aad: &file_bytes[..] },
        )
        .map_err(|_| VaultError::Crypto("encryption failed"))?;
    file_bytes.extend_from_slice(&sealed);

    write_private(path, &file_bytes)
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

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("castellum-test-{name}-{}", std::process::id()))
    }

    fn entry(site: &str, user: &str, pw: &str) -> Entry {
        Entry { website: site.into(), username: user.into(), password: pw.into() }
    }

    #[test]
    fn vault_round_trip_and_wrong_password() {
        let dir = temp_dir("vault");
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

    #[test]
    fn entries_round_trip_tamper_and_wrong_key() {
        let dir = temp_dir("entries");
        let path = dir.join("passwords.bin");
        let key = *generate_key();

        // No file yet means an empty list
        assert!(load_entries_at(&path, &key).unwrap().is_empty());

        let list = vec![
            entry("example.com", "alice", "p@ss word \"quoted\" ünïcode"),
            entry("other.net", "", "second"),
        ];
        save_entries_at(&path, &key, &list).unwrap();

        let back = load_entries_at(&path, &key).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].website, "example.com");
        assert_eq!(back[0].password, "p@ss word \"quoted\" ünïcode");
        assert_eq!(back[1].username, "");

        // Padding: the file is a whole number of padded blocks plus the header and tag
        let size = fs::read(&path).unwrap().len();
        assert_eq!((size - DATA_HEADER_LEN - TAG_LEN) % PAD_TO, 0);

        // The plaintext must not appear in the file
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"example.com"));

        // A different key can't read it
        let other_key = *generate_key();
        assert!(matches!(load_entries_at(&path, &other_key), Err(VaultError::Corrupt)));

        // Flipping any byte is detected
        let mut tampered = raw.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        fs::write(&path, &tampered).unwrap();
        assert!(matches!(load_entries_at(&path, &key), Err(VaultError::Corrupt)));

        // Saving again uses a fresh nonce, so the bytes differ even for the same list
        save_entries_at(&path, &key, &list).unwrap();
        let first = fs::read(&path).unwrap();
        save_entries_at(&path, &key, &list).unwrap();
        let second = fs::read(&path).unwrap();
        assert_ne!(first, second);

        // Deleting down to an empty list still works
        save_entries_at(&path, &key, &[]).unwrap();
        assert!(load_entries_at(&path, &key).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}