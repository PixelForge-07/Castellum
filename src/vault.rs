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
    WrongKey,
    TransferMissing,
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
            VaultError::WrongKey => write!(f, "That key doesn't match this transfer file."),
            VaultError::TransferMissing => write!(f, "No Castellum transfer file was found on that drive."),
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

// ------------------------------------------------------------------ transfer files

/// Name of the file written to an external drive.
pub const TRANSFER_FILE_NAME: &str = "castellum-transfer.cstx";

// castellum-transfer.cstx: magic | version | key check | nonce | ciphertext+tag
const XFER_MAGIC: &[u8; 4] = b"CSTX";
const XFER_VERSION: u8 = 1;
const KEY_CHECK_LEN: usize = 8;
const XFER_HEADER_LEN: usize = 4 + 1 + KEY_CHECK_LEN + NONCE_LEN; // 25
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024; // refuse absurdly large files

/// A short fingerprint of a key, stored in the file header. It lets an import say
/// "wrong key" instead of "damaged file". It is derived under its own context, so it
/// reveals nothing useful about the key itself.
fn key_check(key: &[u8; KEY_LEN]) -> [u8; KEY_CHECK_LEN] {
    let digest = blake3::derive_key("Castellum transfer key check v1", key);
    let mut out = [0u8; KEY_CHECK_LEN];
    out.copy_from_slice(&digest[..KEY_CHECK_LEN]);
    out
}

/// Writes all `entries`, encrypted under the vault key, to `path` (on an external drive).
pub fn export_transfer(path: &Path, key: &[u8; KEY_LEN], entries: &[Entry]) -> Result<(), VaultError> {
    let json = Zeroizing::new(
        serde_json::to_vec(entries).map_err(|_| VaultError::Crypto("could not serialize the list"))?,
    );

    // Same padding as passwords.bin: the file size doesn't reveal the exact entry count
    let padded_len = json.len().div_ceil(PAD_TO).max(1) * PAD_TO;
    let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
    plain.extend_from_slice(&json);
    plain.resize(padded_len, b' ');

    let nonce = random_bytes::<NONCE_LEN>();
    let mut file_bytes = Vec::with_capacity(XFER_HEADER_LEN + padded_len + TAG_LEN);
    file_bytes.extend_from_slice(XFER_MAGIC);
    file_bytes.push(XFER_VERSION);
    file_bytes.extend_from_slice(&key_check(key));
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

/// Reads a transfer file and checks that it really is one.
fn read_transfer(path: &Path) -> Result<Vec<u8>, VaultError> {
    let size = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(VaultError::TransferMissing),
        Err(e) => return Err(e.into()),
    };
    if size > MAX_TRANSFER_BYTES {
        return Err(VaultError::Corrupt);
    }

    let data = fs::read(path)?;
    if data.len() < XFER_HEADER_LEN + TAG_LEN || data[..4] != XFER_MAGIC[..] || data[4] != XFER_VERSION {
        return Err(VaultError::Corrupt);
    }
    Ok(data)
}

/// Was this transfer file made with `key`? (Checked from the header, nothing is decrypted.)
pub fn transfer_is_for_key(path: &Path, key: &[u8; KEY_LEN]) -> Result<bool, VaultError> {
    let data = read_transfer(path)?;
    Ok(data[5..5 + KEY_CHECK_LEN] == key_check(key)[..])
}

/// Decrypts a transfer file with `key` (the key of the device it was made on).
pub fn import_transfer(path: &Path, key: &[u8; KEY_LEN]) -> Result<Vec<Entry>, VaultError> {
    let data = read_transfer(path)?;
    if data[5..5 + KEY_CHECK_LEN] != key_check(key)[..] {
        return Err(VaultError::WrongKey);
    }

    let (header, sealed) = data.split_at(XFER_HEADER_LEN);
    let nonce = &header[5 + KEY_CHECK_LEN..];
    let plain = cipher(key)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: header })
        .map_err(|_| VaultError::Corrupt)?;
    let plain = Zeroizing::new(plain);

    serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt)
}

/// Turns a typed key back into bytes. Accepts the 64 hex digits as displayed, with or
/// without dashes, spaces and line breaks. Returns None if it isn't exactly 64 hex digits.
pub fn parse_key(text: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let digits: Zeroizing<String> =
        Zeroizing::new(text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect());
    if digits.len() != KEY_LEN * 2 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Adds `incoming` entries to `existing`, skipping exact duplicates (same website,
/// username and password). Returns the combined list, sorted by website, and how many
/// entries were actually added.
pub fn merge_entries(existing: &[Entry], incoming: &[Entry]) -> (Vec<Entry>, usize) {
    let mut merged: Vec<Entry> = existing.to_vec();
    let mut added = 0;
    for entry in incoming {
        let duplicate = merged.iter().any(|m| {
            m.website == entry.website && m.username == entry.username && m.password == entry.password
        });
        if !duplicate {
            merged.push(entry.clone());
            added += 1;
        }
    }
    merged.sort_by_key(|e| e.website.to_lowercase());
    (merged, added)
}

// ------------------------------------------------------------------ changing the password or key

/// Builds the contents of vault.bin: `vault_key` encrypted under a key derived from `password`.
fn vault_file_bytes(
    vault_key: &[u8; KEY_LEN],
    kind: u8,
    key_salt: &[u8; SALT_LEN],
    password: &str,
) -> Result<Vec<u8>, VaultError> {
    let pw_salt = random_bytes::<SALT_LEN>();
    let nonce = random_bytes::<NONCE_LEN>();

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(kind);
    header.extend_from_slice(&pw_salt);
    header.extend_from_slice(key_salt);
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
    Ok(file_bytes)
}

/// Builds the contents of passwords.bin: the list encrypted under `key`.
fn entries_file_bytes(key: &[u8; KEY_LEN], entries: &[Entry]) -> Result<Vec<u8>, VaultError> {
    let json = Zeroizing::new(
        serde_json::to_vec(entries).map_err(|_| VaultError::Crypto("could not serialize the list"))?,
    );
    let padded_len = json.len().div_ceil(PAD_TO).max(1) * PAD_TO;
    let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
    plain.extend_from_slice(&json);
    plain.resize(padded_len, b' ');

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
    Ok(file_bytes)
}

/// Changes the master password. The vault key and the saved passwords stay exactly as they
/// are; only the lock around the vault key is replaced.
pub fn change_password(path: &Path, old_password: &str, new_password: &str) -> Result<(), VaultError> {
    // This also proves the old password is right
    let key = unlock_vault(path, old_password)?;

    // Keep the kind of key (random or custom) and its salt as they were
    let data = fs::read(path)?;
    let kind = data[5];
    let key_salt: [u8; SALT_LEN] = data[6 + SALT_LEN..6 + 2 * SALT_LEN]
        .try_into()
        .map_err(|_| VaultError::Corrupt)?;

    let bytes = vault_file_bytes(&key, kind, &key_salt, new_password)?;
    write_private(path, &bytes)
}

/// Switches to a new access key: every saved password is re-encrypted under it, and the new
/// key is locked with the (unchanged) master password. Returns the new key.
pub fn change_access_key(
    vault_file: &Path,
    data_file: &Path,
    password: &str,
    choice: &KeyChoice,
    entries: &[Entry],
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    // 1. The password proves the person is allowed to do this
    unlock_vault(vault_file, password)?;

    // 2. The new key. A custom key is stretched with a fresh salt of its own.
    let key_salt = random_bytes::<SALT_LEN>();
    let new_key: Zeroizing<[u8; KEY_LEN]> = match choice {
        KeyChoice::Random(k) => k.clone(),
        KeyChoice::Custom(text) => stretch(text.as_bytes(), &key_salt)?,
    };

    // 3. Build both new files completely before touching either one
    let new_vault = vault_file_bytes(&new_key, choice.kind(), &key_salt, password)?;
    let new_data = entries_file_bytes(&new_key, entries)?;

    // 4. Swap them in. The old contents are kept in memory so a failure can be undone.
    let old_data = match fs::read(data_file) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    write_private(data_file, &new_data)?;
    if let Err(e) = write_private(vault_file, &new_vault) {
        match old_data {
            Some(bytes) => {
                let _ = write_private(data_file, &bytes);
            }
            None => {
                let _ = fs::remove_file(data_file);
            }
        }
        return Err(e);
    }
    Ok(new_key)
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

    #[test]
    fn transfer_round_trip_and_key_rules() {
        let dir = temp_dir("transfer");
        let path = dir.join(TRANSFER_FILE_NAME);
        let key = *generate_key();
        let other = *generate_key();
        let list = vec![entry("a.com", "u", "p1"), entry("b.com", "v", "p2")];

        export_transfer(&path, &key, &list).unwrap();
        assert!(transfer_is_for_key(&path, &key).unwrap());
        assert!(!transfer_is_for_key(&path, &other).unwrap());
        assert!(matches!(import_transfer(&path, &other), Err(VaultError::WrongKey)));

        let got = import_transfer(&path, &key).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].password, "p2");

        // Nothing readable in the file, and a missing file is reported as such
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"a.com"));
        assert!(matches!(
            import_transfer(&dir.join("nope.cstx"), &key),
            Err(VaultError::TransferMissing)
        ));

        // Flipping a byte is detected
        let mut tampered = raw.clone();
        let last = tampered.len() - 3;
        tampered[last] ^= 1;
        fs::write(&path, &tampered).unwrap();
        assert!(matches!(import_transfer(&path, &key), Err(VaultError::Corrupt)));

        // Merging skips exact duplicates and keeps the list sorted
        let existing = vec![entry("a.com", "u", "p1"), entry("c.com", "w", "p3")];
        let (merged, added) = merge_entries(&existing, &got);
        assert_eq!(added, 1);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].website, "a.com");
        assert_eq!(merged[1].website, "b.com");
        assert_eq!(merged[2].website, "c.com");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_key_accepts_the_displayed_formats() {
        let key = *generate_key();
        assert_eq!(*parse_key(&format_key(&key)).unwrap(), key);
        assert_eq!(*parse_key(&format_key_wide(&key)).unwrap(), key);
        assert_eq!(*parse_key(&format!("  {}  ", format_key(&key).to_uppercase())).unwrap(), key);

        assert!(parse_key("not a key").is_none());
        assert!(parse_key(&"+1".repeat(32)).is_none()); // signs aren't hex digits
        assert!(parse_key(&format!("{}0", format_key(&key))).is_none()); // 65 digits
        assert!(parse_key("").is_none());
    }

    #[test]
    fn password_and_key_changes_keep_the_data_readable() {
        let dir = temp_dir("changes");
        let vault = dir.join("vault.bin");
        let data = dir.join("passwords.bin");

        let key = generate_key();
        let original = *key;
        create_vault(&vault, &KeyChoice::Random(key), "old password 123").unwrap();
        let list = vec![entry("a.com", "u", "p1")];
        save_entries_at(&data, &original, &list).unwrap();

        // New password: same key, and the old password stops working
        change_password(&vault, "old password 123", "new password 456").unwrap();
        assert!(matches!(unlock_vault(&vault, "old password 123"), Err(VaultError::WrongPassword)));
        assert_eq!(*unlock_vault(&vault, "new password 456").unwrap(), original);
        assert_eq!(load_entries_at(&data, &original).unwrap().len(), 1);
        assert!(matches!(change_password(&vault, "wrong", "x"), Err(VaultError::WrongPassword)));

        // New access key: the vault key changes and the data moves to it
        let fresh = generate_key();
        let fresh_bytes = *fresh;
        let returned =
            change_access_key(&vault, &data, "new password 456", &KeyChoice::Random(fresh), &list).unwrap();
        assert_eq!(*returned, fresh_bytes);
        assert_eq!(*unlock_vault(&vault, "new password 456").unwrap(), fresh_bytes);
        assert_eq!(load_entries_at(&data, &fresh_bytes).unwrap()[0].password, "p1");
        assert!(matches!(load_entries_at(&data, &original), Err(VaultError::Corrupt)));

        // A wrong password changes nothing
        let other = generate_key();
        assert!(matches!(
            change_access_key(&vault, &data, "nope", &KeyChoice::Random(other), &list),
            Err(VaultError::WrongPassword)
        ));
        assert_eq!(load_entries_at(&data, &fresh_bytes).unwrap().len(), 1);

        // A custom key works the same way
        let custom = KeyChoice::Custom(Zeroizing::new("correct horse battery staple".to_string()));
        let third = change_access_key(&vault, &data, "new password 456", &custom, &list).unwrap();
        assert_eq!(load_entries_at(&data, &third).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}