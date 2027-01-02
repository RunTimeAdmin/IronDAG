use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::collections::{HashMap, VecDeque};
use std::process::{Child, Command, Stdio};
use std::fs;
use std::path::{Path, PathBuf};
use std::io::{BufRead, BufReader};
use std::thread;
use tauri::State;
use zeroize::Zeroizing;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use aes_gcm::aead::{Aead, Payload};
use argon2::{Algorithm, Argon2, Params, Version};

mod pqkeys;
use pqkeys::{Scheme, WalletKey};

// ----------------------------------------------------------------------------
// Key Management (in-memory keystore)
// ----------------------------------------------------------------------------

/// An AES-256 key, wiped when dropped.
type FileKey = Zeroizing<[u8; 32]>;

struct KeyStore {
    /// Post-quantum signing key (ML-DSA-65, SLH-DSA or SQIsign level III)
    secret_key: Option<WalletKey>,
    /// The loaded key is the one in the keystore file
    saved: bool,
    /// AES key of the contacts and accounts files, from the keystore
    encryption_key: Option<FileKey>,
}

impl KeyStore {
    fn new() -> Self {
        Self { secret_key: None, saved: false, encryption_key: None }
    }

    /// Load a created or imported key. Refused while the loaded key exists only in memory,
    /// because this would destroy it.
    fn set_new_key(&mut self, key: WalletKey) -> Result<(), String> {
        if self.secret_key.is_some() && !self.saved {
            return Err("The loaded key is not saved yet. Save it or discard it first.".to_string());
        }
        self.secret_key = Some(key);
        self.saved = false;
        Ok(())
    }

    /// The loaded key, for `create_keystore`. The keystore's own key is refused: a new
    /// password for it goes through `change_keystore_password`, which needs the current
    /// one. Otherwise a script in the webview could save an unlocked key under a password
    /// it chose, and signing and `export_private_key` would then accept that password.
    fn key_to_save(&self) -> Result<WalletKey, String> {
        if self.saved {
            return Err("This key is already saved. Use Change password to set a new password.".to_string());
        }
        self.get_key().ok_or_else(|| "No key loaded. Create or import a key first.".to_string())
    }

    /// Load the key of the keystore file, with the data file key stored beside it.
    fn set_saved_key(&mut self, key: WalletKey, encryption_key: FileKey) {
        self.secret_key = Some(key);
        self.saved = true;
        self.encryption_key = Some(encryption_key);
    }

    /// A copy of the key, so callers can sign without holding the keystore lock.
    fn get_key(&self) -> Option<WalletKey> {
        self.secret_key.clone()
    }

    fn get_encryption_key(&self) -> Option<FileKey> {
        self.encryption_key.clone()
    }

    /// The keystore file is gone: forget its keys, but not a key that was never saved.
    fn forget_saved(&mut self) {
        self.encryption_key = None;
        if self.saved {
            self.secret_key = None;
            self.saved = false;
        }
    }
}

// ----------------------------------------------------------------------------
// Encrypted Keystore File Format
// ----------------------------------------------------------------------------

/// Current keystore format. Version 1 (no `version` field) held an Ed25519 key, which the
/// post-quantum chain no longer accepts. Version 3 uses more Argon2id work than 2 and
/// authenticates the version and scheme. Version 2 files still open; changing the password
/// rewrites them as version 3.
const KEYSTORE_VERSION: u32 = 3;

/// Anyone who copies the keystore file can try passwords without a limit.
const MIN_PASSWORD_CHARS: usize = 12;

#[derive(Serialize, Deserialize)]
struct EncryptedKeystore {
    #[serde(default)]
    version: u32,
    /// Signature scheme the encrypted seed is used with (absent in legacy Ed25519 keystores)
    #[serde(default)]
    scheme: Option<Scheme>,
    salt: String,      // hex-encoded 16-byte salt
    nonce: String,     // hex-encoded 12-byte nonce
    ciphertext: String, // hex-encoded encrypted key secret (32-byte seed, or SQIsign secret key)
    /// AES key of the contacts and accounts files, encrypted like the secret (from version 3).
    /// Those files never depend on the password, so changing it replaces this file alone.
    /// In version 2 the key derived from the password encrypts them directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_key: Option<EncryptedFile>,
}

/// Refuse keystores this wallet cannot use, rather than reading an old Ed25519 key as a
/// post-quantum seed (which would silently produce a different, empty account).
fn keystore_scheme(ks: &EncryptedKeystore) -> Result<Scheme, String> {
    match (ks.version, ks.scheme) {
        (2..=KEYSTORE_VERSION, Some(scheme)) => Ok(scheme),
        (v, _) if v > KEYSTORE_VERSION => {
            Err("This keystore was made by a newer version of the wallet.".to_string())
        }
        _ => Err(concat!(
            "This keystore holds a legacy Ed25519 key, which IronDAG no longer accepts. ",
            "Create a new post-quantum key; the old keystore file is kept as a backup ",
            "when you save the new one."
        )
        .to_string()),
    }
}

// ----------------------------------------------------------------------------
// Encryption Helper Functions
// ----------------------------------------------------------------------------

/// Get the data directory for storing keystore and data files
#[tauri::command]
fn get_data_dir() -> Result<PathBuf, String> {
    let data_dir = dirs::data_dir()
        .ok_or_else(|| "Could not determine data directory".to_string())?;
    let app_dir = data_dir.join("irondag");
    fs::create_dir_all(&app_dir)
        .map_err(|e| format!("Failed to create data directory: {}", e))?;
    Ok(app_dir)
}

/// Get the keystore file path
fn get_keystore_path() -> Result<PathBuf, String> {
    Ok(get_data_dir()?.join("keystore.enc"))
}

/// Write a file that only this user can read. The new content replaces the old in one
/// step, so a crash leaves one or the other.
fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.sync_all()
        })
        .and_then(|_| fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("Failed to write {}: {}", path.display(), e)
        })
}

/// An unused `<name>.<unix time>.bak.<extension>` beside `path`.
fn backup_path(path: &Path) -> PathBuf {
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    let extension = path.extension().unwrap_or_default().to_string_lossy();
    let mut stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut backup = path.to_path_buf();
    while backup.exists() {
        backup = path.with_file_name(format!("{}.{}.bak.{}", name, stamp, extension));
        stamp += 1;
    }
    backup
}

/// Derive a 32-byte AES key from password using Argon2id, with the cost the keystore
/// version sets.
fn derive_key_from_password(
    password: &str,
    salt: &[u8; 16],
    version: u32,
) -> Result<FileKey, String> {
    let (memory_kib, passes) = if version >= 3 { (65536, 3) } else { (19456, 2) };
    let params = Params::new(memory_kib, passes, 1, Some(32))
        .map_err(|e| format!("Failed to create Argon2 params: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    
    let mut key = FileKey::default();
    argon2.hash_password_into(password.as_bytes(), salt, key.as_mut_slice())
        .map_err(|e| format!("Key derivation failed: {}", e))?;
    Ok(key)
}

/// Encrypt data using AES-256-GCM. `aad` is authenticated, not stored.
fn encrypt_data(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 12]), String> {
    use rand::Rng;
    
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Failed to create cipher: {}", e))?;
    
    let mut rng = rand::thread_rng();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes);
    
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| format!("Encryption failed: {}", e))?;
    
    Ok((ciphertext, nonce_bytes))
}

/// Decrypt data using AES-256-GCM
fn decrypt_data(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Failed to create cipher: {}", e))?;
    
    let nonce = Nonce::from_slice(nonce);
    let plaintext = cipher.decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| "Wrong password, or the file is damaged".to_string())?;

    Ok(Zeroizing::new(plaintext))
}

// ----------------------------------------------------------------------------
// Address Book
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
struct Contact {
    name: String,
    address: String,
    notes: Option<String>,
}

/// Something encrypted: the address book, the accounts, or the key of both
#[derive(Serialize, Deserialize)]
struct EncryptedFile {
    nonce: String,     // hex-encoded 12-byte nonce
    ciphertext: String, // hex-encoded
}

impl EncryptedFile {
    fn seal(key: &FileKey, plaintext: &[u8], aad: &[u8]) -> Result<Self, String> {
        let (ciphertext, nonce) = encrypt_data(key, plaintext, aad)?;
        Ok(Self { nonce: hex::encode(nonce), ciphertext: hex::encode(ciphertext) })
    }

    fn open(&self, key: &FileKey, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let nonce: [u8; 12] = hex::decode(&self.nonce)
            .map_err(|e| format!("Invalid nonce: {}", e))?
            .try_into()
            .map_err(|_| "Nonce must be 12 bytes")?;
        let ciphertext =
            hex::decode(&self.ciphertext).map_err(|e| format!("Invalid ciphertext: {}", e))?;
        decrypt_data(key, &nonce, &ciphertext, aad)
    }
}

const LOCKED: &str = "Contacts and accounts are encrypted. Unlock the keystore first.";

/// The key for contacts and accounts. `None` only when there is no keystore: while one is
/// locked, changes are refused rather than written as plain text.
fn data_file_key(
    keystore: &Mutex<KeyStore>,
    keystore_path: &Path,
) -> Result<Option<FileKey>, String> {
    let key = keystore.lock().map_err(|e| e.to_string())?.get_encryption_key();
    if key.is_none() && keystore_path.exists() {
        return Err(LOCKED.to_string());
    }
    Ok(key)
}

/// Read the JSON of a data file. `key` is needed if it is encrypted.
fn parse_data_file<T: DeserializeOwned>(json: &str, key: Option<&FileKey>) -> Result<T, String> {
    let damaged = "The contacts or accounts file is damaged";
    let Ok(encrypted) = serde_json::from_str::<EncryptedFile>(json) else {
        // Written while there was no keystore
        return serde_json::from_str(json).map_err(|_| damaged.to_string());
    };
    let plaintext = encrypted
        .open(key.ok_or(LOCKED)?, b"")
        .map_err(|_| "The contacts or accounts file belongs to another keystore".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|_| damaged.to_string())
}

/// `None` if the file does not exist.
fn read_data_file(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(json) => Ok(Some(json)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed to read {}: {}", path.display(), e)),
    }
}

/// Load a data file; a missing one is empty.
fn load_data_file<T: DeserializeOwned + Default>(
    path: &Path,
    key: Option<&FileKey>,
) -> Result<T, String> {
    match read_data_file(path)? {
        Some(json) => parse_data_file(&json, key),
        None => Ok(T::default()),
    }
}

/// Write a data file, encrypted if there is a key.
fn save_data_file<T: Serialize>(
    path: &Path,
    data: &T,
    key: Option<&FileKey>,
) -> Result<(), String> {
    let serialize_error = |e| format!("Serialize error: {}", e);
    let mut json = serde_json::to_string_pretty(data).map_err(serialize_error)?;
    if let Some(key) = key {
        let encrypted = EncryptedFile::seal(key, json.as_bytes(), b"")?;
        json = serde_json::to_string_pretty(&encrypted).map_err(serialize_error)?;
    }
    write_private(path, json.as_bytes())
}

/// Encrypt the data files that are still plain text, or decrypt them all before the keystore
/// is deleted. A file `key` does not open belongs to another keystore, so it is renamed to a
/// backup, as `create_keystore` does with that keystore.
fn convert_data_files(paths: [&Path; 2], key: &FileKey, encrypt: bool) -> Result<(), String> {
    for path in paths {
        let Some(json) = read_data_file(path)? else {
            continue;
        };
        let encrypted = serde_json::from_str::<EncryptedFile>(&json).is_ok();
        match parse_data_file::<Value>(&json, Some(key)) {
            Ok(_) if encrypted == encrypt => {}
            Ok(data) => save_data_file(path, &data, encrypt.then_some(key))?,
            Err(_) => fs::rename(path, backup_path(path))
                .map_err(|e| format!("Failed to back up {}: {}", path.display(), e))?,
        }
    }
    Ok(())
}

/// Whether a saved address is `address`. Older versions saved it as it was typed.
fn is_address(saved: &str, address: &str) -> bool {
    validate_address(saved).is_ok_and(|saved| saved == address)
}

fn already_saved(name: &str) -> String {
    format!("This address is already saved as \"{name}\". Remove that entry first to change it.")
}

/// Contacts by address. The file is read for every call, so a change never starts from a
/// list that could not be read and overwrites it.
struct AddressBook {
    storage_path: PathBuf,
}

impl AddressBook {
    fn add_contact(&self, mut contact: Contact, key: Option<&FileKey>) -> Result<(), String> {
        contact.address = validate_address(&contact.address)?;
        let mut contacts: HashMap<String, Contact> = load_data_file(&self.storage_path, key)?;
        if let Some(saved) = contacts.values().find(|c| is_address(&c.address, &contact.address)) {
            return Err(already_saved(&saved.name));
        }
        contacts.insert(contact.address.clone(), contact);
        save_data_file(&self.storage_path, &contacts, key)
    }

    fn remove_contact(&self, address: &str, key: Option<&FileKey>) -> Result<(), String> {
        let mut contacts: HashMap<String, Contact> = load_data_file(&self.storage_path, key)?;
        contacts.remove(address);
        save_data_file(&self.storage_path, &contacts, key)
    }

    /// By name. Fails while the file cannot be read, so it never looks empty when it is not.
    fn get_contacts(&self, key: Option<&FileKey>) -> Result<Vec<Contact>, String> {
        let contacts: HashMap<String, Contact> = load_data_file(&self.storage_path, key)?;
        let mut contacts: Vec<Contact> = contacts.into_values().collect();
        contacts.sort_by_cached_key(|c| (c.name.to_lowercase(), c.address.clone()));
        Ok(contacts)
    }
}

// ----------------------------------------------------------------------------
// Multi-Account Wallet
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
struct Account {
    name: String,
    address: String,
    // Note: We don't store private keys, only addresses. Keys stay in KeyStore.
}

/// Read for every call, like the address book.
struct Accounts {
    storage_path: PathBuf,
}

impl Accounts {
    fn add_account(&self, mut account: Account, key: Option<&FileKey>) -> Result<(), String> {
        account.address = validate_address(&account.address)?;
        let mut accounts: Vec<Account> = load_data_file(&self.storage_path, key)?;
        if let Some(saved) = accounts.iter().find(|a| is_address(&a.address, &account.address)) {
            return Err(already_saved(&saved.name));
        }
        accounts.push(account);
        save_data_file(&self.storage_path, &accounts, key)
    }

    fn remove_account(&self, address: &str, key: Option<&FileKey>) -> Result<(), String> {
        let mut accounts: Vec<Account> = load_data_file(&self.storage_path, key)?;
        accounts.retain(|a| a.address != address);
        save_data_file(&self.storage_path, &accounts, key)
    }

    /// Fails while the file cannot be read, like the address book.
    fn get_accounts(&self, key: Option<&FileKey>) -> Result<Vec<Account>, String> {
        load_data_file(&self.storage_path, key)
    }
}

// ----------------------------------------------------------------------------
// RPC Configuration
// ----------------------------------------------------------------------------

/// The node the wallet talks to.
#[derive(Clone)]
struct RpcEndpoint {
    url: String,
    /// Sent as X-API-Key. Kept in memory only, and dropped when the URL changes, so a key
    /// never goes to another node.
    api_key: Option<String>,
}

struct RpcConfig {
    endpoint: Mutex<RpcEndpoint>,
    /// API key for every node this app starts, made at each launch
    node_key: String,
}

impl RpcConfig {
    fn set_url(&self, url: String, api_key: Option<String>) -> Result<(), String> {
        let mut endpoint = self.endpoint.lock().map_err(|e| e.to_string())?;
        if endpoint.url != url {
            endpoint.api_key = None;
            endpoint.url = url;
        }
        if api_key.is_some() {
            endpoint.api_key = api_key;
        }
        Ok(())
    }

    /// A copy set to `url`, to try a node while the wallet stays on the one it uses.
    fn trial(&self, url: String, api_key: Option<String>) -> Result<RpcConfig, String> {
        let endpoint = self.endpoint.lock().map_err(|e| e.to_string())?.clone();
        let trial = RpcConfig {
            endpoint: Mutex::new(endpoint),
            node_key: self.node_key.clone(),
        };
        trial.set_url(url, api_key)?;
        Ok(trial)
    }
}

/// Accept https, or http to this machine. Over plain http to anywhere else, someone on the
/// way could read the API key and change balances, nonces and replies.
fn validate_rpc_url(url: &str) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("'{}' is not a URL", url))?;
    let host = parsed.host_str().unwrap_or("");
    let local = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("The node URL must not hold a user name or password".to_string());
    }
    // Store the parsed form, so `HTTP://` and `http://` are one URL to every later check.
    let mut normal = parsed.to_string();
    if parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none() {
        normal.pop();
    }
    match parsed.scheme() {
        "https" => Ok(normal),
        "http" if local => Ok(normal),
        _ => Err(concat!(
            "Use https:// for a node on another machine, ",
            "or http://127.0.0.1:<port> for a local one"
        )
        .to_string()),
    }
}

fn local_rpc_url(port: u16) -> String {
    format!("http://127.0.0.1:{}", port)
}

// ----------------------------------------------------------------------------
// Node Process Management
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
struct NodeProcessInfo {
    id: String,
    pid: u32,
    p2p_port: u16,
    rpc_port: u16,
    data_dir: Option<String>,
    enable_mining: bool,
    peers: Vec<String>,
    log_streaming: bool,
    exit_code: Option<i32>,
    /// The end of its log, once it has exited. `None` while it runs.
    last_log: Option<Vec<String>>,
}

struct LogBuffer {
    enabled: bool,
    max_lines: usize,
    lines: VecDeque<String>,
}

impl LogBuffer {
    fn new(enabled: bool, max_lines: usize) -> Self {
        Self {
            enabled,
            max_lines,
            lines: VecDeque::new(),
        }
    }

    fn push_line(&mut self, line: String) {
        if !self.enabled {
            return;
        }
        if self.lines.len() >= self.max_lines {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }
}

struct NodeProcessEntry {
    child: Child,
    info: NodeProcessInfo,
    log_buffer: Arc<Mutex<LogBuffer>>,
}

struct NodeProcessManager {
    processes: HashMap<String, NodeProcessEntry>,
}

impl NodeProcessManager {
    fn new() -> Self {
        Self {
            processes: HashMap::new(),
        }
    }
}

fn spawn_log_reader<R: std::io::Read + Send + 'static>(
    reader: R,
    log_buffer: Arc<Mutex<LogBuffer>>,
    prefix: &'static str,
) {
    thread::spawn(move || read_log(reader, &log_buffer, prefix));
}

/// Copies `reader` into the log line by line until it ends or fails. Bytes that aren't
/// UTF-8 are replaced, so one bad line doesn't end the log.
fn read_log<R: std::io::Read>(reader: R, log_buffer: &Mutex<LogBuffer>, prefix: &str) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    while matches!(reader.read_until(b'\n', &mut line), Ok(read) if read > 0) {
        if let Ok(mut buffer) = log_buffer.lock() {
            let text = String::from_utf8_lossy(&line);
            buffer.push_line(format!("[{}] {}", prefix, text.trim_end_matches(['\r', '\n'])));
        }
        line.clear();
    }
}

/// Only a debug build looks for a repository checkout. A release build would otherwise run
/// whatever `irondag-blockchain/target/*/irondagd` sits in a folder above the one it was
/// started from.
const LOOK_FOR_CHECKOUT: bool = cfg!(debug_assertions);

fn find_repo_root(start: &Path) -> Result<PathBuf, String> {
    let mut current = start.to_path_buf();
    for _ in 0..6 {
        if current.join("irondag-blockchain").exists() {
            return Ok(current);
        }
        if !current.pop() {
            break;
        }
    }
    Err("Could not find repo root containing irondag-blockchain".to_string())
}

/// Where the app runs a node from.
struct NodeHome {
    /// The node's working directory.
    cwd: PathBuf,
    /// The folder, relative to `cwd`, that holds the node data directories.
    data_root: PathBuf,
    binary: PathBuf,
}

/// The repository root above `start` and the node built in it, when `look` is set and both
/// exist.
fn checkout_node(start: &Path, look: bool) -> Option<(PathBuf, PathBuf)> {
    if !look {
        return None;
    }
    let repo_root = find_repo_root(start).ok()?;
    let binary = resolve_node_binary(&repo_root).ok()?;
    Some((repo_root, binary))
}

/// In a debug build, the repository checkout the app runs in, when there is one and its node
/// is built: the node runs from the repository root with its data in `irondag-blockchain/`.
/// Otherwise, and always in a release build, `irondagd` next to the app's own executable,
/// with its data in the app's data folder. The webview cannot choose another executable.
fn node_home() -> Result<NodeHome, String> {
    let start = std::env::current_dir().map_err(|e| e.to_string())?;
    if let Some((repo_root, binary)) = checkout_node(&start, LOOK_FOR_CHECKOUT) {
        return Ok(NodeHome {
            cwd: repo_root,
            data_root: PathBuf::from("irondag-blockchain"),
            binary,
        });
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let app_dir = exe.parent().ok_or("The app's executable has no folder")?;
    let binary = app_dir.join(if cfg!(windows) { "irondagd.exe" } else { "irondagd" });
    if !binary.is_file() {
        let checkout = if LOOK_FOR_CHECKOUT {
            ", or run the app from an IronDAG repository checkout with irondag-blockchain built"
        } else {
            ""
        };
        return Err(format!(
            "Node binary not found. Put irondagd next to the app (in {}){}.",
            app_dir.display(),
            checkout
        ));
    }
    let cwd = get_data_dir()?.join("nodes");
    fs::create_dir_all(&cwd).map_err(|e| format!("Failed to create {}: {}", cwd.display(), e))?;
    Ok(NodeHome { cwd, data_root: PathBuf::new(), binary })
}

/// The node binary built in this repository.
fn resolve_node_binary(repo_root: &Path) -> Result<PathBuf, String> {
    // Cargo builds the node as `irondagd` (see irondag-blockchain/Cargo.toml [[bin]]).
    let release = if cfg!(windows) {
        repo_root.join("irondag-blockchain").join("target").join("release").join("irondagd.exe")
    } else {
        repo_root.join("irondag-blockchain").join("target").join("release").join("irondagd")
    };
    if release.exists() {
        return Ok(release);
    }

    let debug = if cfg!(windows) {
        repo_root.join("irondag-blockchain").join("target").join("debug").join("irondagd.exe")
    } else {
        repo_root.join("irondag-blockchain").join("target").join("debug").join("irondagd")
    };
    if debug.exists() {
        return Ok(debug);
    }

    Err("Node binary not found. Build irondag-blockchain first.".to_string())
}

/// Resolve a node data directory inside `data_root` (see `NodeHome`). Only a single folder
/// name that starts with `data-` and holds only letters, digits, `-` and `_` is allowed:
/// this path is later passed to `remove_dir_all`, so the webview must not be able to point
/// it at source, build output or any other directory.
fn resolve_data_dir(data_root: &Path, data_dir: &str) -> Result<PathBuf, String> {
    let allowed = data_dir.len() <= 64
        && data_dir
            .strip_prefix("data-")
            .is_some_and(|rest| !rest.is_empty())
        && data_dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !allowed {
        return Err(format!(
            "Data directory must be a folder name like data-node1 (letters, digits, - and _), got '{}'",
            data_dir
        ));
    }
    Ok(data_root.join(data_dir))
}

#[tauri::command]
fn reset_data_dir(
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    data_dir: String,
) -> Result<(), String> {
    let home = node_home()?;
    remove_data_dir(&manager, &home.cwd.join(home.data_root), &data_dir)
}

/// Delete the node data folder `data_dir` in `data_root`, unless a node this app started is
/// using it. The lock is held until the end, so none starts in it meanwhile.
fn remove_data_dir(
    manager: &Mutex<NodeProcessManager>,
    data_root: &Path,
    data_dir: &str,
) -> Result<(), String> {
    let resolved = resolve_data_dir(data_root, data_dir)?;
    let mut manager = manager.lock().map_err(|e| e.to_string())?;
    for NodeProcessEntry { child, info, .. } in manager.processes.values_mut() {
        // Windows and macOS ignore case in folder names
        let uses_it = info.data_dir.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(data_dir));
        if uses_it && !matches!(child.try_wait(), Ok(Some(_))) {
            return Err(format!("Node {} is using {}. Stop it first.", info.id, data_dir));
        }
    }
    if resolved.exists() {
        fs::remove_dir_all(&resolved).map_err(|e| format!("Failed to remove data dir: {}", e))?;
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// JSON-RPC Client
// ----------------------------------------------------------------------------

#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    id: u64,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    #[allow(dead_code)]
    jsonrpc: String,
    result: Option<Value>,
    error: Option<JsonRpcError>,
    #[allow(dead_code)]
    id: Value,
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i32,
    message: String,
    #[allow(dead_code)]
    data: Option<Value>,
}

/// The reply to a batch: one for each call, or a single error for all of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum BatchReply {
    Each(Vec<JsonRpcResponse>),
    Whole(JsonRpcResponse),
}

/// Why an RPC call failed.
struct RpcFailure {
    message: String,
    /// The request may have reached the node, which may have acted on it.
    maybe_done: bool,
}

/// The HTTP client for a node URL, built once and then reused, so calls share its
/// connection pool. One client for `http://` URLs, which skips any system proxy (a node on
/// this machine: a proxy would see the API key), and one for `https://` URLs. Neither
/// follows redirects, which would carry the API key to another server.
fn http_client(url: &str) -> Result<&'static reqwest::Client, String> {
    use std::sync::OnceLock;
    use std::time::Duration;
    static DIRECT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    static PROXIED: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let direct = skips_proxy(url);
    let cell = if direct { &DIRECT } else { &PROXIED };
    cell.get_or_init(|| {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none());
        if direct {
            builder = builder.no_proxy();
        }
        builder.build().map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

/// Plain http is only accepted for this machine, so it never goes through a proxy.
fn skips_proxy(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "http")
}

/// Read the JSON in a reply. A web server in front of the node can answer for it with a page
/// of its own, and then the HTTP status is the reason. A call refused with a 4xx was not carried
/// out. After a 5xx the node may still have acted on it.
async fn read_reply<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, RpcFailure> {
    let status = resp.status();
    let no_answer = |message: String| RpcFailure { message, maybe_done: true };
    let body = resp.bytes().await.map_err(|e| no_answer(e.to_string()))?;
    serde_json::from_slice(&body).map_err(|e| {
        if status.is_client_error() || status.is_server_error() {
            RpcFailure {
                message: format!("The server refused the call: {}", status),
                maybe_done: status.is_server_error(),
            }
        } else {
            no_answer(format!("Cannot read the node's reply: {}", e))
        }
    })
}

async fn call_rpc(
    cfg: &RpcConfig,
    method: &str,
    params: Option<Value>,
) -> Result<Value, String> {
    post_rpc(cfg, method, params, 3).await.map_err(|e| e.message)
}

async fn post_rpc(
    cfg: &RpcConfig,
    method: &str,
    params: Option<Value>,
    timeout_secs: u64,
) -> Result<Value, RpcFailure> {
    use std::time::Duration;

    let not_sent = |message: String| RpcFailure { message, maybe_done: false };
    let no_answer = |message: String| RpcFailure { message, maybe_done: true };
    let RpcEndpoint { url, api_key } =
        cfg.endpoint.lock().map_err(|e| not_sent(e.to_string()))?.clone();
    
    let client = http_client(&url).map_err(not_sent)?;

    let req = JsonRpcRequest {
        jsonrpc: "2.0",
        method,
        params,
        id: 1,
    };

    // The timeout covers the whole call, so a node that stops answering can't hang it.
    let mut http_req = client
        .post(&url)
        .timeout(Duration::from_secs(timeout_secs))
        .json(&req);
    if let Some(key) = api_key {
        http_req = http_req.header("X-API-Key", key);
    }

    let resp = http_req.send().await.map_err(|e| {
        // Checked first: a connection that times out sent nothing
        if e.is_connect() {
            not_sent("Cannot connect to node - ensure it's running".to_string())
        } else if e.is_timeout() {
            no_answer("Connection timeout - node may not be running".to_string())
        } else {
            no_answer(e.to_string())
        }
    })?;
    let body: JsonRpcResponse = read_reply(resp).await?;

    if let Some(err) = body.error {
        return Err(not_sent(format!("RPC error {}: {}", err.code, err.message)));
    }

    Ok(body.result.unwrap_or(Value::Null))
}

/// Send a JSON-RPC batch and return the replies, in whatever order the node sent them.
async fn post_rpc_batch(
    cfg: &RpcConfig,
    calls: &[Value],
    timeout_secs: u64,
) -> Result<Vec<JsonRpcResponse>, String> {
    use std::time::Duration;

    let RpcEndpoint { url, api_key } = cfg.endpoint.lock().map_err(|e| e.to_string())?.clone();
    let client = http_client(&url)?;
    let mut http_req = client
        .post(&url)
        .timeout(Duration::from_secs(timeout_secs))
        .json(calls);
    if let Some(key) = api_key {
        http_req = http_req.header("X-API-Key", key);
    }
    let resp = http_req.send().await.map_err(|e| {
        if e.is_connect() {
            "Cannot connect to node - ensure it's running".to_string()
        } else {
            e.to_string()
        }
    })?;
    match read_reply(resp).await.map_err(|e| e.message)? {
        BatchReply::Each(replies) => Ok(replies),
        BatchReply::Whole(JsonRpcResponse { error: Some(err), .. }) => {
            Err(format!("RPC error {}: {}", err.code, err.message))
        }
        BatchReply::Whole(_) => Err("The node sent one reply for several calls".to_string()),
    }
}

/// The blocks in a batch of `eth_getBlockByNumber` replies (each call's id is its block
/// number), newest first. Errors and heights without a block are left out.
fn newest_blocks_first(mut replies: Vec<JsonRpcResponse>) -> Vec<Value> {
    replies.sort_by_key(|reply| std::cmp::Reverse(reply.id.as_u64().unwrap_or(0)));
    replies
        .into_iter()
        .filter(|reply| reply.error.is_none())
        .filter_map(|reply| reply.result.filter(|block| !block.is_null()))
        .collect()
}

// ----------------------------------------------------------------------------
// Input Validation Helpers
// ----------------------------------------------------------------------------

fn validate_address(addr: &str) -> Result<String, String> {
    let addr = addr.strip_prefix("0x").unwrap_or(addr);
    if addr.len() != 40 {
        return Err(format!("Invalid address: expected 40 hex characters, got {}", addr.len()));
    }
    if !addr.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid address: contains non-hex characters".to_string());
    }
    Ok(format!("0x{}", addr.to_lowercase()))
}

/// Decode a backup's hex secret, which must be `len` bytes.
fn validate_private_key(key: &str, len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let key = key.strip_prefix("0x").unwrap_or(key);
    if key.len() != 2 * len {
        return Err(format!(
            "Invalid private key: expected {} hex characters, got {}",
            2 * len,
            key.len()
        ));
    }
    hex::decode(key)
        .map(Zeroizing::new)
        .map_err(|e| format!("Invalid private key hex: {}", e))
}

/// Parse an amount in IDAG, such as `1.5`, into base units (10^-18 IDAG). Exact: no
/// floating point, and nothing but digits and one point.
fn parse_idag(amount: &str) -> Result<u128, String> {
    let amount = amount.trim();
    let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || fraction.len() > 18 || !digits(whole) || !digits(fraction) {
        return Err(format!(
            "Invalid amount '{}': use a number like 1.5, with up to 18 decimals",
            amount
        ));
    }
    format!("{}{:0<18}", whole, fraction)
        .parse()
        .map_err(|_| format!("Amount '{}' is too large", amount))
}

/// An amount in base units as exact IDAG, the reverse of `parse_idag`.
fn format_idag(units: u128) -> String {
    let one = 10u128.pow(18);
    let text = format!("{}.{:018}", units / one, units % one);
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A peer as the node reads it: `IP:PORT`, or `<node ID, 64 hex digits>@IP:PORT`.
fn validate_peer(peer: &str) -> Result<(), String> {
    let (id, addr) = match peer.split_once('@') {
        Some((id, addr)) => (Some(id.strip_prefix("0x").unwrap_or(id)), addr),
        None => (None, peer),
    };
    let id_ok = id.is_none_or(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    if !id_ok || addr.parse::<std::net::SocketAddr>().is_err() {
        return Err(format!("Peer '{}' must be IP:PORT or NODE_ID@IP:PORT", peer));
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Tauri Commands
// ----------------------------------------------------------------------------

#[tauri::command]
async fn get_node_status(state: State<'_, RpcConfig>) -> Result<Value, String> {
    call_rpc(&state, "irondag_getNodeStatus", None).await
}

#[tauri::command]
fn get_rpc_url(state: State<'_, RpcConfig>) -> Result<String, String> {
    let endpoint = state.endpoint.lock().map_err(|e| e.to_string())?;
    Ok(endpoint.url.clone())
}

/// The API key for `url` when this app started the node there.
fn key_if_started_here(
    config: &RpcConfig,
    manager: &Mutex<NodeProcessManager>,
    url: &str,
) -> Result<Option<String>, String> {
    let started_here = manager
        .lock()
        .map_err(|e| e.to_string())?
        .processes
        .values()
        .any(|node| url == local_rpc_url(node.info.rpc_port));
    Ok(started_here.then(|| config.node_key.clone()))
}

#[tauri::command]
fn set_rpc_url(
    state: State<'_, RpcConfig>,
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    new_url: String,
) -> Result<(), String> {
    let url = validate_rpc_url(&new_url)?;
    let api_key = key_if_started_here(&state, &manager, &url)?;
    state.set_url(url, api_key)
}

/// Ask the node at `url` for its status. The wallet stays on the node it uses.
#[tauri::command]
async fn test_rpc_url(
    state: State<'_, RpcConfig>,
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    url: String,
) -> Result<Value, String> {
    let url = validate_rpc_url(&url)?;
    let api_key = key_if_started_here(&state, &manager, &url)?;
    call_rpc(&state.trial(url, api_key)?, "irondag_getNodeStatus", None).await
}

/// Set the node URL and its API key together, so a key never goes to the node set before.
/// An empty key clears it.
#[tauri::command]
fn set_rpc_api_key(
    state: State<'_, RpcConfig>,
    url: String,
    api_key: String,
) -> Result<(), String> {
    let url = validate_rpc_url(&url)?;
    let api_key = api_key.trim();
    if !api_key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("An API key is letters, digits and symbols, without spaces".to_string());
    }
    *state.endpoint.lock().map_err(|e| e.to_string())? = RpcEndpoint {
        url,
        api_key: (!api_key.is_empty()).then(|| api_key.to_string()),
    };
    Ok(())
}

#[tauri::command]
fn get_node_processes(manager: State<'_, Arc<Mutex<NodeProcessManager>>>) -> Result<Vec<NodeProcessInfo>, String> {
    list_nodes(&manager)
}

/// The nodes this app started. One that has exited is listed once more and then forgotten.
fn list_nodes(manager: &Mutex<NodeProcessManager>) -> Result<Vec<NodeProcessInfo>, String> {
    let mut manager = manager.lock().map_err(|e| e.to_string())?;
    let mut results = Vec::new();
    let mut finished = Vec::new();

    for (id, entry) in manager.processes.iter_mut() {
        match entry.child.try_wait() {
            Ok(Some(status)) => {
                entry.info.exit_code = status.code();
                let buffer = entry.log_buffer.lock().map_err(|e| e.to_string())?;
                entry.info.log_streaming = buffer.enabled;
                let skipped = buffer.lines.len().saturating_sub(200);
                entry.info.last_log = Some(buffer.lines.iter().skip(skipped).cloned().collect());
                results.push(entry.info.clone());
                finished.push(id.clone());
            }
            Ok(None) => {
                entry.info.exit_code = None;
                if let Ok(buffer) = entry.log_buffer.lock() {
                    entry.info.log_streaming = buffer.enabled;
                }
                results.push(entry.info.clone());
            }
            Err(e) => {
                return Err(format!("Failed to query process {}: {}", id, e));
            }
        }
    }

    for id in finished {
        manager.processes.remove(&id);
    }

    Ok(results)
}

/// A port from the node form. A blank field or 0 would let the system pick one, and the
/// wallet would not know which.
fn parse_port(name: &str, text: &str) -> Result<u16, String> {
    text.trim()
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("{} port must be a number from 1 to 65535, got '{}'", name, text))
}

/// Refuse a port or data folder that a node this app started is using. The new node would
/// stop by itself moments later, with the wallet already switched over to it.
fn check_unused(
    manager: &mut NodeProcessManager,
    p2p_port: u16,
    rpc_port: u16,
    data_dir: Option<&str>,
) -> Result<(), String> {
    // Windows and macOS ignore case in folder names
    let folder = data_dir.map(str::to_ascii_lowercase);
    for NodeProcessEntry { child, info, .. } in manager.processes.values_mut() {
        let taken = if info.p2p_port == p2p_port {
            format!("P2P port {}", p2p_port)
        } else if info.rpc_port == rpc_port {
            format!("RPC port {}", rpc_port)
        } else if info.data_dir.as_deref().map(str::to_ascii_lowercase) == folder {
            format!("data folder {}", data_dir.unwrap_or("data"))
        } else {
            continue;
        };
        if !matches!(child.try_wait(), Ok(Some(_))) {
            return Err(format!("Node {} already uses {}. Choose another.", info.id, taken));
        }
    }
    Ok(())
}

/// Command line for `irondagd`, run from the repository root. Every value follows its own
/// flag: the node ignores bare port numbers, and refuses an absolute data directory. A
/// mining node pays the loaded wallet's address; without one it would mine to the node's
/// placeholder address, so starting it is refused.
#[allow(clippy::too_many_arguments)]
fn node_args(
    p2p_port: u16,
    rpc_port: u16,
    data_root: &Path,
    data_dir: Option<&str>,
    enable_mining: bool,
    miner_address: Option<[u8; 20]>,
    no_test_txs: bool,
    peers: &[String],
) -> Result<Vec<String>, String> {
    let mut args = vec![
        "--port".to_string(),
        p2p_port.to_string(),
        "--rpc-port".to_string(),
        rpc_port.to_string(),
    ];
    if let Some(dir) = data_dir {
        let relative = resolve_data_dir(data_root, dir)?;
        args.extend(["--data-dir".to_string(), relative.to_string_lossy().into_owned()]);
    }
    // Mining is enabled by default in the node; only add flag to disable
    if !enable_mining {
        args.push("--disable-mining".to_string());
    } else if let Some(address) = miner_address {
        args.extend(["--miner-address".to_string(), format!("0x{}", hex::encode(address))]);
    } else {
        return Err(
            "Load or create a wallet before starting a mining node, so its rewards go to your \
             address. Or turn mining off."
                .to_string(),
        );
    }
    if no_test_txs {
        args.push("--no-test-txs".to_string());
    }
    for peer in peers {
        validate_peer(peer)?;
        args.extend(["--peer".to_string(), peer.clone()]);
    }
    Ok(args)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn start_node(
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    rpc_config: State<'_, RpcConfig>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    node_id: String,
    p2p_port: String,
    rpc_port: String,
    data_dir: Option<String>,
    enable_mining: bool,
    peers: Option<Vec<String>>,
    log_streaming: bool,
    no_test_txs: Option<bool>,
) -> Result<NodeProcessInfo, String> {
    let p2p_port = parse_port("P2P", &p2p_port)?;
    let rpc_port = parse_port("RPC", &rpc_port)?;
    let home = node_home()?;
    let miner_address = keystore
        .lock()
        .map_err(|e| e.to_string())?
        .secret_key
        .as_ref()
        .map(|key| key.address());

    let mut manager = manager.lock().map_err(|e| e.to_string())?;
    if let Some(existing) = manager.processes.get_mut(&node_id) {
        if let Ok(None) = existing.child.try_wait() {
            return Err(format!("Node {} is already running", node_id));
        }
        manager.processes.remove(&node_id);
    }
    check_unused(&mut manager, p2p_port, rpc_port, data_dir.as_deref())?;

    let peer_list: Vec<String> = peers
        .unwrap_or_default()
        .iter()
        .map(|peer| peer.trim().to_string())
        .filter(|peer| !peer.is_empty())
        .collect();
    let mut command = Command::new(&home.binary);
    command
        .args(node_args(
            p2p_port,
            rpc_port,
            &home.data_root,
            data_dir.as_deref(),
            enable_mining,
            miner_address,
            no_test_txs.unwrap_or(false),
            &peer_list,
        )?)
        // Not an argument: other users can read a process's command line
        .env("IRONDAG_API_KEY", &rpc_config.node_key);

    command
        .current_dir(&home.cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|e| format!("Failed to start node: {}", e))?;
    let pid = child.id();
    let log_buffer = Arc::new(Mutex::new(LogBuffer::new(log_streaming, 2000)));

    if let Some(stdout) = child.stdout.take() {
        spawn_log_reader(stdout, log_buffer.clone(), "stdout");
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_log_reader(stderr, log_buffer.clone(), "stderr");
    }

    let info = NodeProcessInfo {
        id: node_id.clone(),
        pid,
        p2p_port,
        rpc_port,
        data_dir,
        enable_mining,
        peers: peer_list,
        log_streaming,
        exit_code: None,
        last_log: None,
    };

    manager.processes.insert(
        node_id,
        NodeProcessEntry {
            child,
            info: info.clone(),
            log_buffer,
        },
    );
    
    // Update RPC config to point to the started node
    rpc_config.set_url(local_rpc_url(rpc_port), Some(rpc_config.node_key.clone()))?;

    Ok(info)
}

#[tauri::command]
fn stop_node(manager: State<'_, Arc<Mutex<NodeProcessManager>>>, node_id: String) -> Result<(), String> {
    let mut manager = manager.lock().map_err(|e| e.to_string())?;
    let mut entry = manager
        .processes
        .remove(&node_id)
        .ok_or_else(|| format!("Node {} is not running", node_id))?;

    entry.child.kill().map_err(|e| e.to_string())?;
    let _ = entry.child.wait();
    Ok(())
}

#[tauri::command]
fn stop_all_nodes(manager: State<'_, Arc<Mutex<NodeProcessManager>>>) -> Result<(), String> {
    stop_nodes(&manager)
}

fn stop_nodes(manager: &Mutex<NodeProcessManager>) -> Result<(), String> {
    let mut manager = manager.lock().map_err(|e| e.to_string())?;
    let keys: Vec<String> = manager.processes.keys().cloned().collect();
    for key in keys {
        if let Some(mut entry) = manager.processes.remove(&key) {
            let _ = entry.child.kill();
            let _ = entry.child.wait();
        }
    }
    Ok(())
}

#[tauri::command]
fn set_node_log_streaming(
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    node_id: String,
    enabled: bool,
) -> Result<(), String> {
    let manager = manager.lock().map_err(|e| e.to_string())?;
    let entry = manager
        .processes
        .get(&node_id)
        .ok_or_else(|| format!("Node {} is not running", node_id))?;
    let mut buffer = entry.log_buffer.lock().map_err(|e| e.to_string())?;
    buffer.enabled = enabled;
    Ok(())
}

#[tauri::command]
fn get_node_logs(
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    node_id: String,
    max_lines: Option<usize>,
) -> Result<Vec<String>, String> {
    let manager = manager.lock().map_err(|e| e.to_string())?;
    let entry = manager
        .processes
        .get(&node_id)
        .ok_or_else(|| format!("Node {} is not running", node_id))?;
    let buffer = entry.log_buffer.lock().map_err(|e| e.to_string())?;
    let take = max_lines.unwrap_or(200).min(buffer.lines.len());
    Ok(buffer.lines.iter().rev().take(take).cloned().collect())
}

#[tauri::command]
fn clear_node_logs(
    manager: State<'_, Arc<Mutex<NodeProcessManager>>>,
    node_id: String,
) -> Result<(), String> {
    let manager = manager.lock().map_err(|e| e.to_string())?;
    let entry = manager
        .processes
        .get(&node_id)
        .ok_or_else(|| format!("Node {} is not running", node_id))?;
    let mut buffer = entry.log_buffer.lock().map_err(|e| e.to_string())?;
    buffer.lines.clear();
    Ok(())
}

#[tauri::command]
async fn get_mining_status(state: State<'_, RpcConfig>) -> Result<Value, String> {
    call_rpc(&state, "irondag_getMiningStatus", None).await
}

#[tauri::command]
async fn start_mining(state: State<'_, RpcConfig>) -> Result<(), String> {
    let _ = call_rpc(&state, "irondag_startMining", None).await?;
    Ok(())
}

#[tauri::command]
async fn stop_mining(state: State<'_, RpcConfig>) -> Result<(), String> {
    let _ = call_rpc(&state, "irondag_stopMining", None).await?;
    Ok(())
}

#[tauri::command]
async fn get_balance(state: State<'_, RpcConfig>, address: String) -> Result<String, String> {
    validate_address(&address)?;
    let params = Some(serde_json::json!([address, "latest"]));
    let result = call_rpc(&state, "eth_getBalance", params).await?;
    if let Some(balance_str) = result.as_str() {
        Ok(balance_str.to_string())
    } else {
        Err("Unexpected balance format".to_string())
    }
}

#[tauri::command]
async fn get_nonce(state: State<'_, RpcConfig>, address: String) -> Result<String, String> {
    validate_address(&address)?;
    let params = Some(serde_json::json!([address, "latest"]));
    let result = call_rpc(&state, "eth_getTransactionCount", params).await?;
    if let Some(nonce_str) = result.as_str() {
        Ok(nonce_str.to_string())
    } else {
        Err("Unexpected nonce format".to_string())
    }
}

// ----------------------------------------------------------------------------
// Explorer Commands
// ----------------------------------------------------------------------------

#[tauri::command]
async fn get_latest_blocks(state: State<'_, RpcConfig>, count: u64) -> Result<Value, String> {
    // Get current block height
    let height_result = call_rpc(&state, "eth_blockNumber", None).await?;
    let height_str = height_result.as_str().ok_or("Invalid block height")?;
    let height = u64::from_str_radix(height_str.trim_start_matches("0x"), 16)
        .map_err(|e| format!("Invalid height: {}", e))?;

    // One batch request for all of them (the node takes up to 100 calls in a batch). A
    // height the node has no block for is left out.
    let count = count.min(100);
    let start = (height + 1).saturating_sub(count);
    let calls: Vec<Value> = (start..=height)
        .rev()
        .map(|number| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{:x}", number), true],
                "id": number,
            })
        })
        .collect();
    let replies = post_rpc_batch(&state, &calls, 10).await?;
    Ok(serde_json::json!(newest_blocks_first(replies)))
}

#[tauri::command]
async fn get_dag_stats(state: State<'_, RpcConfig>) -> Result<Value, String> {
    call_rpc(&state, "irondag_getDagStats", None).await
}

#[tauri::command]
async fn get_tps(state: State<'_, RpcConfig>) -> Result<Value, String> {
    let params = Some(serde_json::json!([60])); // 60 second window
    call_rpc(&state, "irondag_getTps", params).await
}

#[tauri::command]
async fn get_mining_dashboard(state: State<'_, RpcConfig>) -> Result<Value, String> {
    call_rpc(&state, "irondag_getMiningDashboard", None).await
}

// ----------------------------------------------------------------------------
// Key Management Commands
// ----------------------------------------------------------------------------

/// Parse a key backup: `0x<64 hex>` for ML-DSA-65, or `<scheme>:0x<hex>` (as produced by
/// `export_private_key`): a 32-byte seed, or for `sqisign-iii` the 417-byte secret key. An
/// explicit `scheme` argument applies to an unprefixed backup.
fn parse_key_backup(
    backup: &str,
    scheme: Option<&str>,
) -> Result<(Scheme, Zeroizing<Vec<u8>>), String> {
    let (prefix, hex_part) = match backup.trim().split_once(':') {
        Some((p, h)) => (Some(p), h),
        None => (scheme, backup.trim()),
    };
    let scheme = Scheme::parse(prefix)?;
    let secret = validate_private_key(hex_part, scheme.secret_len())?;
    Ok((scheme, secret))
}

#[tauri::command]
fn create_new_key(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    scheme: Option<String>,
) -> Result<String, String> {
    let key = WalletKey::generate(Scheme::for_new_key(scheme.as_deref())?);
    let address = key.address();

    let mut ks = keystore.lock().map_err(|e| e.to_string())?;
    ks.set_new_key(key)?;
    Ok(format!("0x{}", hex::encode(address)))
}

#[tauri::command]
fn import_key(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    private_key_hex: String,
    scheme: Option<String>,
) -> Result<String, String> {
    let private_key_hex = Zeroizing::new(private_key_hex);
    let (scheme, secret) = parse_key_backup(&private_key_hex, scheme.as_deref())?;
    let key = WalletKey::from_secret(scheme, &secret)?;
    let address = key.address();

    let mut ks = keystore.lock().map_err(|e| e.to_string())?;
    ks.set_new_key(key)?;
    Ok(format!("0x{}", hex::encode(address)))
}

#[derive(Serialize)]
struct WalletStatus {
    has_keystore: bool,
    /// Address of the loaded key
    address: Option<String>,
    /// The loaded key is the one in the keystore file
    saved: bool,
}

#[tauri::command]
fn wallet_status(keystore: State<'_, Arc<Mutex<KeyStore>>>) -> Result<WalletStatus, String> {
    let ks = keystore.lock().map_err(|e| e.to_string())?;
    Ok(WalletStatus {
        has_keystore: get_keystore_path()?.exists(),
        address: ks.secret_key.as_ref().map(|key| format!("0x{}", hex::encode(key.address()))),
        saved: ks.saved,
    })
}

/// Export the loaded key as `<scheme>:0x<secret>` (a seed, or SQIsign's secret key). Requires the keystore password, so a script
/// running in the webview cannot read the key from an unlocked wallet on its own.
#[tauri::command]
fn export_private_key(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    password: String,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let ks = keystore.lock().map_err(|e| e.to_string())?;
    let key = ks.secret_key.as_ref().ok_or("No key loaded")?;
    verify_key_password(&get_keystore_path()?, &password, key)?;
    Ok(format!("{}:0x{}", key.scheme().name(), hex::encode(key.secret())))
}

// ----------------------------------------------------------------------------
// Encrypted Keystore Commands
// ----------------------------------------------------------------------------

/// Check that `password` opens the keystore at `path` and that the keystore holds `key`.
/// Signing and key export call this, so a script in the webview cannot use an unlocked
/// wallet without the password.
fn verify_key_password(path: &Path, password: &str, key: &WalletKey) -> Result<(), String> {
    if !path.exists() {
        return Err("Save this key to a password-protected keystore first".to_string());
    }
    let (_, _, plaintext) = read_and_decrypt_keystore_at(path, password)?;
    if plaintext.as_slice() != key.secret() {
        return Err("The loaded key is not the one saved in the keystore".to_string());
    }
    Ok(())
}

/// What AES-GCM authenticates beside each `part` of a keystore, so an edited version or
/// scheme, or swapped parts, do not open.
fn keystore_aad(version: u32, scheme: Option<Scheme>, part: &str) -> Vec<u8> {
    if version < 3 {
        return Vec::new();
    }
    let scheme = scheme.map_or("", |s| s.name());
    format!("irondag-keystore-v{}:{}:{}", version, scheme, part).into_bytes()
}

/// Read a keystore file and decrypt it with `password`.
/// Returns the file contents, the AES key of the data files and the decrypted secret.
fn read_and_decrypt_keystore_at(
    keystore_path: &Path,
    password: &str,
) -> Result<(EncryptedKeystore, FileKey, Zeroizing<Vec<u8>>), String> {
    let json = fs::read_to_string(keystore_path)
        .map_err(|e| format!("Failed to read keystore: {}", e))?;
    let encrypted: EncryptedKeystore = serde_json::from_str(&json)
        .map_err(|e| format!("Failed to parse keystore: {}", e))?;

    let salt_bytes: [u8; 16] = hex::decode(&encrypted.salt)
        .map_err(|e| format!("Invalid salt: {}", e))?
        .try_into()
        .map_err(|_| "Salt must be 16 bytes")?;
    let derived_key = derive_key_from_password(password, &salt_bytes, encrypted.version)?;
    let aad = keystore_aad(encrypted.version, encrypted.scheme, "key");
    let secret = EncryptedFile {
        nonce: encrypted.nonce.clone(),
        ciphertext: encrypted.ciphertext.clone(),
    }
    .open(&derived_key, &aad)?;

    if encrypted.version < 3 {
        return Ok((encrypted, derived_key, secret));
    }
    let aad = keystore_aad(encrypted.version, encrypted.scheme, "data");
    let opened = encrypted.data_key.as_ref().ok_or("The keystore is damaged")?.open(&derived_key, &aad)?;
    let mut data_key = FileKey::default();
    if opened.len() != data_key.len() {
        return Err("The keystore is damaged".to_string());
    }
    data_key.copy_from_slice(&opened);
    Ok((encrypted, data_key, secret))
}

/// The keystore file holding `key` and the data file key under a new password.
fn seal_keystore(key: &WalletKey, data_key: &FileKey, password: &str) -> Result<String, String> {
    use rand::Rng;

    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("Use a password of at least {} characters", MIN_PASSWORD_CHARS));
    }
    let mut salt = [0u8; 16];
    rand::thread_rng().fill(&mut salt);
    let derived_key = derive_key_from_password(password, &salt, KEYSTORE_VERSION)?;
    let scheme = Some(key.scheme());
    let aad = |part| keystore_aad(KEYSTORE_VERSION, scheme, part);
    let secret = EncryptedFile::seal(&derived_key, key.secret(), &aad("key"))?;

    serde_json::to_string_pretty(&EncryptedKeystore {
        version: KEYSTORE_VERSION,
        scheme,
        salt: hex::encode(salt),
        nonce: secret.nonce,
        ciphertext: secret.ciphertext,
        data_key: Some(EncryptedFile::seal(&derived_key, data_key.as_slice(), &aad("data"))?),
    })
    .map_err(|e| format!("Failed to serialize keystore: {}", e))
}

/// Write a new keystore file. One already there may hold the only copy of another key, so it
/// is copied to a backup first; a failure at any point leaves it in place.
fn install_keystore(path: &Path, json: &str) -> Result<(), String> {
    if path.exists() {
        let old = fs::read(path).map_err(|e| format!("Failed to read keystore: {}", e))?;
        write_private(&backup_path(path), &old)?;
    }
    write_private(path, json.as_bytes())
}

/// Encrypt contacts and accounts still in plain text, after the keystore was opened or saved.
/// The wallet is usable if this fails, and the next unlock tries again.
fn protect_data_files(
    address_book: &Mutex<AddressBook>,
    accounts: &Mutex<Accounts>,
    key: &FileKey,
) -> Result<(), String> {
    let book = address_book.lock().map_err(|e| e.to_string())?;
    let accts = accounts.lock().map_err(|e| e.to_string())?;
    convert_data_files([&book.storage_path, &accts.storage_path], key, true)
        .map_err(|e| format!("The key is ready, but contacts and accounts are not encrypted: {}", e))
}

#[tauri::command]
fn create_keystore(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    password: String,
) -> Result<String, String> {
    use rand::Rng;

    let password = Zeroizing::new(password);
    let mut ks = keystore.lock().map_err(|e| e.to_string())?;
    let key = ks.key_to_save()?;
    let data_key = ks
        .get_encryption_key()
        .unwrap_or_else(|| FileKey::new(rand::rngs::OsRng.gen()));
    install_keystore(&get_keystore_path()?, &seal_keystore(&key, &data_key, &password)?)?;
    let address = format!("0x{}", hex::encode(key.address()));
    ks.set_saved_key(key, data_key.clone());
    protect_data_files(&address_book, &accounts, &data_key)?;
    Ok(address)
}

#[tauri::command]
fn unlock_keystore(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    password: String,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let mut ks = keystore.lock().map_err(|e| e.to_string())?;
    if ks.secret_key.is_some() {
        return Err("A key is already loaded. Lock or discard it first.".to_string());
    }
    let (encrypted, data_key, secret) =
        read_and_decrypt_keystore_at(&get_keystore_path()?, &password)?;
    let key = WalletKey::from_secret(keystore_scheme(&encrypted)?, &secret)?;
    let address = format!("0x{}", hex::encode(key.address()));
    ks.set_saved_key(key, data_key.clone());
    protect_data_files(&address_book, &accounts, &data_key)?;
    Ok(address)
}

/// Forget the loaded key. One that was never saved is gone for good.
#[tauri::command]
fn lock_keystore(keystore: State<'_, Arc<Mutex<KeyStore>>>) -> Result<(), String> {
    *keystore.lock().map_err(|e| e.to_string())? = KeyStore::new();
    Ok(())
}

#[tauri::command]
fn change_keystore_password(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    current_password: String,
    new_password: String,
) -> Result<(), String> {
    let (current, new) = (Zeroizing::new(current_password), Zeroizing::new(new_password));
    // Held so nothing else writes the file meanwhile
    let _ks = keystore.lock().map_err(|e| e.to_string())?;
    change_password_at(&get_keystore_path()?, &current, &new)
}

/// The data file key stays the same, so this is one file replaced in one step.
fn change_password_at(path: &Path, current: &str, new: &str) -> Result<(), String> {
    let (encrypted, data_key, secret) = read_and_decrypt_keystore_at(path, current)?;
    let key = WalletKey::from_secret(keystore_scheme(&encrypted)?, &secret)?;
    write_private(path, seal_keystore(&key, &data_key, new)?.as_bytes())
}

/// Delete the keystore file. Contacts and accounts stay, unencrypted.
#[tauri::command]
fn delete_keystore(
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    password: String,
) -> Result<(), String> {
    let password = Zeroizing::new(password);
    let mut ks = keystore.lock().map_err(|e| e.to_string())?;
    let keystore_path = get_keystore_path()?;
    let (_, data_key, _) = read_and_decrypt_keystore_at(&keystore_path, &password)?;

    let book = address_book.lock().map_err(|e| e.to_string())?;
    let accts = accounts.lock().map_err(|e| e.to_string())?;
    let paths = [book.storage_path.as_path(), accts.storage_path.as_path()];
    let deleted = convert_data_files(paths, &data_key, false).and_then(|_| {
        fs::remove_file(&keystore_path).map_err(|e| format!("Failed to delete keystore: {}", e))
    });
    if deleted.is_err() {
        // The keystore stays, so its files go back under its key
        let _ = convert_data_files(paths, &data_key, true);
        return deleted;
    }
    ks.forget_saved();
    Ok(())
}

// ----------------------------------------------------------------------------
// Transaction History
// ----------------------------------------------------------------------------

#[tauri::command]
async fn get_address_transactions(
    rpc: State<'_, RpcConfig>,
    address: String,
    limit: Option<u64>,
) -> Result<Value, String> {
    validate_address(&address)?;
    let params = Some(serde_json::json!([address, limit.unwrap_or(50)]));
    call_rpc(&rpc, "irondag_getAddressTransactions", params).await
}

// ----------------------------------------------------------------------------
// Address Book Commands
// ----------------------------------------------------------------------------

#[tauri::command]
fn add_contact(
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    name: String,
    address: String,
    notes: Option<String>,
) -> Result<(), String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let book = address_book.lock().map_err(|e| e.to_string())?;
    book.add_contact(Contact { name, address, notes }, encryption_key.as_ref())
}

#[tauri::command]
fn remove_contact(
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    address: String,
) -> Result<(), String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let book = address_book.lock().map_err(|e| e.to_string())?;
    book.remove_contact(&address, encryption_key.as_ref())
}

#[tauri::command]
fn get_contacts(
    address_book: State<'_, Arc<Mutex<AddressBook>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
) -> Result<Vec<Contact>, String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let book = address_book.lock().map_err(|e| e.to_string())?;
    book.get_contacts(encryption_key.as_ref())
}

// ----------------------------------------------------------------------------
// Multi-Account Commands
// ----------------------------------------------------------------------------

#[tauri::command]
fn add_account(
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    name: String,
    address: String,
) -> Result<(), String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let accts = accounts.lock().map_err(|e| e.to_string())?;
    accts.add_account(Account { name, address }, encryption_key.as_ref())
}

#[tauri::command]
fn remove_account(
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    address: String,
) -> Result<(), String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let accts = accounts.lock().map_err(|e| e.to_string())?;
    accts.remove_account(&address, encryption_key.as_ref())
}

#[tauri::command]
fn get_accounts(
    accounts: State<'_, Arc<Mutex<Accounts>>>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
) -> Result<Vec<Account>, String> {
    let encryption_key = data_file_key(&keystore, &get_keystore_path()?)?;
    let accts = accounts.lock().map_err(|e| e.to_string())?;
    accts.get_accounts(encryption_key.as_ref())
}

// ----------------------------------------------------------------------------
// Transaction Signing & Sending
// ----------------------------------------------------------------------------

/// The chain this wallet signs for (`DEFAULT_CHAIN_ID` in the node's `types.rs`). A node
/// that names another chain is refused, so it cannot obtain a signature valid elsewhere.
const CHAIN_ID: u64 = 11569;

fn check_chain_id(chain_id: u64) -> Result<u64, String> {
    if chain_id != CHAIN_ID {
        return Err(format!(
            "This node is on chain {}; the wallet signs for chain {} only",
            chain_id, CHAIN_ID
        ));
    }
    Ok(chain_id)
}

/// A transfer in the node's transaction format (`irondag-blockchain/src/blockchain/block.rs`).
/// Only post-quantum signatures are accepted, and every transaction commits to the chain ID.
#[derive(Clone)]
struct Transaction {
    from: [u8; 20],
    to: [u8; 20],
    value: u128,
    fee: u128,
    nonce: u64,
    data: Vec<u8>,
    gas_limit: u64,
    chain_id: u64,
    hash: [u8; 32],
    pq_signature: Option<(Scheme, Vec<u8>, Vec<u8>)>, // (scheme, signature, public key)
}

impl Transaction {
    /// Same encoding (v2) as the node's `Transaction::hash_input` and `calculate_hash`.
    /// This wallet sets no EIP-1559 fields or time locks, so the flag byte is 0.
    fn calculate_hash(&self) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        hasher.update(b"IronDAG-tx");
        hasher.update([2u8]);
        hasher.update(self.chain_id.to_le_bytes());
        hasher.update(self.from);
        hasher.update(self.to);
        hasher.update(self.value.to_le_bytes());
        hasher.update(self.fee.to_le_bytes());
        hasher.update(self.nonce.to_le_bytes());
        hasher.update(self.gas_limit.to_le_bytes());
        hasher.update((self.data.len() as u32).to_le_bytes());
        hasher.update(&self.data);
        hasher.update([0u8]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hasher.finalize());
        hash
    }

    fn sign(mut self, key: &WalletKey) -> Result<Self, String> {
        self.hash = self.calculate_hash();
        let signature = key.sign(&self.hash)?;
        self.pq_signature = Some((key.scheme(), signature, key.public_key().to_vec()));
        Ok(self)
    }

    /// JSON as the node's `irondag_sendRawTransaction` deserializes it: addresses and hashes
    /// as 0x hex strings, byte vectors as arrays.
    fn to_json(&self) -> Result<Value, String> {
        // A JSON number carries at most u64 (18.4 IDAG); a larger amount goes as a hex
        // string, which the node reads (`irondag::rpc::transaction_from_json`).
        let amount = |v: u128| {
            u64::try_from(v).map_or_else(|_| Value::String(format!("0x{v:x}")), Value::from)
        };
        let (value, fee) = (amount(self.value), amount(self.fee));
        let (scheme, signature, public_key) =
            self.pq_signature.as_ref().ok_or("Transaction is not signed")?;
        Ok(serde_json::json!({
            "from": format!("0x{}", hex::encode(self.from)),
            "to": format!("0x{}", hex::encode(self.to)),
            "value": value,
            "fee": fee,
            "nonce": self.nonce,
            "data": self.data,
            "gas_limit": self.gas_limit,
            "hash": format!("0x{}", hex::encode(self.hash)),
            "signature": [],
            "public_key": [],
            "pq_signature": {
                "account_type": scheme.node_account_type(),
                "signature": signature,
                "public_key": public_key,
            },
            "chain_id": self.chain_id,
        }))
    }
}

/// Gas a transfer of `value` to `to` must declare. To a plain account it is the
/// scheme's transfer gas. From Fork 6 on, value sent to a contract runs the
/// contract's code (SPEC EVM-6), so when `to` has code the node is asked for an
/// estimate. Below the fork the node's estimate for such a transfer is the plain one.
async fn transfer_gas_limit(
    rpc: &RpcConfig,
    from: [u8; 20],
    to: [u8; 20],
    value: u128,
    scheme: Scheme,
) -> Result<u64, String> {
    let to_str = format!("0x{}", hex::encode(to));
    let code = call_rpc(rpc, "eth_getCode", Some(serde_json::json!([to_str, "latest"]))).await?;
    let has_code = code
        .as_str()
        .is_some_and(|c| !c.trim_start_matches("0x").is_empty());
    if !has_code {
        return Ok(scheme.transfer_gas());
    }
    let call = serde_json::json!([{
        "from": format!("0x{}", hex::encode(from)),
        "to": to_str,
        "value": format!("0x{:x}", value),
    }]);
    let estimate = call_rpc(rpc, "eth_estimateGas", Some(call)).await?;
    let estimate = parse_hex_quantity(
        estimate.as_str().ok_or("Unexpected gas estimate format")?,
        "gas estimate",
    )?;
    Ok(gas_for_scheme(estimate, scheme))
}

/// The node's estimate includes ML-DSA-87's signature surcharge. Swap it for this
/// scheme's, and never go below a plain transfer's gas.
fn gas_for_scheme(estimate: u64, scheme: Scheme) -> u64 {
    estimate
        .saturating_sub(Scheme::MlDsa87.transfer_gas())
        .saturating_add(scheme.transfer_gas())
        .max(scheme.transfer_gas())
}

/// Parse a 0x-prefixed hex quantity returned by the node.
fn parse_hex_quantity(s: &str, what: &str) -> Result<u64, String> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16)
        .map_err(|e| format!("Invalid {} from node: {}", what, e))
}

/// Most the wallet suggests as a fee, 1 IDAG. The dearest plain transfer (SQIsign) costs
/// under 0.001 IDAG at the lowest base fee, so a higher answer from the node is not trusted.
const MAX_SUGGESTED_FEE: u128 = 1_000_000_000_000_000_000;

/// The fee, in base units, for `gas_limit` gas at the node's `gas_price`. A plain transfer
/// pays its whole fee, so nothing is added on top of the node's own tip.
fn fee_for_gas(gas_limit: u64, gas_price: u64) -> Result<u128, String> {
    let fee = u128::from(gas_limit) * u128::from(gas_price);
    if fee == 0 || fee > MAX_SUGGESTED_FEE {
        return Err("The node's gas price or gas estimate looks wrong".to_string());
    }
    Ok(fee)
}

/// Fee the send screen fills in for a transfer from the loaded key, in base units as a
/// decimal string.
#[tauri::command]
async fn suggest_fee(
    rpc: State<'_, RpcConfig>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    to_address: String,
    value: String,
) -> Result<String, String> {
    let mut to = [0u8; 20];
    hex::decode_to_slice(&validate_address(&to_address)?[2..], &mut to)
        .map_err(|e| format!("Invalid to address: {}", e))?;
    let value = parse_idag(&value)?;
    let (from, scheme) = {
        let ks = keystore.lock().map_err(|e| e.to_string())?;
        let key = ks.get_key().ok_or("No key loaded")?;
        (key.address(), key.scheme())
    };

    let gas_limit = transfer_gas_limit(&rpc, from, to, value, scheme).await?;
    let gas_price = call_rpc(&rpc, "eth_gasPrice", None).await?;
    let gas_price = parse_hex_quantity(
        gas_price.as_str().ok_or("Unexpected gas price format")?,
        "gas price",
    )?;
    Ok(fee_for_gas(gas_limit, gas_price)?.to_string())
}

#[derive(Serialize)]
struct SendResult {
    hash: String,
    /// False if the node did not answer: it may have the transaction, so sending again could
    /// pay twice.
    confirmed: bool,
}

/// A transfer this wallet sent. Until a block takes it, the next one its sender signs has
/// the same nonce, and only one of the two can go through.
#[derive(Clone, Serialize)]
struct SentTransfer {
    hash: String,
    to: String,
    /// Base units, as a decimal string
    value: String,
    #[serde(skip)]
    nonce: u64,
}

/// The last transfer each address sent. Held for a whole send, so two sends cannot sign the
/// same nonce side by side.
// shortcut: forgotten when the app closes; ask the node instead once it can list an
// address's waiting transactions.
type LastSent = tauri::async_runtime::Mutex<HashMap<[u8; 20], SentTransfer>>;

/// The nonce the next transfer from `from` must carry.
async fn next_nonce(rpc: &RpcConfig, from: [u8; 20]) -> Result<u64, String> {
    let params = serde_json::json!([format!("0x{}", hex::encode(from)), "latest"]);
    let nonce = call_rpc(rpc, "eth_getTransactionCount", Some(params)).await?;
    parse_hex_quantity(nonce.as_str().ok_or("Unexpected nonce format")?, "nonce")
}

/// What `address` holds on the node, in base units.
async fn balance_of(rpc: &RpcConfig, address: [u8; 20]) -> Result<u128, String> {
    let params = serde_json::json!([format!("0x{}", hex::encode(address)), "latest"]);
    let balance = call_rpc(rpc, "eth_getBalance", Some(params)).await?;
    let digits = balance.as_str().ok_or("Unexpected balance format")?.trim_start_matches("0x");
    u128::from_str_radix(digits, 16).map_err(|e| format!("Invalid balance from node: {}", e))
}

/// The loaded key's last transfer, if no block has taken it yet.
#[tauri::command]
async fn waiting_transfer(
    rpc: State<'_, RpcConfig>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    last_sent: State<'_, LastSent>,
) -> Result<Option<SentTransfer>, String> {
    let from = {
        let ks = keystore.lock().map_err(|e| e.to_string())?;
        ks.get_key().ok_or("No key loaded")?.address()
    };
    let last_sent = last_sent.lock().await;
    let Some(last) = last_sent.get(&from) else {
        return Ok(None);
    };
    let nonce = next_nonce(&rpc, from).await?;
    Ok((last.nonce == nonce).then(|| last.clone()))
}

/// `replaces` is the hash of the waiting transfer the user agreed to replace.
#[tauri::command]
#[allow(clippy::too_many_arguments)] // Tauri passes each field and state on its own
async fn send_transaction(
    rpc: State<'_, RpcConfig>,
    keystore: State<'_, Arc<Mutex<KeyStore>>>,
    last_sent: State<'_, LastSent>,
    to_address: String,
    value: String,
    fee: String,
    password: String,
    replaces: Option<String>,
) -> Result<SendResult, String> {
    let password = Zeroizing::new(password);
    // Validate to address
    validate_address(&to_address)?;

    // Parse to address
    let to_hex = to_address.trim_start_matches("0x");
    let to_bytes = hex::decode(to_hex).map_err(|e| format!("Invalid to address: {}", e))?;
    if to_bytes.len() != 20 {
        return Err("To address must be 20 bytes".to_string());
    }
    let mut to = [0u8; 20];
    to.copy_from_slice(&to_bytes);

    // Parse value and fee
    let value = parse_idag(&value)?;
    let fee = parse_idag(&fee)?;
    if value == 0 {
        return Err("The amount must be more than 0".to_string());
    }

    // Copy the key out so signing (slow for SLH-DSA) does not hold the keystore lock
    let key = {
        let ks = keystore.lock().map_err(|e| e.to_string())?;
        ks.get_key().ok_or("No key loaded")?
    };

    // Every send needs the keystore password (Argon2id is slow, so off the async thread)
    let keystore_path = get_keystore_path()?;
    let key = tauri::async_runtime::spawn_blocking(move || {
        verify_key_password(&keystore_path, &password, &key).map(|_| key)
    })
    .await
    .map_err(|e| format!("Password check failed: {}", e))??;

    send_transfer(&rpc, &last_sent, key, to, value, fee, replaces).await
}

/// Sign a transfer from `key` with the node's current nonce, and send it.
async fn send_transfer(
    rpc: &RpcConfig,
    last_sent: &LastSent,
    key: WalletKey,
    to: [u8; 20],
    value: u128,
    fee: u128,
    replaces: Option<String>,
) -> Result<SendResult, String> {
    let from = key.address();
    let mut last_sent = last_sent.lock().await;

    // Current nonce and chain ID from the node
    let nonce = next_nonce(rpc, from).await?;
    let waiting = last_sent.get(&from).filter(|last| last.nonce == nonce);
    match (waiting, &replaces) {
        (None, None) => {}
        (Some(last), Some(hash)) if last.hash == *hash => {}
        (Some(_), _) => {
            return Err("Your last transfer is not in a block yet. Press Send again to wait \
                        for it or replace it"
                .to_string());
        }
        (None, Some(_)) => {
            return Err("The transfer you wanted to replace is already in a block. Check \
                        History before you send again"
                .to_string());
        }
    }
    let chain_id_value = call_rpc(rpc, "eth_chainId", None).await?;
    let chain_id = check_chain_id(parse_hex_quantity(
        chain_id_value.as_str().ok_or("Unexpected chain ID format")?,
        "chain ID",
    )?)?;

    let gas_limit = transfer_gas_limit(rpc, from, to, value, key.scheme()).await?;

    let tx = Transaction {
        from,
        to,
        value,
        fee,
        nonce,
        data: vec![],
        gas_limit,
        chain_id,
        hash: [0; 32],
        pq_signature: None,
    };
    let tx = tauri::async_runtime::spawn_blocking(move || tx.sign(&key))
        .await
        .map_err(|e| format!("Signing task failed: {}", e))??;

    // Send via RPC
    let params = Some(serde_json::json!([tx.to_json()?]));
    let hash = format!("0x{}", hex::encode(tx.hash));
    let confirmed = match post_rpc(rpc, "irondag_sendRawTransaction", params, 30).await {
        Ok(_) => true,
        Err(e) if e.maybe_done => false,
        Err(e) => {
            let needed = value.saturating_add(fee);
            return Err(match balance_of(rpc, from).await {
                Ok(held) if held < needed => format!(
                    "Insufficient balance: this address holds {} IDAG, and the transfer needs \
                     {} IDAG with its fee",
                    format_idag(held),
                    format_idag(needed)
                ),
                _ => e.message,
            });
        }
    };
    let to = format!("0x{}", hex::encode(to));
    let sent = SentTransfer { hash: hash.clone(), to, value: value.to_string(), nonce };
    last_sent.insert(from, sent);
    Ok(SendResult { hash, confirmed })
}

// ----------------------------------------------------------------------------
// Settings Persistence
// ----------------------------------------------------------------------------

/// A setting missing from the file has its default.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct AppSettings {
    rpc_url: String,
    active_tab: String,
    window_width: u32,
    window_height: u32,
    auto_start_node: bool,
    log_level: String,
    theme: String, // "dark" for now, prep for light mode
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            rpc_url: "http://127.0.0.1:8546".to_string(),
            active_tab: "dashboard".to_string(),
            window_width: 1200,
            window_height: 800,
            auto_start_node: false,
            log_level: "info".to_string(),
            theme: "dark".to_string(),
        }
    }
}

/// Size to open the window at: the one saved at the last resize. A size too small to use,
/// such as one saved while the window was minimized, gives the default.
fn window_size(settings: &AppSettings) -> (f64, f64) {
    let AppSettings { window_width, window_height, .. } = if settings.window_width < 400
        || settings.window_height < 300
    {
        AppSettings::default()
    } else {
        settings.clone()
    };
    (window_width.into(), window_height.into())
}

fn get_settings_path() -> Result<PathBuf, String> {
    Ok(get_data_dir()?.join("settings.json"))
}

/// The defaults if there is no file, or its text isn't settings. A file that can't be read is
/// an error, so that a change doesn't write the defaults over it.
fn read_settings(path: &Path) -> Result<AppSettings, String> {
    let json = read_data_file(path)?;
    Ok(json.and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default())
}

fn load_settings() -> AppSettings {
    get_settings_path().and_then(|path| read_settings(&path)).unwrap_or_default()
}

#[tauri::command]
fn get_settings() -> Result<AppSettings, String> {
    Ok(load_settings())
}

#[tauri::command]
fn update_setting(key: String, value: String) -> Result<AppSettings, String> {
    change_setting(&get_settings_path()?, &key, value)
}

fn change_setting(path: &Path, key: &str, value: String) -> Result<AppSettings, String> {
    let mut settings = read_settings(path)?;
    
    match key {
        "rpc_url" => settings.rpc_url = validate_rpc_url(&value)?,
        "active_tab" => settings.active_tab = value,
        "window_width" => {
            settings.window_width = value.parse()
                .map_err(|_| format!("Invalid window_width: {}", value))?;
        }
        "window_height" => {
            settings.window_height = value.parse()
                .map_err(|_| format!("Invalid window_height: {}", value))?;
        }
        "auto_start_node" => {
            settings.auto_start_node = value.parse()
                .map_err(|_| format!("Invalid auto_start_node: {}", value))?;
        }
        "log_level" => {
            // Validate log level
            if !["debug", "info", "warn", "error"].contains(&value.as_str()) {
                return Err(format!("Invalid log_level: {}. Must be debug, info, warn, or error", value));
            }
            settings.log_level = value;
        }
        "theme" => {
            settings.theme = value;
        }
        _ => return Err(format!("Unknown setting key: {}", key)),
    }
    
    let json = serde_json::to_string_pretty(&settings)
        .map_err(|e| format!("Failed to serialize settings: {}", e))?;
    write_private(path, json.as_bytes())?;
    Ok(settings)
}

#[tauri::command]
fn reset_settings() -> Result<AppSettings, String> {
    let settings_path = get_settings_path()?;
    if settings_path.exists() {
        fs::remove_file(&settings_path)
            .map_err(|e| format!("Failed to delete settings: {}", e))?;
    }
    Ok(AppSettings::default())
}

// ----------------------------------------------------------------------------
// Main Entry Point
// ----------------------------------------------------------------------------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let keystore = Arc::new(Mutex::new(KeyStore::new()));
    let node_manager = Arc::new(Mutex::new(NodeProcessManager::new()));
    
    // Get app data directory for storage (use dirs::data_dir() for proper OS-specific location)
    let app_dir = get_data_dir().unwrap_or_else(|_| {
        // Fallback to current directory if data_dir is not available
        let fallback = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."));
        std::fs::create_dir_all(&fallback).ok();
        fallback
    });
    
    let address_book = Arc::new(Mutex::new(AddressBook {
        storage_path: app_dir.join("address_book.json"),
    }));
    let accounts = Arc::new(Mutex::new(Accounts {
        storage_path: app_dir.join("accounts.json"),
    }));
    
    // Stop the nodes this app started on Ctrl+C in a terminal, and when the window closes.
    // shortcut: a crash of the app leaves its node running, stop it by hand; use a Windows job
    // object (and PR_SET_PDEATHSIG on Linux) if that happens in practice.
    let ctrlc_manager = node_manager.clone();
    ctrlc::set_handler(move || {
        let _ = stop_nodes(&ctrlc_manager);
        std::process::exit(0);
    }).ok();
    let exit_manager = node_manager.clone();

    let mut context = tauri::generate_context!();
    if let Some(window) = context.config_mut().app.windows.first_mut() {
        (window.width, window.height) = window_size(&load_settings());
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .manage(RpcConfig {
            endpoint: Mutex::new(RpcEndpoint {
                // Load RPC URL from settings if available
                url: validate_rpc_url(&load_settings().rpc_url)
                    .unwrap_or_else(|_| AppSettings::default().rpc_url),
                api_key: None,
            }),
            node_key: {
                use rand::Rng;
                hex::encode(rand::rngs::OsRng.gen::<[u8; 32]>())
            },
        })
        .manage(LastSent::default())
        .manage(keystore)
        .manage(node_manager)
        .manage(address_book)
        .manage(accounts)
        .invoke_handler(tauri::generate_handler![
            get_node_status,
            get_rpc_url,
            set_rpc_url,
            test_rpc_url,
            set_rpc_api_key,
            get_mining_status,
            start_mining,
            stop_mining,
            get_node_processes,
            start_node,
            stop_node,
            stop_all_nodes,
            reset_data_dir,
            set_node_log_streaming,
            get_node_logs,
            clear_node_logs,
            get_balance,
            get_nonce,
            create_new_key,
            import_key,
            wallet_status,
            export_private_key,
            // Encrypted Keystore Commands
            create_keystore,
            unlock_keystore,
            lock_keystore,
            change_keystore_password,
            delete_keystore,
            suggest_fee,
            waiting_transfer,
            send_transaction,
            get_latest_blocks,
            get_dag_stats,
            get_tps,
            get_address_transactions,
            add_contact,
            remove_contact,
            get_contacts,
            add_account,
            remove_account,
            get_accounts,
            get_mining_dashboard,
            // Settings
            get_data_dir,
            get_settings,
            update_setting,
            reset_settings,
        ])
        .build(context)
        .expect("error while running IronDAG Desktop")
        .run(move |_, event| {
            if let tauri::RunEvent::Exit = event {
                let _ = stop_nodes(&exit_manager);
            }
        });
}

#[cfg(test)]
mod node_compat_tests {
    use super::*;

    fn signed_transfer(key: &WalletKey, from: [u8; 20]) -> Transaction {
        Transaction {
            from,
            to: [2u8; 20],
            value: 1_000,
            // The minimum base fee (1 gwei) for every unit of gas declared
            fee: u128::from(key.scheme().transfer_gas()) * 1_000_000_000,
            nonce: 0,
            data: vec![],
            gas_limit: key.scheme().transfer_gas(),
            chain_id: 11569,
            hash: [0; 32],
            pq_signature: None,
        }
        .sign(key)
        .expect("signing works")
    }

    fn to_node(tx: &Transaction) -> irondag::blockchain::Transaction {
        irondag::rpc::transaction_from_json(&tx.to_json().unwrap())
            .expect("node parses the wallet's JSON")
    }

    /// Amounts over 18.4 IDAG go as strings, and the node reads the same amounts, so
    /// the hash and signature still match. Smaller ones stay JSON numbers, which
    /// nodes without string support read too.
    #[test]
    fn amounts_over_u64_reach_the_node_intact() {
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[42u8; 32]).unwrap();
        let mut tx = signed_transfer(&key, key.address());
        tx.value = 20 * 10u128.pow(18);
        tx.fee = u128::from(u64::MAX) + 1;
        let tx = tx.sign(&key).unwrap();
        let json = tx.to_json().unwrap();
        assert!(json["value"].is_string() && json["fee"].is_string());

        let node_tx = to_node(&tx);
        assert_eq!((node_tx.value, node_tx.fee), (tx.value, tx.fee));
        assert_eq!(node_tx.calculate_hash().0, tx.hash);
        assert_eq!(node_tx.verify_signature_for_consensus(1, false), Ok(true));

        let small = signed_transfer(&key, key.address()).to_json().unwrap();
        assert!(small["value"].is_u64() && small["fee"].is_u64());
    }

    /// A contract's estimate from the node carries ML-DSA-87's surcharge. The wallet
    /// swaps in its own scheme's, so the code's gas is kept and the signature's is right.
    #[test]
    fn contract_estimates_carry_the_wallets_own_surcharge() {
        assert_eq!(
            irondag::blockchain::NATIVE_TRANSFER_GAS
                + irondag::blockchain::estimate_signature_surcharge(),
            Scheme::MlDsa87.transfer_gas(),
            "the node's estimate surcharge is ML-DSA-87's"
        );
        for scheme in [Scheme::MlDsa87, Scheme::MlDsa65, Scheme::SlhDsaSha2_192s, Scheme::SqiSign3] {
            // Below Fork 6, or a plain account: the node answers a plain transfer.
            assert_eq!(gas_for_scheme(Scheme::MlDsa87.transfer_gas(), scheme), scheme.transfer_gas());
            // Code that used 5,000 gas, plus the node's tenth on top.
            assert_eq!(
                gas_for_scheme(Scheme::MlDsa87.transfer_gas() + 5_500, scheme),
                scheme.transfer_gas() + 5_500
            );
            // An estimate below a plain transfer never lowers the gas.
            assert_eq!(gas_for_scheme(0, scheme), scheme.transfer_gas());
        }
    }

    /// At the node's lowest gas price (the minimum base fee plus its 0.1 gwei tip) the
    /// suggested fee covers the base fee for all the gas each scheme declares.
    #[test]
    fn suggested_fees_cover_the_base_fee() {
        let floor = irondag::blockchain::MIN_BASE_FEE_PER_GAS;
        let price = u64::try_from(floor + 100_000_000).unwrap();
        for scheme in [Scheme::MlDsa87, Scheme::MlDsa65, Scheme::SlhDsaSha2_192s, Scheme::SqiSign3] {
            let gas = scheme.transfer_gas();
            let fee = fee_for_gas(gas, price).unwrap();
            assert_eq!(fee, u128::from(gas) * u128::from(price));
            assert!(fee >= u128::from(gas) * floor);
        }
        // 27,000 gas at 1.1 gwei: 0.0000297 IDAG
        assert_eq!(fee_for_gas(27_000, 1_100_000_000), Ok(29_700_000_000_000));
    }

    /// A node can't get the wallet to fill in a huge fee, or none at all.
    #[test]
    fn absurd_fees_are_not_suggested() {
        assert!(fee_for_gas(27_000, 0).is_err());
        assert!(fee_for_gas(0, 1_100_000_000).is_err());
        assert_eq!(fee_for_gas(1_000_000_000, 1_000_000_000), Ok(MAX_SUGGESTED_FEE));
        assert!(fee_for_gas(1_000_000_000, 1_000_000_001).is_err());
        assert!(fee_for_gas(u64::MAX, u64::MAX).is_err());
    }

    #[test]
    fn wallet_transactions_pass_node_consensus() {
        let chain = irondag::blockchain::Blockchain::new();
        for scheme in [Scheme::MlDsa87, Scheme::MlDsa65, Scheme::SlhDsaSha2_192s, Scheme::SqiSign3] {
            let key = match scheme {
                Scheme::SqiSign3 => WalletKey::generate(scheme),
                _ => WalletKey::from_secret(scheme, &[42u8; 32]).unwrap(),
            };
            let tx = signed_transfer(&key, key.address());
            let node_tx = to_node(&tx);

            assert_eq!(node_tx.calculate_hash().0, tx.hash, "{:?}: hash differs", scheme);
            assert_eq!(
                scheme.transfer_gas(),
                irondag::blockchain::NATIVE_TRANSFER_GAS
                    + irondag::blockchain::signature_surcharge(&node_tx),
                "{:?}: gas differs from the node's",
                scheme
            );
            assert_eq!(
                node_tx.verify_signature_for_consensus(1, false),
                Ok(true),
                "{:?}: node rejects the signature",
                scheme
            );
            chain
                .precheck_transaction(&node_tx)
                .unwrap_or_else(|e| panic!("{:?}: mempool admission failed: {}", scheme, e));
        }
    }

    #[test]
    fn node_rejects_wallet_signature_for_someone_elses_address() {
        let key = WalletKey::from_secret(Scheme::MlDsa65, &[1u8; 32]).unwrap();
        let forged = signed_transfer(&key, [9u8; 20]);
        assert_eq!(to_node(&forged).verify_signature_for_consensus(1, false), Ok(false));
    }

    #[test]
    fn key_backup_round_trip_keeps_scheme_and_address() {
        for key in [
            WalletKey::from_secret(Scheme::SlhDsaSha2_192s, &[5u8; 32]).unwrap(),
            WalletKey::from_secret(Scheme::MlDsa87, &[5u8; 32]).unwrap(),
            WalletKey::generate(Scheme::SqiSign3),
        ] {
            let backup = format!("{}:0x{}", key.scheme().name(), hex::encode(key.secret()));
            let (scheme, secret) = parse_key_backup(&backup, None).unwrap();
            assert_eq!(scheme, key.scheme());
            assert_eq!(WalletKey::from_secret(scheme, &secret).unwrap().address(), key.address());
        }
        // A seed is not a SQIsign key.
        assert!(parse_key_backup(&format!("sqisign-iii:0x{}", hex::encode([5u8; 32])), None).is_err());
        // An unprefixed backup defaults to ML-DSA-65
        let (scheme, _) = parse_key_backup(&format!("0x{}", hex::encode([5u8; 32])), None).unwrap();
        assert_eq!(scheme, Scheme::MlDsa65);
    }

    /// The key of the keystore file is not saved again: a script in the webview could
    /// otherwise put it under a password of its own and then export it. A new or imported
    /// key can still be saved, replacing the keystore (which is kept as a backup).
    #[test]
    fn the_saved_key_is_not_saved_again_under_a_new_password() {
        let mut ks = KeyStore::new();
        assert!(ks.key_to_save().is_err(), "no key loaded");

        let saved = WalletKey::from_secret(Scheme::MlDsa87, &[7u8; 32]).unwrap();
        ks.set_saved_key(saved, FileKey::new([1u8; 32]));
        assert!(ks.key_to_save().is_err(), "the keystore's own key");

        let new = WalletKey::from_secret(Scheme::MlDsa87, &[8u8; 32]).unwrap();
        ks.set_new_key(new.clone()).unwrap();
        assert_eq!(ks.key_to_save().unwrap().address(), new.address());
    }

    #[test]
    fn legacy_ed25519_keystore_is_refused() {
        let legacy: EncryptedKeystore =
            serde_json::from_str(r#"{"salt":"00","nonce":"00","ciphertext":"00"}"#).unwrap();
        assert!(keystore_scheme(&legacy).is_err());
    }

    #[test]
    fn data_dir_must_stay_inside_the_repo() {
        let root = PathBuf::from("repo");
        assert!(resolve_data_dir(&root, "data-node1").is_ok());
        assert!(resolve_data_dir(&root, "data-test_2").is_ok());
        for bad in [
            "", "..", "../x", "a/../../x", "/etc", "./x", "nodes/a", "src", "target",
            "data-", "data-a/b", "data-..", "data-a b", "Data-node1",
        ] {
            assert!(resolve_data_dir(&root, bad).is_err(), "accepted {:?}", bad);
        }
        #[cfg(windows)]
        assert!(resolve_data_dir(&root, r"C:\Windows").is_err());
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;

    /// Any program that runs for a while stands in for a running node.
    fn stand_in_node(data_dir: &str) -> NodeProcessEntry {
        let mut command = Command::new(if cfg!(windows) { "ping" } else { "sleep" });
        if cfg!(windows) {
            command.args(["-n", "60", "127.0.0.1"]);
        } else {
            command.arg("60");
        }
        let child = command.stdout(Stdio::null()).spawn().unwrap();
        let info = NodeProcessInfo {
            id: "node1".to_string(),
            pid: child.id(),
            p2p_port: 8080,
            rpc_port: 8546,
            data_dir: Some(data_dir.to_string()),
            enable_mining: false,
            peers: vec![],
            log_streaming: true,
            exit_code: None,
            last_log: None,
        };
        NodeProcessEntry { child, info, log_buffer: Arc::new(Mutex::new(LogBuffer::new(true, 2000))) }
    }

    /// A second node on the same port or folder stops by itself, and by then the wallet
    /// has left the first one for it.
    #[test]
    fn a_running_nodes_ports_and_folder_are_not_given_to_another() {
        let mut manager = NodeProcessManager::new();
        manager.processes.insert("node1".to_string(), stand_in_node("data-node1"));

        let same_p2p = check_unused(&mut manager, 8080, 8547, Some("data-node2"));
        let same_rpc = check_unused(&mut manager, 8081, 8546, Some("data-node2"));
        let same_folder = check_unused(&mut manager, 8081, 8547, Some("data-NODE1"));
        let free = check_unused(&mut manager, 8081, 8547, Some("data-node2"));
        let child = &mut manager.processes.get_mut("node1").unwrap().child;
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(same_p2p.unwrap_err().contains("P2P port 8080"));
        assert!(same_rpc.unwrap_err().contains("RPC port 8546"));
        assert!(same_folder.unwrap_err().contains("data folder"));
        assert_eq!(free, Ok(()));
        let after = check_unused(&mut manager, 8080, 8546, Some("data-node1"));
        assert_eq!(after, Ok(()), "a stopped node holds nothing");
    }

    #[test]
    fn a_port_is_a_number_the_node_can_listen_on() {
        assert_eq!(parse_port("RPC", " 8546 "), Ok(8546));
        for bad in ["", "0", "70000", "-1", "80.5", "abc"] {
            assert!(parse_port("RPC", bad).unwrap_err().contains("1 to 65535"), "took {:?}", bad);
        }
    }

    /// A running node keeps its files open: deleting them takes its chain away on Linux and
    /// stops halfway on Windows.
    #[test]
    fn a_running_nodes_data_is_not_deleted() {
        let root = std::env::temp_dir().join(format!("irondag-reset-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let file = root.join("data-node1").join("irondag.redb");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "blocks").unwrap();

        let manager = Mutex::new(NodeProcessManager::new());
        let entry = stand_in_node("data-node1");
        manager.lock().unwrap().processes.insert("node1".to_string(), entry);
        let reset = |data_dir| remove_data_dir(&manager, &root, data_dir);

        let running = reset("data-node1");
        let running_other_case = reset("data-NODE1");
        let kept = file.exists();
        assert!(reset("data-node2").is_ok(), "no node uses that one");
        // Stopped outside the app, it is still in the list
        let mut nodes = manager.lock().unwrap();
        let child = &mut nodes.processes.get_mut("node1").unwrap().child;
        child.kill().unwrap();
        child.wait().unwrap();
        drop(nodes);

        assert!(kept && running.is_err(), "deleted a running node's data");
        assert!(running_other_case.is_err(), "Windows and macOS ignore case in names");
        assert!(reset("data-node1").is_ok());
        assert!(!file.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// The list forgets a node that has exited, so it hands over the end of its log, which
    /// says why it stopped.
    #[test]
    fn a_node_that_exits_leaves_its_log() {
        let entry = stand_in_node("data-node1");
        let mut log = entry.log_buffer.lock().unwrap();
        log.push_line("[stdout] starting".to_string());
        log.push_line("[stderr] port in use".to_string());
        drop(log);
        let manager = Mutex::new(NodeProcessManager::new());
        manager.lock().unwrap().processes.insert("node1".to_string(), entry);

        let running = list_nodes(&manager).unwrap();
        let mut nodes = manager.lock().unwrap();
        let child = &mut nodes.processes.get_mut("node1").unwrap().child;
        child.kill().unwrap();
        child.wait().unwrap();
        drop(nodes);

        assert_eq!(running[0].last_log, None);
        let exited = list_nodes(&manager).unwrap();
        let log = ["[stdout] starting".to_string(), "[stderr] port in use".to_string()];
        assert_eq!(exited[0].last_log.as_deref(), Some(&log[..]));
        assert!(list_nodes(&manager).unwrap().is_empty());
    }

    #[test]
    fn amounts_are_exact() {
        for (text, units) in [
            ("1", 1_000_000_000_000_000_000u128),
            ("0.29", 290_000_000_000_000_000),
            (" 1.5 ", 1_500_000_000_000_000_000),
            ("0.000000000000000001", 1),
            ("18.446744073709551615", u64::MAX as u128),
            ("0", 0),
        ] {
            assert_eq!(parse_idag(text), Ok(units), "{}", text);
            assert_eq!(format_idag(units), text.trim());
        }
        for bad in [
            "", ".", ".5", "-1", "+1", "1.5abc", "Infinity", "NaN", "1e3", "0x10", "1,5",
            "1.2.3", "1 000", "0.0000000000000000001", "999999999999999999999999",
        ] {
            assert!(parse_idag(bad).is_err(), "accepted {:?}", bad);
        }
    }

    #[test]
    fn the_wallet_signs_for_one_chain() {
        assert_eq!(CHAIN_ID, irondag::types::DEFAULT_CHAIN_ID);
        assert!(check_chain_id(CHAIN_ID).is_ok());
        assert!(check_chain_id(1).is_err());
    }

    #[test]
    fn plain_http_is_for_this_machine_only() {
        for good in [
            "http://127.0.0.1:8546", "http://localhost:8546/", "http://[::1]:8546",
            "https://node.example.com", "https://192.0.2.1:8546/rpc",
        ] {
            assert!(validate_rpc_url(good).is_ok(), "refused {}", good);
        }
        for bad in [
            "", "127.0.0.1:8546", "http://192.0.2.1:8546", "http://localhost.example.com",
            "http://127.0.0.1.example.com", "http://127.0.0.1@example.com",
            "https://user:pw@example.com", "file:///etc/passwd", "ftp://127.0.0.1",
            "javascript:alert(1)",
        ] {
            assert!(validate_rpc_url(bad).is_err(), "accepted {}", bad);
        }
    }

    #[test]
    fn an_api_key_is_not_sent_to_another_node() {
        let config = RpcConfig {
            endpoint: Mutex::new(RpcEndpoint { url: local_rpc_url(1), api_key: None }),
            node_key: String::new(),
        };
        let key = || config.endpoint.lock().unwrap().api_key.clone();
        config.set_url(local_rpc_url(1), Some("secret".to_string())).unwrap();
        config.set_url(local_rpc_url(1), None).unwrap();
        assert_eq!(key().as_deref(), Some("secret"));
        config.set_url(local_rpc_url(2), None).unwrap();
        assert_eq!(key(), None);
    }

    /// Testing an address must not move the wallet to it, or cost it the key it has.
    #[test]
    fn testing_a_node_leaves_the_connection_alone() {
        let config = RpcConfig {
            endpoint: Mutex::new(RpcEndpoint {
                url: local_rpc_url(1),
                api_key: Some("secret".to_string()),
            }),
            node_key: String::new(),
        };
        let now = |config: &RpcConfig| {
            let endpoint = config.endpoint.lock().unwrap().clone();
            (endpoint.url, endpoint.api_key)
        };
        let before = now(&config);

        // Another node never gets this one's key
        let other = config.trial(local_rpc_url(2), None).unwrap();
        assert_eq!(now(&other), (local_rpc_url(2), None));
        // The node in use is tried with its key
        assert_eq!(now(&config.trial(local_rpc_url(1), None).unwrap()), before);
        assert_eq!(now(&config), before);
    }

    /// A send that got no answer must not look like one that failed: sending again would pay
    /// twice.
    #[test]
    fn an_unanswered_call_is_told_apart_from_a_refused_one() {
        use std::io::{Read, Write};

        let call = |reply: Option<&'static str>| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let config = RpcConfig {
                endpoint: Mutex::new(RpcEndpoint {
                    url: local_rpc_url(listener.local_addr().unwrap().port()),
                    api_key: None,
                }),
                node_key: String::new(),
            };
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                match reply {
                    Some(body) => {
                        let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length:";
                        let _ = write!(stream, "{} {}\r\n\r\n{}", head, body.len(), body);
                    }
                    // Longer than the client waits
                    None => std::thread::sleep(std::time::Duration::from_secs(2)),
                }
            });
            let result = tauri::async_runtime::block_on(post_rpc(&config, "m", None, 1));
            server.join().unwrap();
            result
        };
        assert!(call(Some(r#"{"jsonrpc":"2.0","id":1,"result":1}"#)).is_ok());
        let refused = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no"}}"#;
        assert!(!call(Some(refused)).err().unwrap().maybe_done);
        assert!(call(Some("<html>")).err().unwrap().maybe_done);
        assert!(call(None).err().unwrap().maybe_done);

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = RpcConfig {
            endpoint: Mutex::new(RpcEndpoint { url: local_rpc_url(closed.port()), api_key: None }),
            node_key: String::new(),
        };
        let result = tauri::async_runtime::block_on(post_rpc(&config, "m", None, 5));
        assert!(!result.err().unwrap().maybe_done);
    }

    /// A web server in front of a node refuses with a page of its own, and a node refuses a
    /// batch with one error. Both name the reason, and a refused call was not carried out.
    #[test]
    fn a_refusal_says_why() {
        use std::io::{Read, Write};

        let config_for = |status: &'static str, body: &'static str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = local_rpc_url(listener.local_addr().unwrap().port());
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let head = "Connection: close\r\nContent-Length:";
                let _ = write!(
                    stream,
                    "HTTP/1.1 {}\r\n{} {}\r\n\r\n{}",
                    status, head, body.len(), body
                );
            });
            let endpoint = Mutex::new(RpcEndpoint { url, api_key: None });
            RpcConfig { endpoint, node_key: String::new() }
        };
        let call = |status, body| {
            let config = config_for(status, body);
            tauri::async_runtime::block_on(post_rpc(&config, "m", None, 5)).err().unwrap()
        };
        let batch = |status, body| {
            let config = config_for(status, body);
            tauri::async_runtime::block_on(post_rpc_batch(&config, &[], 5)).err().unwrap()
        };

        let busy = call("429 Too Many Requests", "<html>429</html>");
        assert!(busy.message.contains("429 Too Many Requests"), "{}", busy.message);
        assert!(!busy.maybe_done, "a refused send did not go out");
        let gateway = call("504 Gateway Timeout", "<html>504</html>");
        assert!(gateway.message.contains("504 Gateway Timeout"), "{}", gateway.message);
        assert!(gateway.maybe_done, "the node behind it may have had the call");

        assert!(batch("429 Too Many Requests", "<html>429</html>").contains("429 Too Many"));
        let refused = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"slow down"}}"#;
        assert!(batch("200 OK", refused).contains("slow down"));
    }

    /// A node that replies to each call with what `answer` gives for its method: an object
    /// with a `result` or an `error`.
    fn node_that(answer: impl Fn(&str) -> Value + Send + 'static) -> RpcConfig {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = local_rpc_url(listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (mut request, mut buf) = (Vec::new(), [0; 16384]);
                let text = loop {
                    let n = stream.read(&mut buf).unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                    let length = head.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        let is_length = name.eq_ignore_ascii_case("content-length");
                        is_length.then(|| value.trim().parse::<usize>().unwrap())
                    });
                    if body.len() >= length.unwrap() {
                        break body.to_string();
                    }
                };
                let call: Value = serde_json::from_str(&text).unwrap();
                let mut reply = answer(call["method"].as_str().unwrap());
                reply["jsonrpc"] = "2.0".into();
                reply["id"] = 1.into();
                let body = reply.to_string();
                let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length:";
                write!(stream, "{} {}\r\n\r\n{}", head, body.len(), body).unwrap();
            }
        });
        RpcConfig {
            endpoint: Mutex::new(RpcEndpoint { url, api_key: None }),
            node_key: String::new(),
        }
    }

    /// The node gives its figures in base units, which no one can read.
    #[test]
    fn a_transfer_over_the_balance_says_so_in_idag() {
        let idag = 10u128.pow(18);
        let config = node_that(move |method| {
            serde_json::json!({ "result": match method {
                "eth_getTransactionCount" => "0x0".to_string(),
                "eth_chainId" => "0x2d31".to_string(),
                "eth_getCode" => "0x".to_string(),
                "eth_getBalance" => format!("0x{:x}", 875 * idag),
                "irondag_sendRawTransaction" => return serde_json::json!({
                    "error": { "code": -32000, "message": "refused" }
                }),
                other => panic!("unexpected call {}", other),
            }})
        });
        let last_sent = LastSent::default();
        let send = |value| {
            let key = WalletKey::from_secret(Scheme::MlDsa87, &[42u8; 32]).unwrap();
            let send = send_transfer(&config, &last_sent, key, [2; 20], value, idag / 100, None);
            tauri::async_runtime::block_on(send).map(|sent| sent.hash).unwrap_err()
        };

        let too_much = send(900 * idag);
        assert!(too_much.contains("875 IDAG"), "{}", too_much);
        assert!(too_much.contains("900.01 IDAG"), "{}", too_much);
        assert!(send(idag).contains("refused"), "another reason is passed on");
    }

    /// Two transfers with one nonce can't both go through, and a node drops the first for a
    /// second that pays more. So the wallet sends no second one unless the user agreed to
    /// replace the first, and no replacement for one that a block has taken.
    #[test]
    fn a_second_transfer_never_replaces_the_first_unasked() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        // The sender's nonce on the node, and how many transfers reached it
        let nonce = Arc::new(AtomicU64::new(0));
        let received = Arc::new(AtomicUsize::new(0));
        let (node_nonce, node_received) = (nonce.clone(), received.clone());
        let config = node_that(move |method| {
            serde_json::json!({ "result": match method {
                "eth_getTransactionCount" => format!("0x{:x}", node_nonce.load(Ordering::SeqCst)),
                "eth_chainId" => "0x2d31".to_string(),
                "eth_getCode" => "0x".to_string(),
                "irondag_sendRawTransaction" => {
                    node_received.fetch_add(1, Ordering::SeqCst);
                    String::new()
                }
                other => panic!("unexpected call {}", other),
            }})
        });

        let last_sent = LastSent::default();
        let send = |value: u128, replaces: Option<&str>| {
            let key = WalletKey::from_secret(Scheme::MlDsa87, &[42u8; 32]).unwrap();
            let replaces = replaces.map(str::to_string);
            let send = send_transfer(&config, &last_sent, key, [2; 20], value, 1, replaces);
            tauri::async_runtime::block_on(send)
        };
        let count = || received.load(Ordering::SeqCst);

        let first = send(1, None).expect("the first transfer goes out").hash;
        assert!(send(2, None).is_err(), "a second transfer went out over the first");
        assert!(send(2, Some("0xother")).is_err());
        assert_eq!(count(), 1);

        let second = send(2, Some(&first)).expect("the user agreed to replace it").hash;
        assert!(send(3, Some(&first)).is_err(), "the first is no longer the one waiting");
        assert_eq!(count(), 2);

        nonce.store(1, Ordering::SeqCst);
        assert!(send(3, Some(&second)).is_err(), "it would pay on top of the second");
        assert_eq!(count(), 2);
        assert!(send(3, None).is_ok(), "nothing waits, so the next one goes out");
        assert_eq!(count(), 3);
    }

    #[test]
    fn the_window_opens_at_its_saved_size() {
        let size = |window_width, window_height| {
            window_size(&AppSettings { window_width, window_height, ..Default::default() })
        };
        assert_eq!(size(1000, 700), (1000.0, 700.0));
        assert_eq!(size(400, 300), (400.0, 300.0));
        for (width, height) in [(0, 0), (160, 28), (1000, 28), (0, 700)] {
            assert_eq!(size(width, height), (1200.0, 800.0), "{}x{}", width, height);
        }
    }

    #[test]
    fn a_peer_cannot_add_a_flag_to_the_node() {
        let pinned = format!("{}@127.0.0.1:8080", "ab".repeat(32));
        for good in ["127.0.0.1:8080", "[::1]:8080", &pinned] {
            assert!(validate_peer(good).is_ok(), "refused {}", good);
            assert!(irondag::network::parse_peer(good).is_ok(), "the node refuses {}", good);
        }
        for bad in [
            "--rpc-no-auth", "--rpc-bind=0.0.0.0", "-h", "8080", "example.com:8080",
            "127.0.0.1", "ab@127.0.0.1:8080", "--config@127.0.0.1:8080",
        ] {
            assert!(validate_peer(bad).is_err(), "accepted {}", bad);
        }
    }

    /// A batch's replies come back in any order. The blocks are returned newest first,
    /// without errors or heights the node has no block for.
    #[test]
    fn batch_replies_become_blocks_newest_first() {
        let replies: Vec<JsonRpcResponse> = serde_json::from_value(serde_json::json!([
            {"jsonrpc": "2.0", "id": 7, "result": {"number": "0x7"}},
            {"jsonrpc": "2.0", "id": 9, "result": {"number": "0x9"}},
            {"jsonrpc": "2.0", "id": 8, "result": null},
            {"jsonrpc": "2.0", "id": 6, "error": {"code": -32000, "message": "x"}},
            {"jsonrpc": "2.0", "id": 5, "result": {"number": "0x5"}},
        ]))
        .unwrap();
        let numbers: Vec<Value> =
            newest_blocks_first(replies).into_iter().map(|b| b["number"].clone()).collect();
        assert_eq!(numbers, ["0x9", "0x7", "0x5"]);
    }

    /// Calls to the same kind of URL share one client.
    #[test]
    fn rpc_calls_reuse_one_client() {
        let a = http_client("http://127.0.0.1:8546").unwrap();
        let b = http_client("http://127.0.0.1:9999").unwrap();
        let c = http_client("https://node.example.com").unwrap();
        assert!(std::ptr::eq(a, b));
        assert!(!std::ptr::eq(a, c));
    }

    /// A URL typed in capitals is stored in its normal form and still skips the proxy.
    #[test]
    fn the_rpc_url_is_stored_in_normal_form() {
        assert_eq!(validate_rpc_url("HTTP://127.0.0.1:8546").unwrap(), "http://127.0.0.1:8546");
        assert_eq!(validate_rpc_url("http://LOCALHOST:8546/").unwrap(), "http://localhost:8546");
        assert_eq!(
            validate_rpc_url("HTTPS://Node.Example.com:443/rpc/").unwrap(),
            "https://node.example.com/rpc"
        );
        assert!(skips_proxy("HTTP://127.0.0.1:8546"));
        assert!(!skips_proxy("https://node.example.com"));
        let typed = validate_rpc_url("HTTP://127.0.0.1:8546").unwrap();
        assert!(std::ptr::eq(
            http_client(&typed).unwrap(),
            http_client("http://127.0.0.1:8546").unwrap()
        ));
    }

    /// Without the checkout lookup (a release build), a node binary planted in a parent
    /// folder is not used.
    #[test]
    fn a_release_build_ignores_a_node_binary_in_a_parent_folder() {
        let dir = std::env::temp_dir().join(format!("irondag-planted-node-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("irondag-blockchain").join("target").join("release");
        fs::create_dir_all(&target).unwrap();
        let planted = target.join(if cfg!(windows) { "irondagd.exe" } else { "irondagd" });
        fs::write(&planted, b"not a node").unwrap();
        let start = dir.join("Downloads").join("wallet");
        fs::create_dir_all(&start).unwrap();

        assert_eq!(checkout_node(&start, false), None);
        assert_eq!(checkout_node(&start, true), Some((dir.clone(), planted)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_node_setting_follows_its_flag() {
        let peers = ["127.0.0.1:8082".to_string()];
        let root = Path::new("irondag-blockchain");
        let args =
            node_args(8080, 9090, root, Some("data-node1"), false, None, true, &peers).unwrap();
        let dir = root.join("data-node1");
        assert_eq!(
            args,
            [
                "--port", "8080", "--rpc-port", "9090", "--data-dir", dir.to_str().unwrap(),
                "--disable-mining", "--no-test-txs", "--peer", "127.0.0.1:8082",
            ]
        );
        let wallet = Some([0xab; 20]);
        let here = Path::new("");
        assert!(node_args(1, 2, here, Some("../x"), true, wallet, false, &[]).is_err());
        let no_auth = ["--rpc-no-auth".to_string()];
        assert!(node_args(1, 2, here, None, true, wallet, false, &no_auth).is_err());
    }

    /// A mining node pays the loaded wallet. With no wallet it isn't started, because the
    /// node would mine to its placeholder address.
    #[test]
    fn a_mining_node_pays_the_loaded_wallet() {
        let here = Path::new("");
        let args = node_args(1, 2, here, None, true, Some([0xab; 20]), false, &[]).unwrap();
        let at = args.iter().position(|a| a == "--miner-address").expect("no --miner-address");
        assert_eq!(args[at + 1], format!("0x{}", "ab".repeat(20)));
        assert!(!args.contains(&"--disable-mining".to_string()));

        let err = node_args(1, 2, here, None, true, None, false, &[]).unwrap_err();
        assert!(err.contains("wallet"), "{}", err);

        let args = node_args(1, 2, here, None, false, None, false, &[]).unwrap();
        assert!(args.contains(&"--disable-mining".to_string()));
        assert!(!args.contains(&"--miner-address".to_string()));
    }
}

#[cfg(test)]
mod node_log_tests {
    use super::*;

    /// Hands out `data`, then fails every read.
    struct BrokenPipe {
        data: &'static [u8],
        failed: bool,
    }

    impl std::io::Read for BrokenPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.data.is_empty() {
                assert!(!self.failed, "read again after an error");
                self.failed = true;
                return Err(std::io::Error::other("broken pipe"));
            }
            self.data.read(buf)
        }
    }

    fn logged(reader: impl std::io::Read) -> Vec<String> {
        let log = Mutex::new(LogBuffer::new(true, 10));
        read_log(reader, &log, "stdout");
        log.into_inner().unwrap().lines.into()
    }

    /// The reader has to keep emptying the node's output, or the node blocks when it fills up.
    #[test]
    fn a_line_that_is_not_utf8_is_kept() {
        let lines = logged(&b"one\r\ntw\xffo\n\nlast"[..]);
        assert_eq!(lines, ["[stdout] one", "[stdout] tw\u{fffd}o", "[stdout] ", "[stdout] last"]);
    }

    #[test]
    fn a_failed_read_ends_the_log() {
        let lines = logged(BrokenPipe { data: b"one\ntwo\n", failed: false });
        assert_eq!(lines, ["[stdout] one", "[stdout] two"]);
    }
}

#[cfg(test)]
mod keystore_password_tests {
    use super::*;

    /// Write a keystore holding `key` under `password`, as create_keystore does.
    fn write_keystore(path: &Path, key: &WalletKey, password: &str) {
        install_keystore(path, &seal_keystore(key, &FileKey::new([9; 32]), password).unwrap()).unwrap();
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("irondag-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_short_password_is_refused() {
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[1u8; 32]).unwrap();
        let seal = |password| seal_keystore(&key, &FileKey::default(), password);
        assert!(seal("").is_err());
        assert!(seal("elevenchars").is_err());
        assert!(seal("twelve chars").is_ok());
    }

    /// Version 2 files, written before version 3, still open.
    #[test]
    fn a_version_2_keystore_still_opens() {
        let dir = test_dir("ks-v2");
        let path = dir.join("keystore.enc");
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[3u8; 32]).unwrap();
        let salt = [7u8; 16];
        let derived_key = derive_key_from_password("pw", &salt, 2).unwrap();
        let (ciphertext, nonce) = encrypt_data(&derived_key, key.secret(), b"").unwrap();
        let v2 = EncryptedKeystore {
            version: 2,
            scheme: Some(key.scheme()),
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
            data_key: None,
        };
        fs::write(&path, serde_json::to_string(&v2).unwrap()).unwrap();
        let contacts = dir.join("address_book.json");
        save_data_file(&contacts, &serde_json::json!({"a": 1}), Some(&derived_key)).unwrap();

        let (encrypted, _, secret) = read_and_decrypt_keystore_at(&path, "pw").unwrap();
        assert_eq!(keystore_scheme(&encrypted).unwrap(), Scheme::MlDsa87);
        assert_eq!(secret.as_slice(), key.secret());

        // A password change writes format 3, and its contacts still open
        change_password_at(&path, "pw", "correct horse").unwrap();
        assert!(read_and_decrypt_keystore_at(&path, "pw").is_err());
        let (encrypted, data_key, secret) =
            read_and_decrypt_keystore_at(&path, "correct horse").unwrap();
        assert_eq!(encrypted.version, 3);
        assert_eq!(secret.as_slice(), key.secret());
        let opened: Value = load_data_file(&contacts, Some(&data_key)).unwrap();
        assert_eq!(opened["a"], 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_password_change_keeps_the_key_of_the_data_files() {
        let dir = test_dir("ks-change");
        let path = dir.join("keystore.enc");
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[3u8; 32]).unwrap();
        write_keystore(&path, &key, "correct horse");
        assert!(change_password_at(&path, "wrong password", "battery staple").is_err());
        assert!(change_password_at(&path, "correct horse", "short").is_err());
        assert!(read_and_decrypt_keystore_at(&path, "correct horse").is_ok());
        change_password_at(&path, "correct horse", "battery staple").unwrap();
        assert!(read_and_decrypt_keystore_at(&path, "correct horse").is_err());
        let (_, data_key, _) = read_and_decrypt_keystore_at(&path, "battery staple").unwrap();
        assert_eq!(*data_key, [9; 32]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_keystore_leaves_a_backup_of_the_old_one() {
        let dir = test_dir("ks-backup");
        let path = dir.join("keystore.enc");
        let key = |n| WalletKey::from_secret(Scheme::MlDsa87, &[n; 32]).unwrap();
        write_keystore(&path, &key(1), "correct horse");
        write_keystore(&path, &key(2), "battery staple");
        let backup = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains(".bak."))
            .unwrap();
        verify_key_password(&backup, "correct horse", &key(1)).unwrap();
        verify_key_password(&path, "battery staple", &key(2)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same seed is another account under another scheme, so editing the scheme in the
    /// file must not work.
    #[test]
    fn a_keystore_with_an_edited_scheme_or_version_does_not_open() {
        let dir = test_dir("ks-aad");
        let path = dir.join("keystore.enc");
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[3u8; 32]).unwrap();
        let json = seal_keystore(&key, &FileKey::default(), "correct horse").unwrap();
        for (from, to) in [("ml-dsa-87", "ml-dsa-65"), ("\"version\": 3", "\"version\": 2")] {
            assert!(json.contains(from), "{}", json);
            fs::write(&path, json.replace(from, to)).unwrap();
            assert!(read_and_decrypt_keystore_at(&path, "correct horse").is_err(), "{}", to);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unsaved_key_is_not_replaced_or_forgotten() {
        let key = |n| WalletKey::from_secret(Scheme::MlDsa87, &[n; 32]).unwrap();
        let mut ks = KeyStore::new();
        ks.set_new_key(key(1)).unwrap();
        assert!(ks.set_new_key(key(2)).is_err());
        ks.forget_saved();
        assert_eq!(ks.get_key().unwrap().address(), key(1).address());

        ks.set_saved_key(key(1), FileKey::default());
        ks.set_new_key(key(2)).unwrap();
        assert!(!ks.saved);
        ks.set_saved_key(key(2), FileKey::default());
        ks.forget_saved();
        assert!(ks.get_key().is_none() && ks.get_encryption_key().is_none());
    }

    #[test]
    fn contacts_follow_the_keystore_and_are_never_overwritten_while_locked() {
        let dir = test_dir("contacts");
        let book = AddressBook { storage_path: dir.join("address_book.json") };
        let accounts = dir.join("accounts.json");
        let paths = [book.storage_path.as_path(), accounts.as_path()];
        let contact = |name: &str, address: &str| Contact {
            name: name.to_string(),
            address: address.to_string(),
            notes: None,
        };
        let (first, second) = (FileKey::new([1; 32]), FileKey::new([2; 32]));
        let (alice, bob) = (format!("0x{:040x}", 1), format!("0x{:040x}", 2));

        // Added before there is a keystore, then encrypted with it
        book.add_contact(contact("Alice", &alice), None).unwrap();
        convert_data_files(paths, &first, true).unwrap();
        assert!(!fs::read_to_string(&book.storage_path).unwrap().contains("Alice"));
        assert_eq!(book.get_contacts(Some(&first)).unwrap().len(), 1);

        // Locked, or under another key: that is said, and no change is taken
        for key in [None, Some(&second)] {
            assert!(book.get_contacts(key).is_err(), "the list looks empty");
            assert!(book.add_contact(contact("Bob", &bob), key).is_err());
            assert!(book.remove_contact(&alice, key).is_err());
        }
        assert_eq!(book.get_contacts(Some(&first)).unwrap().len(), 1);

        // Back to plain text when the keystore is deleted
        convert_data_files(paths, &first, false).unwrap();
        assert_eq!(book.get_contacts(None).unwrap().len(), 1);

        // A file of another keystore is kept, not overwritten
        convert_data_files(paths, &first, true).unwrap();
        convert_data_files(paths, &second, true).unwrap();
        assert!(!book.storage_path.exists());
        let kept = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        assert!(kept.to_string_lossy().contains(".bak."), "{}", kept.display());
        let kept = AddressBook { storage_path: kept };
        assert_eq!(kept.get_contacts(Some(&first)).unwrap().len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn contacts_are_listed_by_name() {
        let dir = test_dir("contact-order");
        let book = AddressBook { storage_path: dir.join("address_book.json") };
        for (address, name) in ["Dan", "alice", "Carol", "Bob", "Erin"].iter().enumerate() {
            let address = format!("0x{address:040x}");
            let contact = Contact { name: name.to_string(), address, notes: None };
            book.add_contact(contact, None).unwrap();
        }
        let names: Vec<_> = book.get_contacts(None).unwrap().into_iter().map(|c| c.name).collect();
        assert_eq!(names, ["alice", "Bob", "Carol", "Dan", "Erin"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_address_is_saved_once_however_it_is_written() {
        let dir = test_dir("address-forms");
        let book = AddressBook { storage_path: dir.join("address_book.json") };
        let accounts = Accounts { storage_path: dir.join("accounts.json") };
        let saved = format!("0x{}", "ab".repeat(20));
        let forms = [saved.clone(), format!("0x{}", "AB".repeat(20)), "aB".repeat(20)];
        let contact = |name: &str, address: &str| Contact {
            name: name.to_string(),
            address: address.to_string(),
            notes: Some("rent".to_string()),
        };
        let account = |name: &str, address: &str| Account {
            name: name.to_string(),
            address: address.to_string(),
        };

        // Saved in one form, and a second one says who has it
        book.add_contact(contact("Alice", &forms[2]), None).unwrap();
        accounts.add_account(account("Main", &forms[2]), None).unwrap();
        for form in &forms {
            let error = book.add_contact(contact("Bob", form), None).unwrap_err();
            assert!(error.contains("Alice"), "{error}");
            let error = accounts.add_account(account("Other", form), None).unwrap_err();
            assert!(error.contains("Main"), "{error}");
        }
        let contacts = book.get_contacts(None).unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!((&contacts[0].name[..], &contacts[0].address), ("Alice", &saved));
        assert_eq!(accounts.get_accounts(None).unwrap()[0].address, saved);
        assert!(book.add_contact(contact("Bob", "0x1"), None).is_err());
        assert!(accounts.add_account(account("Other", "0x1"), None).is_err());

        // One saved by an older version as it was typed is still found and can be removed
        let old = HashMap::from([(forms[1].clone(), contact("Alice", &forms[1]))]);
        save_data_file(&book.storage_path, &old, None).unwrap();
        assert!(book.add_contact(contact("Bob", &saved), None).is_err());
        book.remove_contact(&forms[1], None).unwrap();
        book.add_contact(contact("Bob", &saved), None).unwrap();
        save_data_file(&accounts.storage_path, &[account("Main", &forms[1])], None).unwrap();
        assert!(accounts.add_account(account("Other", &saved), None).is_err());
        accounts.remove_account(&forms[1], None).unwrap();
        assert!(accounts.get_accounts(None).unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every tab click saves the settings, so a save must not cost the ones it doesn't change.
    #[test]
    fn a_save_keeps_the_other_settings() {
        let dir = test_dir("settings");
        let path = dir.join("settings.json");
        let url = "https://node.example.com";
        change_setting(&path, "rpc_url", url.to_string()).unwrap();
        let saved = fs::read_to_string(&path).unwrap();

        // The old file is replaced whole, not emptied and written again: a second name for
        // it still holds the old text.
        let old = dir.join("old.json");
        fs::hard_link(&path, &old).unwrap();
        change_setting(&path, "active_tab", "wallet".to_string()).unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), saved);
        let settings = read_settings(&path).unwrap();
        assert_eq!((settings.rpc_url.as_str(), settings.active_tab.as_str()), (url, "wallet"));

        // A file from a version that had fewer settings
        fs::write(&path, format!(r#"{{"rpc_url": "{url}"}}"#)).unwrap();
        assert_eq!(change_setting(&path, "active_tab", "send".to_string()).unwrap().rpc_url, url);

        // A file that is there but can't be read is left alone
        let unreadable = [b"{\"rpc_url\": \"".as_slice(), &[0xff]].concat();
        fs::write(&path, &unreadable).unwrap();
        assert!(change_setting(&path, "active_tab", "wallet".to_string()).is_err());
        assert_eq!(fs::read(&path).unwrap(), unreadable);

        // Text that isn't settings can't be used for anything, so the defaults replace it
        fs::write(&path, "").unwrap();
        assert!(change_setting(&path, "active_tab", "wallet".to_string()).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// With no contacts file yet, a contact added while locked would be plain text.
    #[test]
    fn a_locked_keystore_gives_no_key_rather_than_plain_text() {
        let dir = test_dir("locked");
        let path = dir.join("keystore.enc");
        let keystore = Mutex::new(KeyStore::new());
        assert!(data_file_key(&keystore, &path).unwrap().is_none());
        fs::write(&path, "{}").unwrap();
        assert!(data_file_key(&keystore, &path).is_err());
        keystore.lock().unwrap().encryption_key = Some(FileKey::new([1; 32]));
        assert_eq!(*data_file_key(&keystore, &path).unwrap().unwrap(), [1; 32]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sending_needs_the_keystore_password_of_the_loaded_key() {
        let dir = std::env::temp_dir().join(format!("irondag-reauth-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keystore.enc");
        let saved = WalletKey::from_secret(Scheme::MlDsa65, &[1u8; 32]).unwrap();
        let other = WalletKey::from_secret(Scheme::MlDsa65, &[2u8; 32]).unwrap();

        // No keystore yet: a created or imported key cannot send until it is saved.
        let err = verify_key_password(&path, "pw", &saved).unwrap_err();
        assert!(err.contains("keystore first"), "{}", err);

        write_keystore(&path, &saved, "correct horse");
        assert!(verify_key_password(&path, "correct horse", &saved).is_ok());
        assert!(verify_key_password(&path, "wrong", &saved).is_err());
        assert!(verify_key_password(&path, "", &saved).is_err());
        // The right password for a different key does not authorize this one.
        let err = verify_key_password(&path, "correct horse", &other).unwrap_err();
        assert!(err.contains("not the one saved"), "{}", err);

        fs::remove_dir_all(&dir).unwrap();
    }

    /// A SQIsign key's 417-byte secret goes into the keystore and comes back as the
    /// same account, as unlock_keystore reads it.
    #[test]
    fn sqisign_key_survives_the_keystore() {
        let dir = std::env::temp_dir().join(format!("irondag-sqisign-ks-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keystore.enc");
        let key = WalletKey::generate(Scheme::SqiSign3);
        write_keystore(&path, &key, "correct horse");

        let (encrypted, _, plaintext) =
            read_and_decrypt_keystore_at(&path, "correct horse").unwrap();
        let scheme = keystore_scheme(&encrypted).unwrap();
        assert_eq!(scheme, Scheme::SqiSign3);
        let loaded = WalletKey::from_secret(scheme, &plaintext).unwrap();
        assert_eq!(loaded.address(), key.address());
        assert!(verify_key_password(&path, "correct horse", &key).is_ok());

        fs::remove_dir_all(&dir).unwrap();
    }
}
