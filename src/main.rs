//! OTP Fast - A fast TOTP manager for Windows
//!
//! Features:
//! - Windows DPAPI encryption for master key
//! - AES-GCM encryption for TOTP secrets
//! - Commands: init, add, now, list
//!
//! Usage:
//!   otp-fast init
//!   otp-fast add <name> <secret>
//!   otp-fast now <name>
//!   otp-fast list

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{Engine as _, engine::general_purpose::{STANDARD as BASE64, URL_SAFE as B64_URLSAFE}};
use clap::{Parser, Subcommand};
use hmac::Mac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

// Vault directory and files
const VAULT_DIR: &str = ".otpvault";
const KEY_FILE: &str = ".masterkey";
const VAULT_FILE: &str = "vault.json";

#[derive(Parser)]
#[command(name = "otp-fast")]
#[command(about = "A fast TOTP manager for Windows", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize the vault
    Init,
    /// Add a new TOTP entry
    Add {
        /// Name of the entry
        name: String,
        /// TOTP secret key (base32 encoded)
        secret: String,
    },
    /// Get current TOTP code for an entry
    Now {
        /// Name of the entry
        name: String,
    },
    /// List all entries
    List,
}

/// Vault entry storage
#[derive(Serialize, Deserialize)]
struct Vault {
    entries: HashMap<String, String>,
}

impl Vault {
    fn load(path: &PathBuf) -> Self {
        if !path.exists() {
            return Vault {
                entries: HashMap::new(),
            };
        }
        let content = fs::read_to_string(path).unwrap_or_else(|_| "{}".to_string());
        serde_json::from_str(&content).unwrap_or_else(|_| Vault {
            entries: HashMap::new(),
        })
    }

    fn save(&self, path: &PathBuf) {
        let content = serde_json::to_string_pretty(&self).unwrap_or_else(|_| "{}".to_string());
        fs::write(path, content).expect("Failed to save vault");
    }
}

/// Get vault directory path
fn get_vault_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(VAULT_DIR)
}

/// Get master key file path
fn get_key_file() -> PathBuf {
    get_vault_dir().join(KEY_FILE)
}

/// Get vault file path
fn get_vault_file() -> PathBuf {
    get_vault_dir().join(VAULT_FILE)
}

/// Ensure vault directory exists
fn ensure_vault_dir() {
    let dir = get_vault_dir();
    if !dir.exists() {
        fs::create_dir_all(&dir).expect("Failed to create vault directory");
    }
}

// ========== DPAPI Encryption (Windows only) ==========

#[cfg(windows)]
mod dpapi {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::*;

    /// Encrypt data using Windows DPAPI (CurrentUser scope)
    pub fn encrypt(plaintext: &str) -> Result<String, String> {
        let plaintext_bytes = plaintext.as_bytes();
        
        unsafe {
            let blob_in = CRYPT_INTEGER_BLOB {
                cbData: plaintext_bytes.len() as u32,
                pbData: plaintext_bytes.as_ptr() as *mut u8,
            };

            let mut blob_out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };

            let result = CryptProtectData(
                &blob_in,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            );

            if result.is_err() {
                return Err("DPAPI encryption failed".to_string());
            }

            let slice = std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize);
            let encoded = BASE64.encode(slice);
            let _ = LocalFree(HLOCAL(blob_out.pbData as *mut std::ffi::c_void));
            Ok(encoded)
        }
    }

    /// Decrypt data using Windows DPAPI (CurrentUser scope)
    pub fn decrypt(ciphertext: &str) -> Result<String, String> {
        let ciphertext_bytes = BASE64.decode(ciphertext)
            .map_err(|e| format!("Base64 decode failed: {}", e))?;

        unsafe {
            let blob_in = CRYPT_INTEGER_BLOB {
                cbData: ciphertext_bytes.len() as u32,
                pbData: ciphertext_bytes.as_ptr() as *mut u8,
            };

            let mut blob_out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };

            let result = CryptUnprotectData(
                &blob_in,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            );

            if result.is_err() {
                return Err("DPAPI decryption failed".to_string());
            }

            let slice = std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize);
            let plaintext = String::from_utf8(slice.to_vec())
                .map_err(|e| format!("UTF-8 decode failed: {}", e))?;
            let _ = LocalFree(HLOCAL(blob_out.pbData as *mut std::ffi::c_void));
            Ok(plaintext)
        }
    }
}

#[cfg(not(windows))]
mod dpapi {
    /// Fallback for non-Windows platforms (plain text - not secure!)
    pub fn encrypt(plaintext: &str) -> Result<String, String> {
        Ok(plaintext.to_string())
    }

    pub fn decrypt(ciphertext: &str) -> Result<String, String> {
        Ok(ciphertext.to_string())
    }
}

// ========== AES-GCM Encryption ==========

/// Generate a new encryption key
fn generate_key() -> Vec<u8> {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key.to_vec()
}

/// Encrypt data using AES-256-GCM
fn encrypt_data(key: &[u8], plaintext: &[u8]) -> Result<String, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Key init failed: {}", e))?;

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("Encryption failed: {}", e))?;

    // Combine nonce + ciphertext and encode as base64
    let combined: Vec<u8> = nonce_bytes.iter().chain(ciphertext.iter()).cloned().collect();
    Ok(BASE64.encode(&combined))
}

/// Decrypt data using AES-256-GCM
fn decrypt_data(key: &[u8], ciphertext_b64: &str) -> Result<Vec<u8>, String> {
    let combined = BASE64
        .decode(ciphertext_b64)
        .map_err(|e| format!("Base64 decode failed: {}", e))?;

    if combined.len() < 12 {
        return Err("Ciphertext too short".to_string());
    }

    let nonce = Nonce::from_slice(&combined[..12]);
    let ciphertext = &combined[12..];

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Key init failed: {}", e))?;

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("Decryption failed: {}", e))
}

// ========== TOTP Generation ==========

/// Generate TOTP code from secret
/// Algorithm: TOTP = HMAC-SHA1(secret, time_counter) truncated to 6 digits
fn generate_totp(secret: &str) -> Result<String, String> {
    // Decode base32 secret
    let secret_bytes = decode_base32(secret)?;

    // Get current time counter (30-second intervals)
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("Time error: {}", e))?
        .as_secs();

    let time_counter = timestamp / 30;
    let time_bytes = time_counter.to_be_bytes();

    // HMAC-SHA1
    let mut mac = <hmac::Hmac<Sha1> as Mac>::new_from_slice(&secret_bytes)
        .map_err(|e| format!("HMAC init failed: {}", e))?;
    mac.update(&time_bytes);
    let result = mac.finalize().into_bytes();

    // Dynamic truncation
    let offset = (result[19] & 0x0f) as usize;
    let code = ((result[offset] as u32 & 0x7f) << 24)
        | ((result[offset + 1] as u32) << 16)
        | ((result[offset + 2] as u32) << 8)
        | (result[offset + 3] as u32);

    let otp = code % 1_000_000;
    Ok(format!("{:06}", otp))
}

/// Decode base32 encoded secret
fn decode_base32(secret: &str) -> Result<Vec<u8>, String> {
    let clean_secret = secret.replace(" ", "").replace("-", "").to_uppercase();
    base32::decode(base32::Alphabet::Rfc4648 { padding: true }, &clean_secret)
        .ok_or_else(|| "Base32 decode failed".to_string())
}

// ========== Master Key Management ==========

fn get_master_key() -> Result<Vec<u8>, String> {
    let key_file = get_key_file();
    if !key_file.exists() {
        return Err("Vault not initialized. Run: otp-fast init".to_string());
    }

    let encrypted_key = fs::read_to_string(&key_file)
        .map_err(|e| format!("Failed to read key file: {}", e))?;

    let key_str = dpapi::decrypt(&encrypted_key.trim())?;

    // Try standard base64 first, then URL-safe (Fernet format)
    match BASE64.decode(&key_str) {
        Ok(k) => Ok(k),
        Err(_) => B64_URLSAFE
            .decode(&key_str)
            .map_err(|e| format!("Key decode failed: {}", e)),
    }
}

// ========== Migration (Python Fernet -> Rust AES-GCM) ==========

/// Fernet token format (https://github.com/fernet/spec/blob/master/Spec.md):
/// - Version (1 byte): 0x80
/// - Timestamp (8 bytes, big-endian)
/// - IV (16 bytes)
/// - Ciphertext (variable, AES-128-CBC with PKCS7 padding)
/// - HMAC-SHA256 (32 bytes)
///
/// Fernet key (32 bytes):
/// - First 16 bytes: signing key (HMAC-SHA256)
/// - Last 16 bytes: encryption key (AES-128)

mod fernet_compat {
    use aes::Aes128;
    use base64::{Engine as _, engine::general_purpose::{STANDARD as BASE64, URL_SAFE as B64_URLSAFE}};
    use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type Aes128CbcDec = cbc::Decryptor<Aes128>;

    pub fn decrypt(key: &[u8], token: &str) -> Result<Vec<u8>, String> {
        if key.len() != 32 {
            return Err("Fernet key must be 32 bytes".to_string());
        }

        let signing_key = &key[..16];
        let encryption_key = &key[16..32];

        // Decode token (try URL-safe first, then standard)
        let token_bytes = B64_URLSAFE
            .decode(token)
            .or_else(|_| BASE64.decode(token))
            .map_err(|e| format!("Token decode failed: {}", e))?;

        if token_bytes.len() < 1 + 8 + 16 + 1 + 32 {
            return Err("Token too short".to_string());
        }

        // Version byte must be 0x80
        if token_bytes[0] != 0x80 {
            return Err("Invalid Fernet version".to_string());
        }

        // Split token parts
        let hmac_start = token_bytes.len() - 32;
        let payload = &token_bytes[..hmac_start];
        let expected_hmac = &token_bytes[hmac_start..];

        // Verify HMAC-SHA256
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(signing_key)
            .map_err(|_| "HMAC init failed".to_string())?;
        mac.update(payload);
        let computed_hmac = mac.finalize().into_bytes();

        if !constant_time_eq(&computed_hmac, expected_hmac) {
            return Err("HMAC verification failed".to_string());
        }

        // Extract IV and ciphertext
        let iv = &token_bytes[9..25]; // skip version (1) + timestamp (8)
        let ciphertext = &token_bytes[25..hmac_start];

        // Decrypt AES-128-CBC with PKCS7 padding
        let cipher = Aes128CbcDec::new_from_slices(encryption_key, iv)
            .map_err(|_| "AES init failed".to_string())?;

        let mut buf = ciphertext.to_vec();
        let plaintext = cipher
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| format!("AES decryption failed: {:?}", e))?;

        Ok(plaintext.to_vec())
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for i in 0..a.len() {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

/// Check if a ciphertext is in Fernet format
fn is_fernet_format(ciphertext: &str) -> bool {
    // Fernet tokens use URL-safe base64 and start with version byte 0x80
    if let Ok(decoded) = B64_URLSAFE.decode(ciphertext) {
        decoded.len() >= 1 && decoded[0] == 0x80
    } else if let Ok(decoded) = BASE64.decode(ciphertext) {
        decoded.len() >= 1 && decoded[0] == 0x80
    } else {
        false
    }
}

/// Check if the vault contains Fernet-encrypted entries
fn vault_is_fernet(vault: &Vault) -> bool {
    if vault.entries.is_empty() {
        return false;
    }
    vault.entries.values().any(|v| is_fernet_format(v))
}

/// Migrate vault from Fernet (Python) to AES-GCM (Rust) format
/// Returns true if migration was performed
fn migrate_vault_if_needed() -> Result<bool, String> {
    let vault_file = get_vault_file();
    let key_file = get_key_file();

    if !vault_file.exists() || !key_file.exists() {
        return Ok(false);
    }

    let vault = Vault::load(&vault_file);
    if vault.entries.is_empty() {
        return Ok(false);
    }

    if !vault_is_fernet(&vault) {
        return Ok(false);
    }

    // Get master key (Fernet key = 32 bytes: 16 signing + 16 encryption)
    let master_key = get_master_key()?;

    eprintln!("Migrating vault from Python (Fernet) to Rust (AES-GCM) format...");

    let mut migrated = 0;
    let mut new_entries = HashMap::new();

    for (name, encrypted_secret) in &vault.entries {
        if is_fernet_format(encrypted_secret) {
            // Decrypt with Fernet
            let secret_bytes = fernet_compat::decrypt(&master_key, encrypted_secret)
                .map_err(|e| format!("Failed to decrypt entry '{}': {}", name, e))?;

            // Re-encrypt with AES-256-GCM
            let new_encrypted = encrypt_data(&master_key, &secret_bytes)?;
            new_entries.insert(name.clone(), new_encrypted);
            migrated += 1;
        } else {
            new_entries.insert(name.clone(), encrypted_secret.clone());
        }
    }

    // Save migrated vault
    let new_vault = Vault {
        entries: new_entries,
    };
    new_vault.save(&vault_file);

    eprintln!("Migrated {} entries.", migrated);
    Ok(true)
}

// ========== Commands ==========

/// Initialize the vault
fn cmd_init() {
    ensure_vault_dir();

    let key_file = get_key_file();
    if key_file.exists() {
        println!("Already initialized.");
        return;
    }

    println!("Initializing...");

    // Generate master key
    let key = generate_key();
    let key_b64 = BASE64.encode(&key);

    // Encrypt with DPAPI
    let encrypted_key = dpapi::encrypt(&key_b64).expect("DPAPI encryption failed");

    // Save encrypted key
    fs::write(&key_file, &encrypted_key).expect("Failed to write key file");

    // Create empty vault
    let vault_file = get_vault_file();
    let vault = Vault {
        entries: HashMap::new(),
    };
    vault.save(&vault_file);

    println!("Initialization complete.");
}

/// Add a new TOTP entry
fn cmd_add(name: &str, secret: &str) {
    // Clean and validate secret
    let clean_secret = secret.replace(" ", "").replace("-", "").to_uppercase();

    // Validate by generating a code
    if generate_totp(&clean_secret).is_err() {
        println!("Error: Invalid TOTP secret format");
        return;
    }

    // Get master key
    let master_key = match get_master_key() {
        Ok(k) => k,
        Err(e) => {
            println!("Error: {}", e);
            return;
        }
    };

    // Encrypt secret
    let encrypted_secret = match encrypt_data(&master_key, clean_secret.as_bytes()) {
        Ok(e) => e,
        Err(e) => {
            println!("Error: {}", e);
            return;
        }
    };

    // Load vault and add entry
    let vault_file = get_vault_file();
    let mut vault = Vault::load(&vault_file);
    vault.entries.insert(name.to_string(), encrypted_secret);
    vault.save(&vault_file);

    println!("Added: {}", name);
}

/// Get current TOTP code
fn cmd_now(name: &str) {
    // Auto-migrate from Python (Fernet) to Rust (AES-GCM) if needed
    let _ = migrate_vault_if_needed();

    // Get master key
    let master_key = match get_master_key() {
        Ok(k) => k,
        Err(e) => {
            println!("Error: {}", e);
            return;
        }
    };

    // Load vault
    let vault_file = get_vault_file();
    let vault = Vault::load(&vault_file);

    // Find entry
    let encrypted_secret = match vault.entries.get(name) {
        Some(s) => s,
        None => {
            println!("Not found: {}", name);
            return;
        }
    };

    // Decrypt secret (try AES-GCM first, fall back to Fernet)
    let secret_bytes = match decrypt_data(&master_key, encrypted_secret) {
        Ok(s) => s,
        Err(_) => {
            // Try Fernet decryption (Python format)
            match fernet_compat::decrypt(&master_key, encrypted_secret) {
                Ok(bytes) => bytes,
                Err(e) => {
                    println!("Error: Decryption failed: {}", e);
                    return;
                }
            }
        }
    };

    let secret = String::from_utf8(secret_bytes).expect("Invalid secret encoding");

    // Generate TOTP
    let code = match generate_totp(&secret) {
        Ok(c) => c,
        Err(e) => {
            println!("Error: {}", e);
            return;
        }
    };

    println!("{}", code);
}

/// List all entries
fn cmd_list() {
    // Auto-migrate from Python (Fernet) to Rust (AES-GCM) on first list
    if let Err(e) = migrate_vault_if_needed() {
        eprintln!("Migration warning: {}", e);
    }

    let vault_file = get_vault_file();
    let vault = Vault::load(&vault_file);

    let mut names: Vec<_> = vault.entries.keys().collect();
    if names.is_empty() {
        return;
    }

    names.sort();
    for name in names {
        println!("{}", name);
    }
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => cmd_init(),
        Commands::Add { name, secret } => cmd_add(&name, &secret),
        Commands::Now { name } => cmd_now(&name),
        Commands::List => cmd_list(),
    }
}