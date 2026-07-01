use anyhow::{Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use totp_rs::{Algorithm, Secret, TOTP};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::*;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 初始化数据库
    Init,
    /// 添加服务
    Add { name: String, secret: String },
    /// 获取验证码
    Now { name: String },
    /// 列出所有服务
    List,
}

#[derive(Serialize, Deserialize)]
struct Vault {
    entries: HashMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct PythonVault {
    // Python 版本的 vault.json 结构
    // 键是服务名，值是 Fernet 加密后的 Base64 字符串
}

fn get_vault_dir() -> Result<PathBuf> {
    let mut path = dirs::home_dir().context("无法找到用户目录")?;
    path.push(".otpvault");
    Ok(path)
}

fn get_vault_path() -> Result<PathBuf> {
    let mut path = get_vault_dir()?;
    path.push("vault.json");
    Ok(path)
}

fn get_masterkey_path() -> Result<PathBuf> {
    let mut path = get_vault_dir()?;
    path.push(".masterkey");
    Ok(path)
}

fn get_rust_vault_path() -> Result<PathBuf> {
    let mut path = get_vault_dir()?;
    path.push("vault.bin");
    Ok(path)
}

/// 检查是否存在 Python 版本的数据
fn has_python_data() -> bool {
    let vault_dir = get_vault_dir();
    let masterkey = get_masterkey_path();

    if !vault_dir.ok().map(|p| p.exists()).unwrap_or(false) {
        return false;
    }

    masterkey.ok().map(|p| p.exists()).unwrap_or(false)
}

/// DPAPI 加密
fn dpapi_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    let mut blob_in = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };

    let mut blob_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(&mut blob_in, None, None, None, None, 0, &mut blob_out)
            .context("DPAPI 加密失败")?;

        let len = blob_out.cbData as usize;
        let mut result = Vec::with_capacity(len);
        result.set_len(len);
        std::ptr::copy_nonoverlapping(blob_out.pbData, result.as_mut_ptr(), len);

        let _ = LocalFree(HLOCAL(blob_out.pbData as *mut std::ffi::c_void));

        Ok(result)
    }
}

/// DPAPI 解密
fn dpapi_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    let mut blob_in = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };

    let mut blob_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(&mut blob_in, None, None, None, None, 0, &mut blob_out)
            .context("DPAPI 解密失败 (请确保在同一个 Windows 用户账户下运行)")?;

        let len = blob_out.cbData as usize;
        let mut result = Vec::with_capacity(len);
        result.set_len(len);
        std::ptr::copy_nonoverlapping(blob_out.pbData, result.as_mut_ptr(), len);

        let _ = LocalFree(HLOCAL(blob_out.pbData as *mut std::ffi::c_void));

        Ok(result)
    }
}

/// Fernet 解密 (用于兼容 Python 版本)
fn fernet_decrypt(key: &[u8], ciphertext: &str) -> Result<String> {
    // 这里需要实现 Fernet 解密
    // 为了简单，我们使用 rust-fernent crate
    // 但为了减少依赖，我们手动实现简化版的 Fernet 解密
    // Fernet 格式: Base64(Version || Timestamp || IV || Ciphertext || HMAC)

    // Fernet token 使用 base64url 编码（含 `-` 和 `_`），token 末尾带 `=` padding
    let ciphertext_bytes = base64::engine::general_purpose::URL_SAFE.decode(ciphertext)?;

    // Fernet token 结构
    // 1 byte version (0x80)
    // 8 bytes timestamp (big-endian)
    // 16 bytes IV
    // N bytes ciphertext
    // 32 bytes HMAC (SHA256)

    if ciphertext_bytes.len() < 1 + 8 + 16 + 32 {
        anyhow::bail!("Fernet token 太短");
    }

    let version = ciphertext_bytes[0];
    if version != 0x80 {
        anyhow::bail!("不支持的 Fernet 版本: {}", version);
    }

    // 提取各部分
    let _timestamp = &ciphertext_bytes[1..9];
    let iv = &ciphertext_bytes[9..25];
    let ciphertext = &ciphertext_bytes[25..ciphertext_bytes.len() - 32];
    let hmac_received = &ciphertext_bytes[ciphertext_bytes.len() - 32..];

    // 验证 HMAC
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;

    let signing_key = &key[0..16];
    let mut mac = HmacSha256::new_from_slice(signing_key)?;
    mac.update(&ciphertext_bytes[..ciphertext_bytes.len() - 32]);
    let hmac_calculated = mac.finalize().into_bytes();

    if hmac_received != hmac_calculated.as_slice() {
        anyhow::bail!("HMAC 验证失败");
    }

    // 解密 (AES-128-CBC)
    // Fernet 的 32 字节 key = 签名密钥(16B) || 加密密钥(16B)
    // 这里用后 16 字节作为 AES-128 的密钥
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

    let enc_key: [u8; 16] = key[16..32].try_into()?;
    let iv_arr: [u8; 16] = iv.try_into()?;

    let cipher = Aes128CbcDec::new(&enc_key.into(), &iv_arr.into());
    let mut buf = vec![0u8; ciphertext.len()];
    let plaintext = cipher
        .decrypt_padded_b2b_mut::<Pkcs7>(ciphertext, &mut buf)
        .map_err(|_| anyhow::anyhow!("AES 解密或去填充失败"))?;

    Ok(String::from_utf8_lossy(plaintext).into_owned())
}

/// 从 Python 版本加载数据
fn load_python_vault() -> Result<Vault> {
    let masterkey_path = get_masterkey_path()?;
    let vault_path = get_vault_path()?;

    // 1. 读取并解密 masterkey
    // .masterkey 文件存的是 Base64 编码的 DPAPI 密文，需先解码再交给 DPAPI
    let encrypted_key = fs::read_to_string(&masterkey_path)?;
    let dpapi_blob = base64::engine::general_purpose::STANDARD
        .decode(encrypted_key.trim())?;
    let raw_key = dpapi_decrypt(&dpapi_blob)?;
    // Python 版本存储的是 Fernet.generate_key() 返回的 base64url 字符串（44 字节）
    // 需要解码为 32 字节的原始 Fernet key（签名密钥 16B || 加密密钥 16B）
    let key_bytes = base64::engine::general_purpose::URL_SAFE
        .decode(std::str::from_utf8(&raw_key)?.trim())?;

    // 2. 读取 vault.json
    let python_vault: HashMap<String, String> =
        serde_json::from_str(&fs::read_to_string(&vault_path)?)?;

    // 3. 解密每个 entry
    let mut vault = Vault {
        entries: HashMap::new(),
    };

    for (name, encrypted_secret) in python_vault {
        match fernet_decrypt(&key_bytes, &encrypted_secret) {
            Ok(secret) => {
                vault.entries.insert(name, secret);
            }
            Err(e) => {
                eprintln!("⚠️  无法解密 '{}': {}", name, e);
            }
        }
    }

    Ok(vault)
}

/// 保存 Rust 格式的 vault
fn save_rust_vault(vault: &Vault) -> Result<()> {
    let path = get_rust_vault_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_vec(vault)?;
    let encrypted = dpapi_encrypt(&json)?;
    fs::write(path, encrypted)?;
    Ok(())
}

/// 加载 vault (自动检测格式)
fn load_vault() -> Result<Vault> {
    // 优先加载 Rust 格式
    let rust_vault_path = get_rust_vault_path()?;
    if rust_vault_path.exists() {
        let encrypted_data = fs::read(&rust_vault_path)?;
        let json_data = dpapi_decrypt(&encrypted_data)?;
        return Ok(serde_json::from_slice(&json_data)?);
    }

    // 如果 Rust 格式不存在，尝试加载 Python 格式
    if has_python_data() {
        eprintln!("🔄 检测到 Python 版本数据，正在迁移...");
        let vault = load_python_vault()?;

        // 自动迁移到 Rust 格式
        eprintln!("✅ 数据迁移完成，已转换为 Rust 格式");
        save_rust_vault(&vault)?;

        // 可选：询问是否删除旧文件
        // eprintln!("ℹ️  可以安全删除旧的 .masterkey 和 vault.json 文件");

        Ok(vault)
    } else {
        // 都不存在，返回空 vault
        Ok(Vault {
            entries: HashMap::new(),
        })
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let vault = Vault {
                entries: HashMap::new(),
            };
            save_rust_vault(&vault)?;
            println!("✅ 初始化完成");
        }
        Commands::Add { name, secret } => {
            // 简单验证密钥格式
            if secret.len() < 16 {
                anyhow::bail!("密钥太短，请检查");
            }
            let mut vault = load_vault()?;
            vault.entries.insert(name.clone(), secret);
            save_rust_vault(&vault)?;
            println!("✅ 已添加: {}", name);
        }
        Commands::Now { name } => {
            let vault = load_vault()?;
            let secret = vault.entries.get(&name).context("未找到该服务")?;

            // 生成 TOTP（密钥为 base32 编码字符串，需先解码为原始字节）
            // 使用 new_unchecked：某些服务（如 jumpserver）的 secret 只有 80 bits，
            // 低于 totp-rs 默认的 128 bits 下限，但 RFC 6238 并未强制该限制，
            // Python 版本同样能正常生成验证码，故跳过长度校验。
            let secret_bytes = Secret::Encoded(secret.clone())
                .to_bytes()
                .context("无效的密钥格式")?;
            let totp = TOTP::new_unchecked(
                Algorithm::SHA1,
                6,
                1,
                30,
                secret_bytes,
                None,
                String::new(),
            );

            let code = totp.generate_current()?;
            println!("{}", code);
        }
        Commands::List => {
            let vault = load_vault()?;
            let mut names: Vec<_> = vault.entries.keys().collect();
            names.sort();
            for name in names {
                println!("{}", name);
            }
        }
    }
    Ok(())
}
