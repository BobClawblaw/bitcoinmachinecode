//! Native JSON-RPC 2.0 client for `bmcbitcoind` with `.cookie` auto-discovery,
//! exact integer satoshi parsing/formatting, secret zeroization, binary BIP174
//! PSBT helpers, and loopback / chain-prefix custody guards.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::Duration;

/// Maximum Bitcoin supply in satoshis (21,000,000 BTC).
pub const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;
/// Maximum allowed `.psbt` file size read from disk (4 MiB).
pub const MAX_PSBT_FILE_BYTES: usize = 4 * 1024 * 1024;
/// BIP174 binary PSBT magic prefix (`"psbt\xff"`).
const PSBT_MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];

/// Securely overwrite a mutable byte slice using volatile writes + compiler fence.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Securely wipe a `String`'s backing buffer before clearing it.
pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing all-zero bytes to a String's Vec<u8> produces valid UTF-8 (NULs),
    // and we immediately clear the length to 0.
    unsafe {
        let bytes = s.as_bytes_mut();
        zeroize_bytes(bytes);
    }
    s.clear();
}

/// Zeroizing wrapper for transient secret strings (passphrases, auth headers, RPC bodies).
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Chain {
    Main,
    Signet,
    Testnet4,
    Regtest,
}

impl Chain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Chain::Main => "main",
            Chain::Signet => "signet",
            Chain::Testnet4 => "testnet4",
            Chain::Regtest => "regtest",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Chain::Main => "MAINNET",
            Chain::Signet => "SIGNET",
            Chain::Testnet4 => "TESTNET4",
            Chain::Regtest => "REGTEST",
        }
    }

    pub fn default_rpc_port(&self) -> u16 {
        match self {
            Chain::Main => 8332,
            Chain::Signet => 38332,
            Chain::Testnet4 => 48332,
            Chain::Regtest => 18443,
        }
    }

    pub fn from_chain_name(s: &str) -> Self {
        match s {
            "signet" => Chain::Signet,
            "testnet4" | "test" | "testnet3" => Chain::Testnet4,
            "regtest" => Chain::Regtest,
            _ => Chain::Main,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RpcConfig {
    pub host: String,
    pub port: u16,
    pub chain: Chain,
    pub datadir: String,
    pub use_cookie: bool,
    pub username: String,
    pub password: String,
    pub wallet_name: String,
    pub allow_insecure_remote_http: bool,
    pub timeout_secs: u64,
}

impl Drop for RpcConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
    }
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8332,
            chain: Chain::Main,
            datadir: default_datadir(),
            use_cookie: true,
            username: String::new(),
            password: String::new(),
            wallet_name: String::new(),
            allow_insecure_remote_http: false,
            timeout_secs: 30,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SavedRpcConfig {
    host: String,
    port: u16,
    chain: Chain,
    datadir: String,
    use_cookie: bool,
    username: String,
    #[serde(default)]
    allow_insecure_remote_http: bool,
}

impl RpcConfig {
    pub fn config_path() -> Option<PathBuf> {
        if let Ok(home) = std::env::var("HOME") {
            return Some(Path::new(&home).join(".bmc").join("gui_config.json"));
        }
        if let Ok(app) = std::env::var("APPDATA") {
            return Some(Path::new(&app).join("bmc").join("gui_config.json"));
        }
        None
    }

    pub fn load_or_default() -> Self {
        let mut cfg = Self::default();
        if let Some(path) = Self::config_path() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(saved) = serde_json::from_str::<SavedRpcConfig>(&raw) {
                    cfg.host = saved.host;
                    cfg.port = saved.port;
                    cfg.chain = saved.chain;
                    cfg.datadir = saved.datadir;
                    cfg.use_cookie = saved.use_cookie;
                    cfg.username = saved.username;
                    cfg.allow_insecure_remote_http = saved.allow_insecure_remote_http;
                }
            }
        }
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Err("No home directory available for saving config".to_string());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Cannot create config dir: {}", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let saved = SavedRpcConfig {
            host: self.host.clone(),
            port: self.port,
            chain: self.chain.clone(),
            datadir: self.datadir.clone(),
            use_cookie: self.use_cookie,
            username: self.username.clone(),
            allow_insecure_remote_http: self.allow_insecure_remote_http,
        };
        let json = serde_json::to_string_pretty(&saved)
            .map_err(|e| format!("Serialize config failed: {}", e))?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("Write config failed: {}", e))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("Write config failed: {}", e))?;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            Ok(())
        }
        #[cfg(not(unix))]
        {
            fs::write(&path, json).map_err(|e| format!("Write config failed: {}", e))
        }
    }
}

pub fn default_datadir() -> String {
    if let Ok(d) = std::env::var("BMC_DATADIR") {
        if !d.is_empty() {
            return d;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return Path::new(&home).join(".bmc").to_string_lossy().into_owned();
    }
    if let Ok(app) = std::env::var("APPDATA") {
        return Path::new(&app).join("bmc").to_string_lossy().into_owned();
    }
    "./data".to_string()
}

/// Returns true iff `host` is a loopback target (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Format RPC URL with proper IPv6 brackets and optional `/wallet/<name>` path.
pub fn build_rpc_url(host: &str, port: u16, wallet_name: &str) -> String {
    let h = host.trim();
    let host_fmt = if h.contains(':') && !h.starts_with('[') {
        format!("[{}]", h)
    } else {
        h.to_string()
    };
    let w = wallet_name.trim();
    if w.is_empty() {
        format!("http://{}:{}/", host_fmt, port)
    } else {
        let mut enc = String::new();
        for b in w.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                enc.push(b as char);
            } else {
                enc.push_str(&format!("%{:02X}", b));
            }
        }
        format!("http://{}:{}/wallet/{}", host_fmt, port, enc)
    }
}

/// Resolve `<datadir>/<chain>/.cookie` strictly per chain.
/// Root `<datadir>/.cookie` is checked ONLY for `Chain::Main` (never for signet/testnet4/regtest,
/// preventing cross-network credential reuse).
pub fn resolve_cookie_path(datadir: &str, chain: &Chain) -> Option<PathBuf> {
    let base = Path::new(datadir);
    let per_chain = base.join(chain.as_str()).join(".cookie");
    if per_chain.is_file() {
        return Some(per_chain);
    }
    if *chain == Chain::Main {
        let root = base.join(".cookie");
        if root.is_file() {
            return Some(root);
        }
    }
    None
}

/// Parse a `user:pass` cookie string, stripping trailing newlines.
pub fn parse_cookie_contents(raw: &str) -> Result<(String, SecretString), String> {
    let trimmed = raw.trim();
    let Some((u, p)) = trimmed.split_once(':') else {
        return Err("Malformed .cookie file (expected user:password)".to_string());
    };
    if u.is_empty() || p.is_empty() {
        return Err("Empty username or token in .cookie file".to_string());
    }
    Ok((u.to_string(), SecretString::new(p.to_string())))
}

#[derive(Clone, Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code != 0 {
            write!(f, "[{}] {}", self.code, self.message)
        } else {
            write!(f, "{}", self.message)
        }
    }
}

#[derive(Clone)]
pub struct RpcClient {
    cfg: RpcConfig,
    agent: ureq::Agent,
}

impl RpcClient {
    pub fn new(cfg: RpcConfig) -> Self {
        let timeout = Duration::from_secs(cfg.timeout_secs.max(5));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();
        Self { cfg, agent }
    }

    pub fn config(&self) -> &RpcConfig {
        &self.cfg
    }

    pub fn set_wallet_name(&mut self, name: String) {
        self.cfg.wallet_name = name;
    }

    fn auth_header(&self) -> Result<SecretString, RpcError> {
        let (user, pass) = if self.cfg.use_cookie {
            let cookie_path = resolve_cookie_path(&self.cfg.datadir, &self.cfg.chain).ok_or_else(|| {
                RpcError {
                    code: -1,
                    message: format!(
                        "No .cookie found under {}/{} (is bmcbitcoind running on {}, or switch to user/password auth?)",
                        self.cfg.datadir,
                        self.cfg.chain.as_str(),
                        self.cfg.chain.display_name()
                    ),
                }
            })?;
            let raw = SecretString::new(fs::read_to_string(&cookie_path).map_err(|e| RpcError {
                code: -1,
                message: format!("Cannot read {}: {}", cookie_path.display(), e),
            })?);
            parse_cookie_contents(raw.as_str()).map_err(|m| RpcError { code: -1, message: m })?
        } else {
            (
                self.cfg.username.clone(),
                SecretString::new(self.cfg.password.clone()),
            )
        };
        let mut combined = format!("{}:{}", user, pass.as_str());
        let encoded = base64::engine::general_purpose::STANDARD.encode(combined.as_bytes());
        zeroize_string(&mut combined);
        Ok(SecretString::new(format!("Basic {}", encoded)))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call_with_agent(&self.agent, method, params, false)
    }

    pub fn call_wallet(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call_with_agent(&self.agent, method, params, true)
    }

    pub fn call_with_timeout(
        &self,
        method: &str,
        params: Value,
        read_timeout_secs: u64,
    ) -> Result<Value, RpcError> {
        let timeout = Duration::from_secs(read_timeout_secs.max(5));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(timeout)
            .timeout_write(Duration::from_secs(30))
            .build();
        self.call_with_agent(&agent, method, params, true)
    }

    fn call_with_agent(
        &self,
        agent: &ureq::Agent,
        method: &str,
        params: Value,
        use_wallet_path: bool,
    ) -> Result<Value, RpcError> {
        if !is_loopback_host(&self.cfg.host) && !self.cfg.allow_insecure_remote_http {
            return Err(RpcError {
                code: -1,
                message: format!(
                    "Refused plaintext HTTP RPC to non-loopback host '{}'. Use an SSH/WireGuard tunnel to 127.0.0.1, or explicitly enable 'Allow insecure remote HTTP' in Node & Connection.",
                    self.cfg.host
                ),
            });
        }
        let wname = if use_wallet_path {
            self.cfg.wallet_name.as_str()
        } else {
            ""
        };
        let url = build_rpc_url(&self.cfg.host, self.cfg.port, wname);
        let auth = self.auth_header()?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let body_str = SecretString::new(serde_json::to_string(&body).map_err(|e| RpcError {
            code: -1,
            message: format!("JSON encode error: {}", e),
        })?);

        let resp_str = match agent
            .post(&url)
            .set("Authorization", auth.as_str())
            .set("Content-Type", "application/json")
            .send_string(body_str.as_str())
        {
            Ok(resp) => resp.into_string().map_err(|e| RpcError {
                code: -1,
                message: format!("Read error: {}", e),
            })?,
            Err(ureq::Error::Status(status, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                        return Err(RpcError {
                            code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(status as i64),
                            message: err
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("RPC error")
                                .to_string(),
                        });
                    }
                }
                return Err(RpcError {
                    code: status as i64,
                    message: if status == 401 {
                        "HTTP 401 Unauthorized - check .cookie or RPC username/password".to_string()
                    } else if txt.trim().is_empty() {
                        format!("HTTP {}", status)
                    } else {
                        format!("HTTP {}: {}", status, txt.trim())
                    },
                });
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(RpcError {
                    code: -1,
                    message: format!("Cannot reach {}:{} ({})", self.cfg.host, self.cfg.port, t),
                });
            }
        };

        let parsed: Value = serde_json::from_str(&resp_str).map_err(|e| RpcError {
            code: -1,
            message: format!("Invalid JSON reply from node: {}", e),
        })?;

        if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
            return Err(RpcError {
                code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1),
                message: err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("Unknown RPC error")
                    .to_string(),
            });
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Exact decimal BTC string parser -> integer satoshis (`u64`), zero floating-point math.
/// Rejects negative values, NaN/inf, scientific notation, > 8 decimal places, and > 21M BTC.
pub fn parse_btc_to_sats(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Amount is empty".to_string());
    }
    if s.starts_with('-') || s.starts_with('+') {
        return Err("Amount must be a positive unsigned decimal".to_string());
    }
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err("Multiple decimal points".to_string());
            }
            (w, f)
        }
        None => (s, ""),
    };
    if whole_str.is_empty() && frac_str.is_empty() {
        return Err("Invalid decimal amount".to_string());
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("Amount must contain only digits and at most one decimal point".to_string());
    }
    if frac_str.len() > 8 {
        return Err("Bitcoin amounts have at most 8 decimal places (1 satoshi)".to_string());
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| "Whole BTC amount overflows u64".to_string())?
    };
    let mut frac: u64 = 0;
    for b in frac_str.bytes() {
        frac = frac * 10 + (b - b'0') as u64;
    }
    for _ in frac_str.len()..8 {
        frac *= 10;
    }
    let total = whole
        .checked_mul(100_000_000)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| "Amount overflows satoshis".to_string())?;
    if total > MAX_MONEY_SATS {
        return Err("Amount exceeds 21,000,000 BTC max supply".to_string());
    }
    Ok(total)
}

/// Exact decimal BTC parser supporting signed JSON values (e.g. negative sent tx amounts / fees).
pub fn parse_signed_btc_to_sats(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('-') {
        let u = parse_btc_to_sats(rest)?;
        Ok(-(u as i64))
    } else {
        let u = parse_btc_to_sats(s)?;
        Ok(u as i64)
    }
}

/// Parse a JSON RPC BTC value (Number or String) into exact signed satoshis without float drift.
pub fn json_btc_to_sats(v: &Value) -> Option<i64> {
    if let Some(s) = v.as_str() {
        return parse_signed_btc_to_sats(s).ok();
    }
    if v.is_number() {
        let txt = v.to_string();
        if let Ok(sats) = parse_signed_btc_to_sats(&txt) {
            return Some(sats);
        }
        // Fallback only for scientific notation like `1e-8` emitted by some serializers
        if let Some(f) = v.as_f64() {
            if f.is_finite() {
                let scaled = (f * 100_000_000.0).round();
                if scaled.abs() <= MAX_MONEY_SATS as f64 {
                    return Some(scaled as i64);
                }
            }
        }
    }
    None
}

/// Format exact integer satoshis as a decimal BTC string (8 decimals, no unit).
pub fn sats_to_btc_decimal(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// Convert exact integer satoshis into an exact JSON number (no `f64` rounding drift).
pub fn sats_to_json_btc(sats: u64) -> Value {
    let dec = sats_to_btc_decimal(sats);
    serde_json::from_str::<Value>(&dec).unwrap_or_else(|_| Value::String(dec))
}

pub fn format_sats_as_btc(sats: i64) -> String {
    let neg = sats < 0;
    let abs = sats.unsigned_abs();
    if neg {
        format!("-{}.{:08} BTC", abs / 100_000_000, abs % 100_000_000)
    } else {
        format!("{}.{:08} BTC", abs / 100_000_000, abs % 100_000_000)
    }
}

pub fn format_signed_sats_as_btc(sats: i64) -> String {
    let sign = if sats < 0 { "-" } else { "+" };
    let abs = sats.unsigned_abs();
    format!("{}{}.{:08} BTC", sign, abs / 100_000_000, abs % 100_000_000)
}

pub fn format_sats(sats: i64) -> String {
    let neg = sats < 0;
    let digits = sats.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + 8);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    let formatted: String = out.chars().rev().collect();
    if neg {
        format!("-{} sats", formatted)
    } else {
        format!("{} sats", formatted)
    }
}

/// Group an address into 4-character visual chunks for human verification in send modals.
pub fn chunk_address(addr: &str) -> String {
    let mut out = String::with_capacity(addr.len() + addr.len() / 4);
    for (i, ch) in addr.trim().chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Fast local address + network-prefix guard (in addition to node `validateaddress` RPC).
pub fn validate_address_for_chain(addr: &str, chain: &Chain) -> Result<(), String> {
    let a = addr.trim();
    if a.len() < 26 || a.len() > 90 {
        return Err(format!("Invalid address length ({} chars)", a.len()));
    }
    if !a.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("Address contains invalid characters or whitespace".to_string());
    }
    let lower = a.to_ascii_lowercase();
    match chain {
        Chain::Main => {
            if lower.starts_with("bc1") || a.starts_with('1') || a.starts_with('3') {
                Ok(())
            } else {
                Err("Address prefix does not match MAINNET (expected bc1..., 1..., or 3...)".to_string())
            }
        }
        Chain::Signet | Chain::Testnet4 => {
            if lower.starts_with("tb1")
                || a.starts_with('m')
                || a.starts_with('n')
                || a.starts_with('2')
            {
                Ok(())
            } else {
                Err(format!(
                    "Address prefix does not match {} (expected tb1..., m..., n..., or 2...)",
                    chain.display_name()
                ))
            }
        }
        Chain::Regtest => {
            if lower.starts_with("bcrt1")
                || a.starts_with('m')
                || a.starts_with('n')
                || a.starts_with('2')
            {
                Ok(())
            } else {
                Err("Address prefix does not match REGTEST (expected bcrt1..., m..., n..., or 2...)".to_string())
            }
        }
    }
}

/// Decode a base64 PSBT into standard binary BIP174 bytes (`psbt\xff...`) for saving `.psbt` files.
pub fn encode_psbt_file_bytes(psbt_b64: &str) -> Result<Vec<u8>, String> {
    let clean: String = psbt_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(clean.as_bytes())
        .map_err(|e| format!("Invalid base64 PSBT: {}", e))?;
    if raw.len() < 5 || raw[..5] != PSBT_MAGIC {
        return Err("Payload does not start with BIP174 PSBT magic (psbt\\xff)".to_string());
    }
    if raw.len() > MAX_PSBT_FILE_BYTES {
        return Err("PSBT exceeds 4 MiB safety limit".to_string());
    }
    Ok(raw)
}

/// Auto-detect binary BIP174 (`psbt\xff`) or base64 UTF-8 `.psbt` file contents -> normalized base64.
pub fn decode_psbt_file_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("PSBT file is empty".to_string());
    }
    if bytes.len() > MAX_PSBT_FILE_BYTES {
        return Err(format!("PSBT file exceeds {} byte safety cap", MAX_PSBT_FILE_BYTES));
    }
    if bytes.len() >= 5 && bytes[..5] == PSBT_MAGIC {
        return Ok(base64::engine::general_purpose::STANDARD.encode(bytes));
    }
    let txt = std::str::from_utf8(bytes)
        .map_err(|_| "File is neither binary BIP174 PSBT nor UTF-8 base64".to_string())?;
    let clean: String = txt.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(clean.as_bytes())
        .map_err(|e| format!("Invalid base64 PSBT text: {}", e))?;
    if decoded.len() < 5 || decoded[..5] != PSBT_MAGIC {
        return Err("Decoded base64 does not contain BIP174 PSBT magic".to_string());
    }
    Ok(clean)
}

/// Build a validated BIP21 URI (`bitcoin:<addr>[?amount=...&label=...]`).
pub fn build_bip21_uri(address: &str, amount_btc: Option<&str>, label: Option<&str>) -> String {
    let clean_addr: String = address
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let mut uri = format!("bitcoin:{}", clean_addr);
    let mut params = Vec::new();
    if let Some(amt_raw) = amount_btc.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(sats) = parse_btc_to_sats(amt_raw) {
            if sats > 0 {
                // Trim trailing fractional zeros cleanly for compact QR codes
                let full = sats_to_btc_decimal(sats);
                let trimmed = full.trim_end_matches('0').trim_end_matches('.');
                params.push(format!("amount={}", trimmed));
            }
        }
    }
    if let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) {
        let mut enc = String::new();
        for b in lbl.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                enc.push(b as char);
            } else if b == b' ' {
                enc.push_str("%20");
            } else {
                enc.push_str(&format!("%{:02X}", b));
            }
        }
        params.push(format!("label={}", enc));
    }
    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cookie() {
        let (u, p) = parse_cookie_contents("__cookie__:abcdef1234567890\n").unwrap();
        assert_eq!(u, "__cookie__");
        assert_eq!(p.as_str(), "abcdef1234567890");
    }

    #[test]
    fn rejects_bad_cookie() {
        assert!(parse_cookie_contents("notacookie").is_err());
        assert!(parse_cookie_contents(":emptyuser").is_err());
        assert!(parse_cookie_contents("emptypass:").is_err());
    }

    #[test]
    fn exact_integer_satoshi_parsing_and_formatting() {
        assert_eq!(parse_btc_to_sats("0.00000001").unwrap(), 1);
        assert_eq!(parse_btc_to_sats("1.23456789").unwrap(), 123_456_789);
        assert_eq!(parse_btc_to_sats("21000000").unwrap(), MAX_MONEY_SATS);
        assert_eq!(parse_btc_to_sats("0.1").unwrap(), 10_000_000);
        assert!(parse_btc_to_sats("21000000.00000001").is_err());
        assert!(parse_btc_to_sats("-0.1").is_err());
        assert!(parse_btc_to_sats("NaN").is_err());
        assert!(parse_btc_to_sats("1e5").is_err());
        assert!(parse_btc_to_sats("0.000000001").is_err());
        assert_eq!(format_sats_as_btc(123_456_789), "1.23456789 BTC");
        assert_eq!(format_sats_as_btc(-5000), "-0.00005000 BTC");
        assert_eq!(sats_to_json_btc(10_000_000).to_string(), "0.1");
        assert_eq!(json_btc_to_sats(&json!(0.00012345)), Some(12_345));
        assert_eq!(json_btc_to_sats(&json!(-0.00050000)), Some(-50_000));
    }

    #[test]
    fn validates_chain_prefixes_and_loopback() {
        assert!(validate_address_for_chain("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &Chain::Main).is_ok());
        assert!(validate_address_for_chain("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", &Chain::Main).is_err());
        assert!(validate_address_for_chain("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", &Chain::Regtest).is_ok());
        assert!(validate_address_for_chain("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &Chain::Regtest).is_err());

        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("198.51.100.1"));
        assert!(!is_loopback_host("node.example.com"));

        assert_eq!(build_rpc_url("::1", 8332, ""), "http://[::1]:8332/");
        assert_eq!(build_rpc_url("127.0.0.1", 8332, "cold vault"), "http://127.0.0.1:8332/wallet/cold%20vault");
    }

    #[test]
    fn psbt_binary_and_base64_roundtrip() {
        let bin = vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x01, 0x00, 0x00];
        let b64 = decode_psbt_file_bytes(&bin).unwrap();
        assert_eq!(decode_psbt_file_bytes(b64.as_bytes()).unwrap(), b64);
        assert_eq!(encode_psbt_file_bytes(&b64).unwrap(), bin);
        assert!(decode_psbt_file_bytes(b"not-a-psbt").is_err());
    }

    #[test]
    fn formats_sats_and_bip21() {
        assert_eq!(format_sats(123_456_789), "123,456,789 sats");
        assert_eq!(format_sats(-5000), "-5,000 sats");
        assert_eq!(
            build_bip21_uri("bc1qtest", Some("0.01"), Some("Cold Storage")),
            "bitcoin:bc1qtest?amount=0.01&label=Cold%20Storage"
        );
        // Malicious query injection in amount is ignored
        assert_eq!(
            build_bip21_uri("bc1qtest", Some("0.01&evil=1"), None),
            "bitcoin:bc1qtest"
        );
        assert_eq!(build_bip21_uri("bc1qtest", None, None), "bitcoin:bc1qtest");
    }
}
