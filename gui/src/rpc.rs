//! Native JSON-RPC 2.0 client for `bmcbitcoind` with `.cookie` auto-discovery.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
            "testnet4" | "test" => Chain::Testnet4,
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
    pub timeout_secs: u64,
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
        }
        let saved = SavedRpcConfig {
            host: self.host.clone(),
            port: self.port,
            chain: self.chain.clone(),
            datadir: self.datadir.clone(),
            use_cookie: self.use_cookie,
            username: self.username.clone(),
        };
        let json = serde_json::to_string_pretty(&saved)
            .map_err(|e| format!("Serialize config failed: {}", e))?;
        fs::write(&path, json).map_err(|e| format!("Write config failed: {}", e))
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

/// Resolve `<datadir>/<chain>/.cookie` (or `<datadir>/.cookie` fallback).
pub fn resolve_cookie_path(datadir: &str, chain: &Chain) -> Option<PathBuf> {
    let base = Path::new(datadir);
    let per_chain = base.join(chain.as_str()).join(".cookie");
    if per_chain.is_file() {
        return Some(per_chain);
    }
    let root = base.join(".cookie");
    if root.is_file() {
        return Some(root);
    }
    None
}

/// Parse a `user:pass` cookie string, stripping trailing newlines.
pub fn parse_cookie_contents(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    let Some((u, p)) = trimmed.split_once(':') else {
        return Err("Malformed .cookie file (expected user:password)".to_string());
    };
    if u.is_empty() || p.is_empty() {
        return Err("Empty username or token in .cookie file".to_string());
    }
    Ok((u.to_string(), p.to_string()))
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

    fn auth_header(&self) -> Result<String, RpcError> {
        let (user, pass) = if self.cfg.use_cookie {
            let cookie_path = resolve_cookie_path(&self.cfg.datadir, &self.cfg.chain).ok_or_else(|| {
                RpcError {
                    code: -1,
                    message: format!(
                        "No .cookie found under {}/{} (is bmcbitcoind running, or switch to user/password auth?)",
                        self.cfg.datadir,
                        self.cfg.chain.as_str()
                    ),
                }
            })?;
            let raw = fs::read_to_string(&cookie_path).map_err(|e| RpcError {
                code: -1,
                message: format!("Cannot read {}: {}", cookie_path.display(), e),
            })?;
            parse_cookie_contents(&raw).map_err(|m| RpcError { code: -1, message: m })?
        } else {
            (self.cfg.username.clone(), self.cfg.password.clone())
        };
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", user, pass).as_bytes());
        Ok(format!("Basic {}", encoded))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call_with_agent(&self.agent, method, params)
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
        self.call_with_agent(&agent, method, params)
    }

    fn call_with_agent(
        &self,
        agent: &ureq::Agent,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        let url = format!("http://{}:{}/", self.cfg.host, self.cfg.port);
        let auth = self.auth_header()?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let body_str = serde_json::to_string(&body).map_err(|e| RpcError {
            code: -1,
            message: format!("JSON encode error: {}", e),
        })?;

        let resp_str = match agent
            .post(&url)
            .set("Authorization", &auth)
            .set("Content-Type", "application/json")
            .send_string(&body_str)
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
                        "HTTP 401 Unauthorized — check .cookie or RPC username/password".to_string()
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

/// Format BTC float/string cleanly with 8 decimals and thousands-separated satoshis.
pub fn btc_to_sats(btc: f64) -> i64 {
    (btc * 100_000_000.0).round() as i64
}

pub fn format_btc(btc: f64) -> String {
    format!("{:.8} BTC", btc)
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

/// Build a BIP21 URI (`bitcoin:<addr>[?amount=...&label=...]`).
pub fn build_bip21_uri(address: &str, amount_btc: Option<&str>, label: Option<&str>) -> String {
    let mut uri = format!("bitcoin:{}", address.trim());
    let mut params = Vec::new();
    if let Some(amt) = amount_btc.map(str::trim).filter(|s| !s.is_empty()) {
        params.push(format!("amount={}", amt));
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
        assert_eq!(p, "abcdef1234567890");
    }

    #[test]
    fn rejects_bad_cookie() {
        assert!(parse_cookie_contents("notacookie").is_err());
        assert!(parse_cookie_contents(":emptyuser").is_err());
        assert!(parse_cookie_contents("emptypass:").is_err());
    }

    #[test]
    fn formats_sats_and_bip21() {
        assert_eq!(format_sats(123_456_789), "123,456,789 sats");
        assert_eq!(format_sats(-5000), "-5,000 sats");
        assert_eq!(
            build_bip21_uri("bc1qtest", Some("0.01"), Some("Cold Storage")),
            "bitcoin:bc1qtest?amount=0.01&label=Cold%20Storage"
        );
        assert_eq!(build_bip21_uri("bc1qtest", None, None), "bitcoin:bc1qtest");
    }
}
