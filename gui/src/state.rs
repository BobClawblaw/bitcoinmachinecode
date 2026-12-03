//! Background RPC worker threads and application state snapshots.
//!
//! Architecture (v0.8.0 custody hardening):
//!  - Exact integer satoshis (`u64` / `i64`) across balances, UTXOs, txs, and send flows.
//!  - Coalesced `RefreshAll` via `AtomicBool` + bounded command channel so periodic ticks
//!    never pile up behind slow RPCs like `rescanblockchain`.
//!  - Dedicated urgent control channel for `LockWallet` so emergency lock works immediately
//!    even while a long-running rescan is in flight.
//!  - `enumeratesigners` is NEVER called inside the 5s `fetch_all()` loop; it runs only on
//!    explicit user request or Hardware & PSBT tab entry.
//!  - Hard `node.chain == cfg.chain` check blocks all state-changing / send / signing commands
//!    on network mismatch.
//!  - Hot sends flow through `walletcreatefundedpsbt` + `decodepsbt` + `analyzepsbt` for an
//!    explicit fee/change/address review modal, then `walletprocesspsbt` + `sendrawtransaction`.

use crate::rpc::{
    json_btc_to_sats, sats_to_json_btc, zeroize_string, Chain, RpcClient, RpcConfig,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Debug, Default)]
pub struct NodeSnapshot {
    pub connected: bool,
    pub error: Option<String>,
    pub chain: String,
    pub chain_mismatch: bool,
    pub blocks: i64,
    pub headers: i64,
    pub progress: f64,
    pub ibd: bool,
    pub pruned: bool,
    pub best_block_hash: String,
    pub subversion: String,
    pub connections: i64,
    pub connections_in: i64,
    pub connections_out: i64,
    pub mempool_txs: i64,
    pub mempool_vbytes: i64,
    pub mempool_min_fee: f64,
    pub fee_fast_sat_vb: Option<f64>,
    pub fee_normal_sat_vb: Option<f64>,
    pub fee_econ_sat_vb: Option<f64>,
    pub peers: Vec<PeerItem>,
    pub indexes: Vec<(String, bool, i64)>,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct PeerItem {
    pub id: i64,
    pub addr: String,
    pub subver: String,
    pub inbound: bool,
    pub v2: bool,
    pub height: i64,
    pub ping_ms: Option<f64>,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct UtxoItem {
    pub txid: String,
    pub vout: u32,
    pub address: String,
    pub label: String,
    pub amount_sats: u64,
    pub confirmations: i64,
    pub spendable: bool,
    pub locked: bool,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct TxItem {
    pub txid: String,
    pub category: String,
    pub address: String,
    pub amount_sats: i64,
    pub fee_sats: Option<i64>,
    pub confirmations: i64,
    pub time: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SignerItem {
    pub fingerprint: String,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct WalletSnapshot {
    pub loaded: bool,
    pub name: String,
    pub watch_only: bool,
    pub encrypted: bool,
    pub unlocked_until: i64,
    pub needs_rescan: bool,
    pub trusted_sats: i64,
    pub pending_sats: i64,
    pub immature_sats: i64,
    pub tx_count: i64,
    pub available_wallets: Vec<String>,
    pub descriptors: Vec<String>,
    pub utxos: Vec<UtxoItem>,
    pub txs: Vec<TxItem>,
    pub signers: Vec<SignerItem>,
    pub signer_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct HotSendPreview {
    pub recipient: String,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub fee_rate_sat_vb: f64,
    pub change_sats: Option<u64>,
    pub change_address: Option<String>,
    pub input_count: usize,
    pub output_count: usize,
    pub estimated_vsize: Option<i64>,
    pub chain: String,
    pub psbt: String,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct BumpFeePreview {
    pub txid: String,
    pub original_fee_sats: Option<u64>,
    pub amount_sats: i64,
    pub address: String,
    pub chain: String,
}

#[derive(Clone, Debug)]
pub enum WorkerCmd {
    UpdateConfig(RpcConfig),
    RefreshAll,
    GenerateAddress {
        label: String,
        addr_type: String,
    },
    VerifyAddressOnDevice {
        address: String,
    },
    CreateFundedPsbt {
        recipient: String,
        amount_sats: u64,
        fee_rate_sat_vb: f64,
        selected_inputs: Vec<(String, u32)>,
        psbt_version: i64,
    },
    PrepareHotSend {
        recipient: String,
        amount_sats: u64,
        fee_rate_sat_vb: f64,
        selected_inputs: Vec<(String, u32)>,
    },
    ExecuteHotSend {
        psbt: String,
    },
    ProcessPsbt {
        psbt: String,
        sign: bool,
        finalize: bool,
    },
    DecodeAndAnalyzePsbt {
        psbt: String,
    },
    CombinePsbts {
        psbts: Vec<String>,
    },
    FinalizePsbt {
        psbt: String,
    },
    TestMempoolAccept {
        raw_hex: String,
    },
    BroadcastRawTx {
        raw_hex: String,
    },
    ToggleLockUtxo {
        txid: String,
        vout: u32,
        unlock: bool,
    },
    ConfirmBumpFee {
        txid: String,
    },
    CreateWallet {
        name: String,
        disable_private_keys: bool,
    },
    LoadWallet {
        name: String,
    },
    UnloadWallet,
    ImportDescriptors {
        descriptors: Vec<String>,
        range: i64,
    },
    RescanBlockchain {
        start_height: i64,
    },
    EncryptWallet {
        passphrase: String,
    },
    UnlockWallet {
        passphrase: String,
        timeout_secs: i64,
    },
    LockWallet,
    BackupWallet {
        destination: String,
    },
    RestoreWallet {
        name: String,
        backup_file: String,
    },
    EnumerateSigners,
    ValidateAddress {
        address: String,
    },
}

#[derive(Clone, Debug)]
pub enum WorkerEvent {
    Snapshot(NodeSnapshot, WalletSnapshot),
    AddressGenerated {
        address: String,
        label: String,
    },
    AddressValidated {
        address: String,
        valid: bool,
        detail: String,
    },
    DeviceVerified(Result<String, String>),
    PsbtCreated {
        psbt: String,
        fee_sats: u64,
        changepos: i64,
    },
    HotSendPrepared(HotSendPreview),
    PsbtProcessed {
        psbt: String,
        complete: bool,
        hex: Option<String>,
        note: String,
    },
    PsbtDecoded {
        summary: String,
        raw_json: String,
    },
    BroadcastResult(Result<String, String>),
    SignersListed(Result<Vec<SignerItem>, String>),
    RescanStarted {
        start_height: i64,
    },
    RescanFinished {
        ok: bool,
        message: String,
    },
    Toast {
        ok: bool,
        message: String,
    },
}

pub struct RpcBridge {
    tx: SyncSender<WorkerCmd>,
    urgent_tx: SyncSender<WorkerCmd>,
    refresh_pending: Arc<AtomicBool>,
    pub rx: Receiver<WorkerEvent>,
}

impl RpcBridge {
    /// Send a normal command (bounded queue prevents OOM / unbounded backlog).
    pub fn send(&self, cmd: WorkerCmd) {
        if matches!(cmd, WorkerCmd::LockWallet) {
            let _ = self.urgent_tx.try_send(cmd);
            return;
        }
        if matches!(cmd, WorkerCmd::RefreshAll) {
            // Coalesce periodic refreshes: drop if one is already queued or in flight.
            if self.refresh_pending.swap(true, Ordering::AcqRel) {
                return;
            }
        }
        if self.tx.try_send(cmd).is_err() {
            // If channel is full during a RefreshAll, release the coalescing gate.
            self.refresh_pending.store(false, Ordering::Release);
        }
    }

    pub fn spawn(initial_cfg: RpcConfig, repaint: Box<dyn Fn() + Send + Sync + 'static>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<WorkerCmd>(64);
        let (urgent_tx, urgent_rx) = mpsc::sync_channel::<WorkerCmd>(16);
        let (ev_tx, ev_rx) = mpsc::channel::<WorkerEvent>();
        let refresh_pending = Arc::new(AtomicBool::new(false));
        let refresh_pending_worker = Arc::clone(&refresh_pending);
        let shared_cfg = Arc::new(Mutex::new(initial_cfg.clone()));
        let shared_cfg_urgent = Arc::clone(&shared_cfg);
        let repaint = Arc::new(repaint);
        let repaint_urgent = Arc::clone(&repaint);
        let ev_tx_urgent = ev_tx.clone();

        // Dedicated urgent worker for LockWallet so emergency lock executes immediately
        // even while rescanblockchain or a slow RPC occupies the main worker.
        thread::spawn(move || {
            while let Ok(cmd) = urgent_rx.recv() {
                if let WorkerCmd::LockWallet = cmd {
                    let cfg = shared_cfg_urgent
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let mut client = RpcClient::new(cfg);
                    match client.call_wallet("walletlock", json!([])) {
                        Ok(_) => {
                            let _ = ev_tx_urgent.send(WorkerEvent::Toast {
                                ok: true,
                                message: "Wallet locked immediately".to_string(),
                            });
                            let (ns, ws) = fetch_all(&mut client);
                            let _ = ev_tx_urgent.send(WorkerEvent::Snapshot(ns, ws));
                        }
                        Err(e) => {
                            let _ = ev_tx_urgent.send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("walletlock failed: {}", e),
                            });
                        }
                    }
                    repaint_urgent();
                }
            }
        });

        thread::spawn(move || {
            let mut client = RpcClient::new(initial_cfg);
            let mut verified_bmc = false;
            let mut chain_mismatch = false;
            let mut cached_signers: Vec<SignerItem> = Vec::new();
            let mut cached_signer_err: Option<String> = None;

            let send = |ev: WorkerEvent| {
                let _ = ev_tx.send(ev);
                repaint();
            };

            while let Ok(cmd) = cmd_rx.recv() {
                if matches!(cmd, WorkerCmd::RefreshAll) {
                    refresh_pending_worker.store(false, Ordering::Release);
                }

                if !matches!(cmd, WorkerCmd::UpdateConfig(_) | WorkerCmd::RefreshAll) && !verified_bmc {
                    send(WorkerEvent::Toast {
                        ok: false,
                        message: "Blocked: bmc-gui only talks to verified Bitcoin Machine Code (bmcbitcoind) nodes."
                            .to_string(),
                    });
                    continue;
                }

                if !matches!(
                    cmd,
                    WorkerCmd::UpdateConfig(_) | WorkerCmd::RefreshAll | WorkerCmd::LockWallet
                ) && chain_mismatch
                {
                    send(WorkerEvent::Toast {
                        ok: false,
                        message: "Blocked: connected node network does not match configured chain. Fix Network in Node & Connection."
                            .to_string(),
                    });
                    continue;
                }

                match cmd {
                    WorkerCmd::UpdateConfig(cfg) => {
                        if let Ok(mut g) = shared_cfg.lock() {
                            *g = cfg.clone();
                        }
                        client = RpcClient::new(cfg);
                        let (mut ns, mut ws) = fetch_all(&mut client);
                        if let Ok(mut g) = shared_cfg.lock() {
                            g.wallet_name = client.config().wallet_name.clone();
                        }
                        ws.signers = cached_signers.clone();
                        ws.signer_error = cached_signer_err.clone();
                        verified_bmc = ns.connected;
                        chain_mismatch = ns.chain_mismatch;
                        ns.chain_mismatch = chain_mismatch;
                        send(WorkerEvent::Snapshot(ns, ws));
                    }
                    WorkerCmd::RefreshAll => {
                        let (ns, mut ws) = fetch_all(&mut client);
                        if let Ok(mut g) = shared_cfg.lock() {
                            g.wallet_name = client.config().wallet_name.clone();
                        }
                        ws.signers = cached_signers.clone();
                        ws.signer_error = cached_signer_err.clone();
                        verified_bmc = ns.connected;
                        chain_mismatch = ns.chain_mismatch;
                        send(WorkerEvent::Snapshot(ns, ws));
                    }
                    WorkerCmd::GenerateAddress { label, addr_type } => {
                        let params = if addr_type.is_empty() {
                            json!([label])
                        } else {
                            json!([label, addr_type])
                        };
                        match client.call_wallet("getnewaddress", params) {
                            Ok(v) => {
                                let addr = v.as_str().unwrap_or_default().to_string();
                                send(WorkerEvent::AddressGenerated {
                                    address: addr,
                                    label,
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("getnewaddress failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::ValidateAddress { address } => {
                        match client.call("validateaddress", json!([address])) {
                            Ok(v) => {
                                let valid = v.get("isvalid").and_then(|b| b.as_bool()).unwrap_or(false);
                                let detail = if valid {
                                    let isw = v.get("iswitness").and_then(|b| b.as_bool()).unwrap_or(false);
                                    let wv = v.get("witness_version").and_then(|n| n.as_i64());
                                    match (isw, wv) {
                                        (true, Some(1)) => "Valid Taproot (bech32m / P2TR)".to_string(),
                                        (true, Some(0)) => "Valid SegWit v0 (bech32)".to_string(),
                                        (true, Some(n)) => format!("Valid SegWit v{}", n),
                                        _ => "Valid legacy / P2SH address".to_string(),
                                    }
                                } else {
                                    "Invalid Bitcoin address for this network".to_string()
                                };
                                send(WorkerEvent::AddressValidated {
                                    address,
                                    valid,
                                    detail,
                                });
                            }
                            Err(e) => send(WorkerEvent::AddressValidated {
                                address,
                                valid: false,
                                detail: format!("Validation error: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::VerifyAddressOnDevice { address } => {
                        match client.call_wallet("walletdisplayaddress", json!([address])) {
                            Ok(v) => {
                                let confirmed = v
                                    .get("address")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or(&address)
                                    .to_string();
                                send(WorkerEvent::DeviceVerified(Ok(confirmed)));
                            }
                            Err(e) => send(WorkerEvent::DeviceVerified(Err(e.to_string()))),
                        }
                    }
                    WorkerCmd::CreateFundedPsbt {
                        recipient,
                        amount_sats,
                        fee_rate_sat_vb,
                        selected_inputs,
                        psbt_version,
                    } => {
                        match create_funded_psbt_rpc(
                            &client,
                            &recipient,
                            amount_sats,
                            fee_rate_sat_vb,
                            selected_inputs,
                            psbt_version,
                        ) {
                            Ok((updated_psbt, fee_sats, changepos)) => {
                                send(WorkerEvent::PsbtCreated {
                                    psbt: updated_psbt,
                                    fee_sats,
                                    changepos,
                                });
                            }
                            Err(msg) => send(WorkerEvent::Toast { ok: false, message: msg }),
                        }
                    }
                    WorkerCmd::PrepareHotSend {
                        recipient,
                        amount_sats,
                        fee_rate_sat_vb,
                        selected_inputs,
                    } => {
                        // Validate address on node FIRST before constructing funded PSBT
                        let valid = client
                            .call("validateaddress", json!([recipient]))
                            .ok()
                            .and_then(|v| v.get("isvalid").and_then(|b| b.as_bool()))
                            .unwrap_or(false);
                        if !valid {
                            send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("Refused send: '{}' failed node validateaddress check", recipient),
                            });
                            continue;
                        }
                        match create_funded_psbt_rpc(
                            &client,
                            &recipient,
                            amount_sats,
                            fee_rate_sat_vb,
                            selected_inputs,
                            0,
                        ) {
                            Ok((psbt, fee_sats, changepos)) => {
                                let dec = client.call("decodepsbt", json!([psbt])).ok();
                                let ana = client.call("analyzepsbt", json!([psbt])).ok();
                                let input_count = dec
                                    .as_ref()
                                    .and_then(|d| d.pointer("/tx/vin").and_then(|v| v.as_array()))
                                    .map(|a| a.len())
                                    .unwrap_or(0);
                                let vouts = dec
                                    .as_ref()
                                    .and_then(|d| d.pointer("/tx/vout").and_then(|v| v.as_array()));
                                let output_count = vouts.map(|a| a.len()).unwrap_or(0);
                                let mut change_sats = None;
                                let mut change_address = None;
                                if changepos >= 0 {
                                    if let Some(ch) = vouts.and_then(|a| a.get(changepos as usize)) {
                                        change_sats = ch
                                            .get("value")
                                            .and_then(json_btc_to_sats)
                                            .map(|s| s.max(0) as u64);
                                        change_address = ch
                                            .pointer("/scriptPubKey/address")
                                            .and_then(|s| s.as_str())
                                            .map(|s| s.to_string());
                                    }
                                }
                                let estimated_vsize = ana
                                    .as_ref()
                                    .and_then(|a| a.get("estimated_vsize").and_then(|n| n.as_i64()));
                                let actual_rate = match estimated_vsize {
                                    Some(vb) if vb > 0 => fee_sats as f64 / vb as f64,
                                    _ => fee_rate_sat_vb,
                                };
                                let mut warnings = Vec::new();
                                if amount_sats < 546 {
                                    warnings.push("Recipient amount is below standard dust threshold (546 sats).".to_string());
                                }
                                if amount_sats > 0 && fee_sats.saturating_mul(20) > amount_sats {
                                    warnings.push(format!(
                                        "High fee warning: fee ({} sats) exceeds 5% of the send amount.",
                                        fee_sats
                                    ));
                                }
                                if fee_sats > 100_000 {
                                    warnings.push(format!(
                                        "Large absolute fee warning: {} sats (> 0.001 BTC).",
                                        fee_sats
                                    ));
                                }
                                send(WorkerEvent::HotSendPrepared(HotSendPreview {
                                    recipient,
                                    amount_sats,
                                    fee_sats,
                                    fee_rate_sat_vb: actual_rate,
                                    change_sats,
                                    change_address,
                                    input_count,
                                    output_count,
                                    estimated_vsize,
                                    chain: client.config().chain.display_name().to_string(),
                                    psbt,
                                    warnings,
                                }));
                            }
                            Err(msg) => send(WorkerEvent::Toast { ok: false, message: msg }),
                        }
                    }
                    WorkerCmd::ExecuteHotSend { psbt } => {
                        match client.call_wallet("walletprocesspsbt", json!([psbt, true, "ALL", true, true])) {
                            Ok(v) => {
                                let complete = v.get("complete").and_then(|b| b.as_bool()).unwrap_or(false);
                                let hex_opt = v.get("hex").and_then(|s| s.as_str()).map(|s| s.to_string());
                                let out_psbt = v.get("psbt").and_then(|s| s.as_str()).unwrap_or(&psbt).to_string();
                                let final_hex = if let Some(h) = hex_opt {
                                    Ok(h)
                                } else if complete {
                                    client
                                        .call("finalizepsbt", json!([out_psbt]))
                                        .ok()
                                        .and_then(|f| f.get("hex").and_then(|s| s.as_str()).map(|s| s.to_string()))
                                        .ok_or_else(|| "PSBT finalized without raw tx hex".to_string())
                                } else {
                                    Err("PSBT signing incomplete (is wallet unlocked?)".to_string())
                                };
                                match final_hex {
                                    Ok(hex) => match client.call("sendrawtransaction", json!([hex])) {
                                        Ok(res) => {
                                            let txid = res.as_str().unwrap_or_default().to_string();
                                            send(WorkerEvent::BroadcastResult(Ok(txid)));
                                            let (ns, mut ws) = fetch_all(&mut client);
                                            ws.signers = cached_signers.clone();
                                            ws.signer_error = cached_signer_err.clone();
                                            send(WorkerEvent::Snapshot(ns, ws));
                                        }
                                        Err(e) => send(WorkerEvent::BroadcastResult(Err(e.to_string()))),
                                    },
                                    Err(msg) => send(WorkerEvent::BroadcastResult(Err(msg))),
                                }
                            }
                            Err(e) => send(WorkerEvent::BroadcastResult(Err(format!(
                                "Signing failed: {}",
                                e
                            )))),
                        }
                    }
                    WorkerCmd::ProcessPsbt { psbt, sign, finalize } => {
                        match client.call_wallet(
                            "walletprocesspsbt",
                            json!([psbt, sign, "ALL", true, finalize]),
                        ) {
                            Ok(v) => {
                                let out_psbt = v.get("psbt").and_then(|s| s.as_str()).unwrap_or_default().to_string();
                                let complete = v.get("complete").and_then(|b| b.as_bool()).unwrap_or(false);
                                let hex = v.get("hex").and_then(|s| s.as_str()).map(|s| s.to_string());
                                let note = if complete {
                                    "PSBT signed & finalized - ready to dry-run or broadcast".to_string()
                                } else if sign {
                                    "PSBT partially signed (additional signer or finalization needed)".to_string()
                                } else {
                                    "PSBT updated with wallet descriptor & UTXO metadata (ready for air-gapped signing)".to_string()
                                };
                                send(WorkerEvent::PsbtProcessed {
                                    psbt: out_psbt,
                                    complete,
                                    hex,
                                    note,
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("walletprocesspsbt failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::DecodeAndAnalyzePsbt { psbt } => {
                        let dec = client.call("decodepsbt", json!([psbt]));
                        let ana = client.call("analyzepsbt", json!([psbt]));
                        match (dec, ana) {
                            (Ok(d), Ok(a)) => {
                                let next = a.get("next").and_then(|s| s.as_str()).unwrap_or("unknown");
                                let fee_sats = d.get("fee").and_then(json_btc_to_sats);
                                let nin = d.pointer("/tx/vin").and_then(|v| v.as_array()).map(|v| v.len()).unwrap_or(0);
                                let nout = d.pointer("/tx/vout").and_then(|v| v.as_array()).map(|v| v.len()).unwrap_or(0);
                                let vsize = a.get("estimated_vsize").and_then(|v| v.as_i64());
                                let summary = format!(
                                    "Next role: {} | {} input(s), {} output(s){}{}",
                                    next,
                                    nin,
                                    nout,
                                    fee_sats
                                        .map(|s| format!(" | Fee: {} sats", s))
                                        .unwrap_or_default(),
                                    vsize.map(|s| format!(" | Est. {} vB", s)).unwrap_or_default()
                                );
                                let raw_json = serde_json::to_string_pretty(&json!({
                                    "analyze": a,
                                    "decode": d
                                }))
                                .unwrap_or_default();
                                send(WorkerEvent::PsbtDecoded { summary, raw_json });
                            }
                            (Err(e), _) | (_, Err(e)) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("PSBT inspect failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::CombinePsbts { psbts } => {
                        match client.call("combinepsbt", json!([psbts])) {
                            Ok(v) => {
                                let out = v.as_str().unwrap_or_default().to_string();
                                send(WorkerEvent::PsbtProcessed {
                                    psbt: out,
                                    complete: false,
                                    hex: None,
                                    note: "Combined PSBTs cleanly".to_string(),
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("combinepsbt failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::FinalizePsbt { psbt } => {
                        match client.call("finalizepsbt", json!([psbt])) {
                            Ok(v) => {
                                let complete = v.get("complete").and_then(|b| b.as_bool()).unwrap_or(false);
                                let hex = v.get("hex").and_then(|s| s.as_str()).map(|s| s.to_string());
                                let out_psbt = v
                                    .get("psbt")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or(&psbt)
                                    .to_string();
                                let note = if complete {
                                    "PSBT finalized - extracted raw transaction hex".to_string()
                                } else {
                                    "PSBT is not yet complete (missing signatures)".to_string()
                                };
                                send(WorkerEvent::PsbtProcessed {
                                    psbt: out_psbt,
                                    complete,
                                    hex,
                                    note,
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("finalizepsbt failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::TestMempoolAccept { raw_hex } => {
                        match client.call("testmempoolaccept", json!([[raw_hex]])) {
                            Ok(v) => {
                                let first = v.as_array().and_then(|a| a.first());
                                let allowed = first
                                    .and_then(|f| f.get("allowed"))
                                    .and_then(|b| b.as_bool())
                                    .unwrap_or(false);
                                let reason = first
                                    .and_then(|f| f.get("reject-reason"))
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("allowed");
                                send(WorkerEvent::Toast {
                                    ok: allowed,
                                    message: if allowed {
                                        "Dry-run PASS: transaction accepted by mempool policy & consensus".to_string()
                                    } else {
                                        format!("Dry-run REJECTED: {}", reason)
                                    },
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("testmempoolaccept failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::BroadcastRawTx { raw_hex } => {
                        match client.call("sendrawtransaction", json!([raw_hex])) {
                            Ok(v) => {
                                let txid = v.as_str().unwrap_or_default().to_string();
                                send(WorkerEvent::BroadcastResult(Ok(txid)));
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::BroadcastResult(Err(e.to_string()))),
                        }
                    }
                    WorkerCmd::ToggleLockUtxo { txid, vout, unlock } => {
                        match client.call_wallet("lockunspent", json!([unlock, [{"txid": txid, "vout": vout}]])) {
                            Ok(_) => {
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: if unlock {
                                        "UTXO unlocked (spendable)".to_string()
                                    } else {
                                        "UTXO frozen (excluded from coin selection)".to_string()
                                    },
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("lockunspent failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::ConfirmBumpFee { txid } => {
                        match client.call_wallet("bumpfee", json!([txid])) {
                            Ok(v) => {
                                let new_txid = v.get("txid").and_then(|s| s.as_str()).unwrap_or("ok");
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("RBF replacement broadcast: {}", new_txid),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("bumpfee failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::CreateWallet {
                        name,
                        disable_private_keys,
                    } => {
                        match client.call("createwallet", json!([name, disable_private_keys])) {
                            Ok(_) => {
                                client.set_wallet_name(name.clone());
                                if let Ok(mut g) = shared_cfg.lock() {
                                    g.wallet_name = name.clone();
                                }
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!(
                                        "Created {} wallet '{}'",
                                        if disable_private_keys { "watch-only" } else { "hot HD" },
                                        name
                                    ),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("createwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::LoadWallet { name } => {
                        match client.call("loadwallet", json!([name])) {
                            Ok(_) => {
                                client.set_wallet_name(name.clone());
                                if let Ok(mut g) = shared_cfg.lock() {
                                    g.wallet_name = name.clone();
                                }
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("Loaded wallet '{}'", name),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("loadwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::UnloadWallet => match client.call_wallet("unloadwallet", json!([])) {
                        Ok(_) => {
                            client.set_wallet_name(String::new());
                            if let Ok(mut g) = shared_cfg.lock() {
                                g.wallet_name.clear();
                            }
                            send(WorkerEvent::Toast {
                                ok: true,
                                message: "Wallet unloaded".to_string(),
                            });
                            let (ns, mut ws) = fetch_all(&mut client);
                            ws.signers = cached_signers.clone();
                            ws.signer_error = cached_signer_err.clone();
                            send(WorkerEvent::Snapshot(ns, ws));
                        }
                        Err(e) => send(WorkerEvent::Toast {
                            ok: false,
                            message: format!("unloadwallet failed: {}", e),
                        }),
                    },
                    WorkerCmd::ImportDescriptors { descriptors, range } => {
                        let reqs: Vec<Value> = descriptors
                            .into_iter()
                            .filter(|d| !d.trim().is_empty())
                            .map(|d| json!({"desc": d.trim(), "range": range, "timestamp": "now"}))
                            .collect();
                        match client.call_wallet("importdescriptors", json!([reqs])) {
                            Ok(v) => {
                                let ok_n = v
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter(|e| e.get("success").and_then(|b| b.as_bool()).unwrap_or(false))
                                            .count()
                                    })
                                    .unwrap_or(0);
                                send(WorkerEvent::Toast {
                                    ok: ok_n > 0,
                                    message: format!(
                                        "Imported {} descriptor(s). Run Rescan Blockchain to discover past UTXOs.",
                                        ok_n
                                    ),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("importdescriptors failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::RescanBlockchain { start_height } => {
                        send(WorkerEvent::RescanStarted { start_height });
                        match client.call_with_timeout("rescanblockchain", json!([start_height]), 3600) {
                            Ok(v) => {
                                let stop = v.get("stop_height").and_then(|n| n.as_i64()).unwrap_or(0);
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                let utxo_cnt = ws.utxos.len();
                                verified_bmc = ns.connected;
                                chain_mismatch = ns.chain_mismatch;
                                send(WorkerEvent::Snapshot(ns, ws));
                                send(WorkerEvent::RescanFinished {
                                    ok: true,
                                    message: format!(
                                        "Rescan finished (blocks {}..{}) - {} UTXO(s) found.",
                                        start_height, stop, utxo_cnt
                                    ),
                                });
                            }
                            Err(e) => send(WorkerEvent::RescanFinished {
                                ok: false,
                                message: format!("rescanblockchain failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::EncryptWallet { mut passphrase } => {
                        let res = client.call_wallet("encryptwallet", json!([passphrase.as_str()]));
                        zeroize_string(&mut passphrase);
                        match res {
                            Ok(_) => {
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: "Wallet encrypted with Argon2id + ChaCha20-Poly1305 (now locked)".to_string(),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("encryptwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::UnlockWallet {
                        mut passphrase,
                        timeout_secs,
                    } => {
                        let clamped = timeout_secs.clamp(1, 3600);
                        let res = client.call_wallet(
                            "walletpassphrase",
                            json!([passphrase.as_str(), clamped]),
                        );
                        zeroize_string(&mut passphrase);
                        match res {
                            Ok(_) => {
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("Wallet unlocked for {} seconds", clamped),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("walletpassphrase failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::LockWallet => match client.call_wallet("walletlock", json!([])) {
                        Ok(_) => {
                            send(WorkerEvent::Toast {
                                ok: true,
                                message: "Wallet locked".to_string(),
                            });
                            let (ns, mut ws) = fetch_all(&mut client);
                            ws.signers = cached_signers.clone();
                            ws.signer_error = cached_signer_err.clone();
                            send(WorkerEvent::Snapshot(ns, ws));
                        }
                        Err(e) => send(WorkerEvent::Toast {
                            ok: false,
                            message: format!("walletlock failed: {}", e),
                        }),
                    },
                    WorkerCmd::BackupWallet { destination } => {
                        match client.call_wallet("backupwallet", json!([destination])) {
                            Ok(_) => send(WorkerEvent::Toast {
                                ok: true,
                                message: format!("Wallet backup written to {}", destination),
                            }),
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("backupwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::RestoreWallet { name, backup_file } => {
                        match client.call("restorewallet", json!([name, backup_file])) {
                            Ok(_) => {
                                client.set_wallet_name(name.clone());
                                if let Ok(mut g) = shared_cfg.lock() {
                                    g.wallet_name = name.clone();
                                }
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("Restored wallet '{}' from backup", name),
                                });
                                let (ns, mut ws) = fetch_all(&mut client);
                                ws.signers = cached_signers.clone();
                                ws.signer_error = cached_signer_err.clone();
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("restorewallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::EnumerateSigners => match client.call("enumeratesigners", json!([])) {
                        Ok(v) => {
                            let signers = parse_signers(&v);
                            cached_signers = signers.clone();
                            cached_signer_err = None;
                            send(WorkerEvent::SignersListed(Ok(signers)));
                        }
                        Err(e) => {
                            cached_signer_err = Some(e.message.clone());
                            send(WorkerEvent::SignersListed(Err(e.to_string())));
                        }
                    },
                }
            }
        });

        Self {
            tx: cmd_tx,
            urgent_tx,
            refresh_pending,
            rx: ev_rx,
        }
    }
}

fn create_funded_psbt_rpc(
    client: &RpcClient,
    recipient: &str,
    amount_sats: u64,
    fee_rate_sat_vb: f64,
    selected_inputs: Vec<(String, u32)>,
    psbt_version: i64,
) -> Result<(String, u64, i64), String> {
    let inputs: Vec<Value> = selected_inputs
        .into_iter()
        .map(|(txid, vout)| json!({"txid": txid, "vout": vout}))
        .collect();
    let mut out_map = serde_json::Map::new();
    out_map.insert(recipient.to_string(), sats_to_json_btc(amount_sats));
    let outputs = Value::Array(vec![Value::Object(out_map)]);
    let mut opts = serde_json::Map::new();
    opts.insert("psbt_version".to_string(), json!(psbt_version));
    if fee_rate_sat_vb.is_finite() && fee_rate_sat_vb > 0.0 {
        opts.insert("fee_rate".to_string(), json!(fee_rate_sat_vb));
    }
    let v = client
        .call_wallet(
            "walletcreatefundedpsbt",
            json!([inputs, outputs, 0, Value::Object(opts)]),
        )
        .map_err(|e| format!("Create PSBT failed: {}", e))?;
    let psbt = v
        .get("psbt")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    let fee_sats = v
        .get("fee")
        .and_then(json_btc_to_sats)
        .unwrap_or(0)
        .max(0) as u64;
    let changepos = v.get("changepos").and_then(|n| n.as_i64()).unwrap_or(-1);
    let updated_psbt = client
        .call_wallet("walletprocesspsbt", json!([psbt, false]))
        .ok()
        .and_then(|u| u.get("psbt").and_then(|s| s.as_str()).map(|s| s.to_string()))
        .unwrap_or(psbt);
    Ok((updated_psbt, fee_sats, changepos))
}

fn parse_signers(v: &Value) -> Vec<SignerItem> {
    v.get("signers")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .map(|s| SignerItem {
                    fingerprint: s.get("fingerprint").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    name: s.get("name").and_then(|x| x.as_str()).unwrap_or("Hardware Signer").to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn estimate_sat_vb(client: &RpcClient, blocks: i64) -> Option<f64> {
    let v = client.call("estimatesmartfee", json!([blocks])).ok()?;
    let btc_kvb = v.get("feerate").and_then(|f| f.as_f64())?;
    if !btc_kvb.is_finite() || btc_kvb <= 0.0 {
        return None;
    }
    Some((btc_kvb * 100_000.0).max(1.0))
}

/// Strictly verify the RPC endpoint is a Bitcoin Machine Code (`bmcbitcoind`) node
/// and never Bitcoin Core or another daemon.
pub fn is_bmc_node(subversion: &str, net_info: &Value) -> bool {
    subversion.contains("BitcoinMachineCode") || net_info.get("bmc_build_commit").is_some()
}

fn fetch_all(client: &mut RpcClient) -> (NodeSnapshot, WalletSnapshot) {
    let mut ns = NodeSnapshot::default();
    let mut ws = WalletSnapshot::default();

    // 1. Verify node identity FIRST - refuse non-BMC nodes (e.g. Bitcoin Core) before any wallet/chain calls.
    match client.call("getnetworkinfo", json!([])) {
        Ok(ni) => {
            let subver = ni.get("subversion").and_then(|s| s.as_str()).unwrap_or("").to_string();
            if !is_bmc_node(&subver, &ni) {
                ns.connected = false;
                ns.subversion = subver.clone();
                ns.chain = Chain::as_str(&client.config().chain).to_string();
                let reported = if subver.is_empty() { "<unknown>" } else { &subver };
                ns.error = Some(format!(
                    "Connection refused: endpoint reported '{}' instead of Bitcoin Machine Code (bmcbitcoind). bmc-gui only connects to bmcbitcoind nodes - never Bitcoin Core. Update Host/Port/Datadir in Node & Connection.",
                    reported
                ));
                return (ns, ws);
            }
            ns.subversion = subver;
            ns.connections = ni.get("connections").and_then(|n| n.as_i64()).unwrap_or(0);
            ns.connections_in = ni.get("connections_in").and_then(|n| n.as_i64()).unwrap_or(0);
            ns.connections_out = ni.get("connections_out").and_then(|n| n.as_i64()).unwrap_or(0);
        }
        Err(e) => {
            ns.connected = false;
            ns.error = Some(e.to_string());
            ns.chain = Chain::as_str(&client.config().chain).to_string();
            return (ns, ws);
        }
    }

    match client.call("getblockchaininfo", json!([])) {
        Ok(bci) => {
            ns.connected = true;
            ns.chain = bci.get("chain").and_then(|s| s.as_str()).unwrap_or("main").to_string();
            ns.chain_mismatch = Chain::from_chain_name(&ns.chain) != client.config().chain;
            ns.blocks = bci.get("blocks").and_then(|n| n.as_i64()).unwrap_or(0);
            ns.headers = bci.get("headers").and_then(|n| n.as_i64()).unwrap_or(0);
            ns.progress = bci.get("verificationprogress").and_then(|f| f.as_f64()).unwrap_or(0.0);
            ns.ibd = bci.get("initialblockdownload").and_then(|b| b.as_bool()).unwrap_or(false);
            ns.pruned = bci.get("pruned").and_then(|b| b.as_bool()).unwrap_or(false);
            ns.best_block_hash = bci.get("bestblockhash").and_then(|s| s.as_str()).unwrap_or("").to_string();
        }
        Err(e) => {
            ns.connected = false;
            ns.error = Some(e.to_string());
            ns.chain = Chain::as_str(&client.config().chain).to_string();
            return (ns, ws);
        }
    }

    if let Ok(mi) = client.call("getmempoolinfo", json!([])) {
        ns.mempool_txs = mi.get("size").and_then(|n| n.as_i64()).unwrap_or(0);
        ns.mempool_vbytes = mi.get("bytes").and_then(|n| n.as_i64()).unwrap_or(0);
        ns.mempool_min_fee = mi.get("mempoolminfee").and_then(|f| f.as_f64()).unwrap_or(0.0);
    }

    ns.fee_fast_sat_vb = estimate_sat_vb(client, 1);
    ns.fee_normal_sat_vb = estimate_sat_vb(client, 6);
    ns.fee_econ_sat_vb = estimate_sat_vb(client, 144);

    if let Ok(peers) = client.call("getpeerinfo", json!([])) {
        if let Some(arr) = peers.as_array() {
            ns.peers = arr
                .iter()
                .map(|p| PeerItem {
                    id: p.get("id").and_then(|n| n.as_i64()).unwrap_or(0),
                    addr: p.get("addr").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    subver: p.get("subver").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    inbound: p.get("inbound").and_then(|b| b.as_bool()).unwrap_or(false),
                    v2: p.get("transport_protocol_type").and_then(|s| s.as_str()) == Some("v2"),
                    height: p.get("synced_blocks").and_then(|n| n.as_i64()).unwrap_or(-1),
                    ping_ms: p.get("pingtime").and_then(|f| f.as_f64()).map(|s| s * 1000.0),
                })
                .collect();
        }
    }

    if let Ok(ix) = client.call("getindexinfo", json!([])) {
        if let Some(obj) = ix.as_object() {
            for (k, v) in obj {
                let synced = v.get("synced").and_then(|b| b.as_bool()).unwrap_or(false);
                let h = v.get("best_block_height").and_then(|n| n.as_i64()).unwrap_or(0);
                ns.indexes.push((k.clone(), synced, h));
            }
            ns.indexes.sort_by(|a, b| a.0.cmp(&b.0));
        }
    }

    // Wallet directory inventory
    if let Ok(wd) = client.call("listwalletdir", json!([])) {
        if let Some(arr) = wd.get("wallets").and_then(|w| w.as_array()) {
            ws.available_wallets = arr
                .iter()
                .filter_map(|e| e.get("name").and_then(|s| s.as_str()).map(|s| s.to_string()))
                .collect();
        }
    }

    if let Ok(lw) = client.call("listwallets", json!([])) {
        if let Some(arr) = lw.as_array() {
            let cur = client.config().wallet_name.as_str();
            let chosen = arr
                .iter()
                .filter_map(|s| s.as_str())
                .find(|w| !cur.is_empty() && *w == cur)
                .or_else(|| arr.first().and_then(|s| s.as_str()));
            if let Some(name) = chosen.map(|s| s.to_string()) {
                ws.loaded = true;
                ws.name = name.clone();
                client.set_wallet_name(name);
            }
        }
    }

    if let Ok(wi) = client.call_wallet("getwalletinfo", json!([])) {
        if !ws.loaded {
            if let Some(n) = wi.get("walletname").and_then(|s| s.as_str()) {
                if !n.is_empty() {
                    ws.loaded = true;
                    ws.name = n.to_string();
                }
            }
        }
        ws.watch_only = !wi.get("private_keys_enabled").and_then(|b| b.as_bool()).unwrap_or(true);
        ws.tx_count = wi.get("txcount").and_then(|n| n.as_i64()).unwrap_or(0);
        if let Some(uu) = wi.get("unlocked_until").and_then(|n| n.as_i64()) {
            ws.encrypted = true;
            ws.unlocked_until = uu;
        }
    }

    if ws.loaded {
        if let Ok(gb) = client.call_wallet("getbalances", json!([])) {
            if let Some(mine) = gb.get("mine") {
                ws.trusted_sats = mine.get("trusted").and_then(json_btc_to_sats).unwrap_or(0);
                ws.pending_sats = mine
                    .get("untrusted_pending")
                    .and_then(json_btc_to_sats)
                    .unwrap_or(0);
                ws.immature_sats = mine.get("immature").and_then(json_btc_to_sats).unwrap_or(0);
            }
        }

        let mut locked_set: HashSet<(String, u32)> = HashSet::new();
        if let Ok(lu) = client.call_wallet("listlockunspent", json!([])) {
            if let Some(arr) = lu.as_array() {
                for e in arr {
                    let txid = e.get("txid").and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let vout = e.get("vout").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                    locked_set.insert((txid, vout));
                }
            }
        }

        match client.call_wallet("listunspent", json!([])) {
            Ok(utxos) => {
                ws.needs_rescan = false;
                if let Some(arr) = utxos.as_array() {
                    ws.utxos = arr
                        .iter()
                        .map(|u| {
                            let txid = u.get("txid").and_then(|s| s.as_str()).unwrap_or("").to_string();
                            let vout = u.get("vout").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                            let locked = locked_set.contains(&(txid.clone(), vout));
                            UtxoItem {
                                txid,
                                vout,
                                address: u.get("address").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                                label: u.get("label").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                                amount_sats: u
                                    .get("amount")
                                    .and_then(json_btc_to_sats)
                                    .unwrap_or(0)
                                    .max(0) as u64,
                                confirmations: u.get("confirmations").and_then(|n| n.as_i64()).unwrap_or(0),
                                spendable: u.get("spendable").and_then(|b| b.as_bool()).unwrap_or(true),
                                locked,
                            }
                        })
                        .collect();
                }
            }
            Err(e) => {
                if e.message.contains("rescanblockchain") {
                    ws.needs_rescan = true;
                }
            }
        }

        if let Ok(txs) = client.call_wallet("listtransactions", json!(["*", 50])) {
            if let Some(arr) = txs.as_array() {
                ws.txs = arr
                    .iter()
                    .rev()
                    .map(|t| TxItem {
                        txid: t.get("txid").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        category: t.get("category").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        address: t.get("address").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        amount_sats: t.get("amount").and_then(json_btc_to_sats).unwrap_or(0),
                        fee_sats: t.get("fee").and_then(json_btc_to_sats),
                        confirmations: t.get("confirmations").and_then(|n| n.as_i64()).unwrap_or(0),
                        time: t.get("time").and_then(|n| n.as_i64()).unwrap_or(0),
                    })
                    .collect();
            }
        }

        if let Ok(ld) = client.call_wallet("listdescriptors", json!([])) {
            if let Some(arr) = ld.get("descriptors").and_then(|d| d.as_array()) {
                ws.descriptors = arr
                    .iter()
                    .filter_map(|d| d.get("desc").and_then(|s| s.as_str()).map(|s| s.to_string()))
                    .collect();
            }
        }
    }

    // NOTE: `enumeratesigners` is deliberately NOT called inside the 5s polling loop
    // (avoids spawning HWI Python/USB enumeration every 5 seconds). It is triggered
    // explicitly via WorkerCmd::EnumerateSigners on button click or PSBT tab entry.

    (ns, ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmc_node_filter_rejects_bitcoin_core() {
        assert!(is_bmc_node(
            "/Satoshi:32.1.0(BitcoinMachineCode:0.2.1)/",
            &json!({"bmc_build_commit": "b923b7fa"})
        ));
        assert!(is_bmc_node(
            "/Satoshi:31.1.0(BitcoinMachineCode:0.0.1)/",
            &json!({})
        ));
        assert!(is_bmc_node("", &json!({"bmc_build_commit": "ce4198f4"})));

        assert!(!is_bmc_node("/Satoshi:32.1.0/", &json!({})));
        assert!(!is_bmc_node("/Satoshi:31.1.0/", &json!({})));
        assert!(!is_bmc_node("/Satoshi:28.1.0/", &json!({})));
        assert!(!is_bmc_node("/Satoshi:27.1.0/Knots:20240801/", &json!({})));
        assert!(!is_bmc_node("", &json!({})));
    }
}
