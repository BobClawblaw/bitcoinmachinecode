//! Background RPC worker thread and application state snapshots.

use crate::rpc::{Chain, RpcClient, RpcConfig};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

#[derive(Clone, Debug, Default)]
pub struct NodeSnapshot {
    pub connected: bool,
    pub error: Option<String>,
    pub chain: String,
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
    pub amount_btc: f64,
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
    pub amount_btc: f64,
    pub fee_btc: Option<f64>,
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
    pub trusted_btc: f64,
    pub pending_btc: f64,
    pub immature_btc: f64,
    pub tx_count: i64,
    pub available_wallets: Vec<String>,
    pub descriptors: Vec<String>,
    pub utxos: Vec<UtxoItem>,
    pub txs: Vec<TxItem>,
    pub signers: Vec<SignerItem>,
    pub signer_error: Option<String>,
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
        amount_btc: f64,
        fee_rate_sat_vb: f64,
        selected_inputs: Vec<(String, u32)>,
        psbt_version: i64,
    },
    HotSend {
        recipient: String,
        amount_btc: f64,
        comment: String,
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
    BumpFee {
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
        fee_btc: f64,
        changepos: i64,
    },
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
    pub tx: Sender<WorkerCmd>,
    pub rx: Receiver<WorkerEvent>,
}

impl RpcBridge {
    pub fn spawn(initial_cfg: RpcConfig, repaint: Box<dyn Fn() + Send + 'static>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let (ev_tx, ev_rx) = mpsc::channel::<WorkerEvent>();

        thread::spawn(move || {
            let mut client = RpcClient::new(initial_cfg);
            let mut verified_bmc = false;
            let send = |ev: WorkerEvent| {
                let _ = ev_tx.send(ev);
                repaint();
            };

            while let Ok(cmd) = cmd_rx.recv() {
                if !matches!(cmd, WorkerCmd::UpdateConfig(_) | WorkerCmd::RefreshAll) && !verified_bmc {
                    send(WorkerEvent::Toast {
                        ok: false,
                        message: "Blocked: bmc-gui only talks to verified Bitcoin Machine Code (bmcbitcoind) nodes."
                            .to_string(),
                    });
                    continue;
                }
                match cmd {
                    WorkerCmd::UpdateConfig(cfg) => {
                        client = RpcClient::new(cfg);
                        let (ns, ws) = fetch_all(&client);
                        verified_bmc = ns.connected;
                        send(WorkerEvent::Snapshot(ns, ws));
                    }
                    WorkerCmd::RefreshAll => {
                        let (ns, ws) = fetch_all(&client);
                        verified_bmc = ns.connected;
                        send(WorkerEvent::Snapshot(ns, ws));
                    }
                    WorkerCmd::GenerateAddress { label, addr_type } => {
                        let params = if addr_type.is_empty() {
                            json!([label])
                        } else {
                            json!([label, addr_type])
                        };
                        match client.call("getnewaddress", params) {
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
                                    "Invalid Bitcoin address".to_string()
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
                        match client.call("walletdisplayaddress", json!([address])) {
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
                        amount_btc,
                        fee_rate_sat_vb,
                        selected_inputs,
                        psbt_version,
                    } => {
                        let inputs: Vec<Value> = selected_inputs
                            .into_iter()
                            .map(|(txid, vout)| json!({"txid": txid, "vout": vout}))
                            .collect();
                        let outputs = json!([{ recipient: amount_btc }]);
                        let mut opts = serde_json::Map::new();
                        opts.insert("psbt_version".to_string(), json!(psbt_version));
                        if fee_rate_sat_vb > 0.0 {
                            opts.insert("fee_rate".to_string(), json!(fee_rate_sat_vb));
                        }
                        match client.call(
                            "walletcreatefundedpsbt",
                            json!([inputs, outputs, 0, Value::Object(opts)]),
                        ) {
                            Ok(v) => {
                                let psbt = v.get("psbt").and_then(|s| s.as_str()).unwrap_or_default().to_string();
                                let fee_btc = v.get("fee").and_then(|f| f.as_f64()).unwrap_or(0.0);
                                let changepos = v.get("changepos").and_then(|n| n.as_i64()).unwrap_or(-1);
                                // Automatically run descriptor updater (sign=false) so hardware signers have UTXO & origin metadata.
                                let updated_psbt = client
                                    .call("walletprocesspsbt", json!([psbt, false]))
                                    .ok()
                                    .and_then(|u| u.get("psbt").and_then(|s| s.as_str()).map(|s| s.to_string()))
                                    .unwrap_or(psbt);
                                send(WorkerEvent::PsbtCreated {
                                    psbt: updated_psbt,
                                    fee_btc,
                                    changepos,
                                });
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("Create PSBT failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::HotSend {
                        recipient,
                        amount_btc,
                        comment,
                    } => {
                        match client.call("sendtoaddress", json!([recipient, amount_btc, comment])) {
                            Ok(v) => {
                                let txid = v.as_str().unwrap_or_default().to_string();
                                send(WorkerEvent::BroadcastResult(Ok(txid)));
                                let (ns, ws) = fetch_all(&client);
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::BroadcastResult(Err(e.to_string()))),
                        }
                    }
                    WorkerCmd::ProcessPsbt { psbt, sign, finalize } => {
                        match client.call(
                            "walletprocesspsbt",
                            json!([psbt, sign, "ALL", true, finalize]),
                        ) {
                            Ok(v) => {
                                let out_psbt = v.get("psbt").and_then(|s| s.as_str()).unwrap_or_default().to_string();
                                let complete = v.get("complete").and_then(|b| b.as_bool()).unwrap_or(false);
                                let hex = v.get("hex").and_then(|s| s.as_str()).map(|s| s.to_string());
                                let note = if complete {
                                    "PSBT signed & finalized — ready to dry-run or broadcast".to_string()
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
                                let fee = d.get("fee").and_then(|f| f.as_f64());
                                let nin = d.pointer("/tx/vin").and_then(|v| v.as_array()).map(|v| v.len()).unwrap_or(0);
                                let nout = d.pointer("/tx/vout").and_then(|v| v.as_array()).map(|v| v.len()).unwrap_or(0);
                                let vsize = a.get("estimated_vsize").and_then(|v| v.as_i64());
                                let summary = format!(
                                    "Next role: {} | {} input(s), {} output(s){}{}",
                                    next,
                                    nin,
                                    nout,
                                    fee.map(|f| format!(" | Fee: {:.8} BTC", f)).unwrap_or_default(),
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
                                    "PSBT finalized — extracted raw transaction hex".to_string()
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
                                let (ns, ws) = fetch_all(&client);
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::BroadcastResult(Err(e.to_string()))),
                        }
                    }
                    WorkerCmd::ToggleLockUtxo { txid, vout, unlock } => {
                        match client.call("lockunspent", json!([unlock, [{"txid": txid, "vout": vout}]])) {
                            Ok(_) => {
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: if unlock {
                                        "UTXO unlocked (spendable)".to_string()
                                    } else {
                                        "UTXO frozen (excluded from coin selection)".to_string()
                                    },
                                });
                                let (ns, ws) = fetch_all(&client);
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("lockunspent failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::BumpFee { txid } => {
                        match client.call("bumpfee", json!([txid])) {
                            Ok(v) => {
                                let new_txid = v.get("txid").and_then(|s| s.as_str()).unwrap_or("ok");
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("RBF replacement broadcast: {}", new_txid),
                                });
                                let (ns, ws) = fetch_all(&client);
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
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!(
                                        "Created {} wallet '{}'",
                                        if disable_private_keys { "watch-only" } else { "hot HD" },
                                        name
                                    ),
                                });
                                let (ns, ws) = fetch_all(&client);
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
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: format!("Loaded wallet '{}'", name),
                                });
                                let (ns, ws) = fetch_all(&client);
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("loadwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::UnloadWallet => match client.call("unloadwallet", json!([])) {
                        Ok(_) => {
                            send(WorkerEvent::Toast {
                                ok: true,
                                message: "Wallet unloaded".to_string(),
                            });
                            let (ns, ws) = fetch_all(&client);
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
                        match client.call("importdescriptors", json!([reqs])) {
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
                                let (ns, ws) = fetch_all(&client);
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
                                let (ns, ws) = fetch_all(&client);
                                let utxo_cnt = ws.utxos.len();
                                verified_bmc = ns.connected;
                                send(WorkerEvent::Snapshot(ns, ws));
                                send(WorkerEvent::RescanFinished {
                                    ok: true,
                                    message: format!(
                                        "Rescan finished (blocks {}..{}) — {} UTXO(s) found.",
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
                    WorkerCmd::EncryptWallet { passphrase } => {
                        match client.call("encryptwallet", json!([passphrase])) {
                            Ok(_) => {
                                send(WorkerEvent::Toast {
                                    ok: true,
                                    message: "Wallet encrypted with passphrase (now locked)".to_string(),
                                });
                                let (ns, ws) = fetch_all(&client);
                                send(WorkerEvent::Snapshot(ns, ws));
                            }
                            Err(e) => send(WorkerEvent::Toast {
                                ok: false,
                                message: format!("encryptwallet failed: {}", e),
                            }),
                        }
                    }
                    WorkerCmd::UnlockWallet {
                        passphrase,
                        timeout_secs,
                    } => match client.call("walletpassphrase", json!([passphrase, timeout_secs])) {
                        Ok(_) => {
                            send(WorkerEvent::Toast {
                                ok: true,
                                message: format!("Wallet unlocked for {} seconds", timeout_secs),
                            });
                            let (ns, ws) = fetch_all(&client);
                            send(WorkerEvent::Snapshot(ns, ws));
                        }
                        Err(e) => send(WorkerEvent::Toast {
                            ok: false,
                            message: format!("walletpassphrase failed: {}", e),
                        }),
                    },
                    WorkerCmd::LockWallet => match client.call("walletlock", json!([])) {
                        Ok(_) => {
                            send(WorkerEvent::Toast {
                                ok: true,
                                message: "Wallet locked".to_string(),
                            });
                            let (ns, ws) = fetch_all(&client);
                            send(WorkerEvent::Snapshot(ns, ws));
                        }
                        Err(e) => send(WorkerEvent::Toast {
                            ok: false,
                            message: format!("walletlock failed: {}", e),
                        }),
                    },
                    WorkerCmd::BackupWallet { destination } => {
                        match client.call("backupwallet", json!([destination])) {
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
                    WorkerCmd::EnumerateSigners => match client.call("enumeratesigners", json!([])) {
                        Ok(v) => {
                            let signers = parse_signers(&v);
                            send(WorkerEvent::SignersListed(Ok(signers)));
                        }
                        Err(e) => send(WorkerEvent::SignersListed(Err(e.to_string()))),
                    },
                }
            }
        });

        Self { tx: cmd_tx, rx: ev_rx }
    }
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
    Some((btc_kvb * 100_000.0).max(1.0))
}

/// Strictly verify the RPC endpoint is a Bitcoin Machine Code (`bmcbitcoind`) node
/// and never Bitcoin Core or another daemon.
pub fn is_bmc_node(subversion: &str, net_info: &Value) -> bool {
    subversion.contains("BitcoinMachineCode") || net_info.get("bmc_build_commit").is_some()
}

fn fetch_all(client: &RpcClient) -> (NodeSnapshot, WalletSnapshot) {
    let mut ns = NodeSnapshot::default();
    let mut ws = WalletSnapshot::default();

    // 1. Verify node identity FIRST — refuse non-BMC nodes (e.g. Bitcoin Core) before any wallet/chain calls.
    match client.call("getnetworkinfo", json!([])) {
        Ok(ni) => {
            let subver = ni.get("subversion").and_then(|s| s.as_str()).unwrap_or("").to_string();
            if !is_bmc_node(&subver, &ni) {
                ns.connected = false;
                ns.subversion = subver.clone();
                ns.chain = Chain::as_str(&client.config().chain).to_string();
                let reported = if subver.is_empty() { "<unknown>" } else { &subver };
                ns.error = Some(format!(
                    "Connection refused: endpoint reported '{}' instead of Bitcoin Machine Code (bmcbitcoind). bmc-gui only connects to bmcbitcoind nodes — never Bitcoin Core. Update Host/Port/Datadir in Node & Connection.",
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
        if let Some(name) = lw.as_array().and_then(|a| a.first()).and_then(|s| s.as_str()) {
            ws.loaded = true;
            ws.name = name.to_string();
        }
    }

    if let Ok(wi) = client.call("getwalletinfo", json!([])) {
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
        if let Ok(gb) = client.call("getbalances", json!([])) {
            if let Some(mine) = gb.get("mine") {
                ws.trusted_btc = mine.get("trusted").and_then(|f| f.as_f64()).unwrap_or(0.0);
                ws.pending_btc = mine.get("untrusted_pending").and_then(|f| f.as_f64()).unwrap_or(0.0);
                ws.immature_btc = mine.get("immature").and_then(|f| f.as_f64()).unwrap_or(0.0);
            }
        }

        let mut locked_set: HashSet<(String, u32)> = HashSet::new();
        if let Ok(lu) = client.call("listlockunspent", json!([])) {
            if let Some(arr) = lu.as_array() {
                for e in arr {
                    let txid = e.get("txid").and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let vout = e.get("vout").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                    locked_set.insert((txid, vout));
                }
            }
        }

        match client.call("listunspent", json!([])) {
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
                                amount_btc: u.get("amount").and_then(|f| f.as_f64()).unwrap_or(0.0),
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

        if let Ok(txs) = client.call("listtransactions", json!(["*", 50])) {
            if let Some(arr) = txs.as_array() {
                ws.txs = arr
                    .iter()
                    .rev()
                    .map(|t| TxItem {
                        txid: t.get("txid").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        category: t.get("category").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        address: t.get("address").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                        amount_btc: t.get("amount").and_then(|f| f.as_f64()).unwrap_or(0.0),
                        fee_btc: t.get("fee").and_then(|f| f.as_f64()),
                        confirmations: t.get("confirmations").and_then(|n| n.as_i64()).unwrap_or(0),
                        time: t.get("time").and_then(|n| n.as_i64()).unwrap_or(0),
                    })
                    .collect();
            }
        }

        if let Ok(ld) = client.call("listdescriptors", json!([])) {
            if let Some(arr) = ld.get("descriptors").and_then(|d| d.as_array()) {
                ws.descriptors = arr
                    .iter()
                    .filter_map(|d| d.get("desc").and_then(|s| s.as_str()).map(|s| s.to_string()))
                    .collect();
            }
        }
    }

    match client.call("enumeratesigners", json!([])) {
        Ok(v) => ws.signers = parse_signers(&v),
        Err(e) => ws.signer_error = Some(e.message),
    }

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
