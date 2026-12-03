//! Native `egui` desktop UI for Bitcoin Machine Code (`bmc-gui`).

use crate::qr::paint_qr;
use crate::rpc::{
    build_bip21_uri, chunk_address, decode_psbt_file_bytes, encode_psbt_file_bytes, format_sats,
    format_sats_as_btc, format_signed_sats_as_btc, is_loopback_host, parse_btc_to_sats,
    validate_address_for_chain, zeroize_string, Chain, RpcConfig,
};
use crate::state::{
    BumpFeePreview, HotSendPreview, NodeSnapshot, RpcBridge, WalletSnapshot, WorkerCmd, WorkerEvent,
};
use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use std::collections::HashSet;
use std::fs;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BTC_ORANGE: Color32 = Color32::from_rgb(242, 146, 32);
const GREEN: Color32 = Color32::from_rgb(74, 194, 107);
const RED: Color32 = Color32::from_rgb(235, 96, 90);
const AMBER: Color32 = Color32::from_rgb(222, 166, 62);
const BLUE: Color32 = Color32::from_rgb(104, 168, 240);
const PURPLE: Color32 = Color32::from_rgb(176, 142, 242);

fn bmc_dark_visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    let canvas = Color32::from_rgb(15, 19, 27);      // #0f131b calm deep slate
    let panel = Color32::from_rgb(19, 24, 34);       // #131822 sidebar/topbar
    let card_bg = Color32::from_rgb(23, 29, 42);     // #171d2a card fill
    let input_bg = Color32::from_rgb(16, 21, 31);    // #10151f soft dark input
    let btn_bg = Color32::from_rgb(30, 38, 54);      // #1e2636 calm slate button
    let btn_hover = Color32::from_rgb(40, 50, 70);   // #283246 hover
    let border = Color32::from_rgb(38, 48, 68);      // #263044 subtle hairline
    let border_hi = Color32::from_rgb(58, 72, 99);   // #3a4863 hover border
    let ink = Color32::from_rgb(226, 232, 242);      // #e2e8f2 soft crisp white
    let ink_muted = Color32::from_rgb(148, 163, 184);// #94a3b8 calm muted slate

    v.override_text_color = Some(ink);
    v.panel_fill = canvas;
    v.window_fill = card_bg;
    v.faint_bg_color = Color32::from_rgb(20, 25, 36);
    v.extreme_bg_color = input_bg;
    v.code_bg_color = input_bg;
    v.hyperlink_color = BLUE;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;

    v.selection.bg_fill = Color32::from_rgba_unmultiplied(242, 146, 32, 42);
    v.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(242, 146, 32, 160));

    v.widgets.noninteractive.bg_fill = panel;
    v.widgets.noninteractive.weak_bg_fill = card_bg;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, ink_muted);
    v.widgets.noninteractive.rounding = Rounding::same(6.0);

    v.widgets.inactive.bg_fill = btn_bg;
    v.widgets.inactive.weak_bg_fill = btn_bg;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, ink);
    v.widgets.inactive.rounding = Rounding::same(6.0);

    v.widgets.hovered.bg_fill = btn_hover;
    v.widgets.hovered.weak_bg_fill = btn_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, border_hi);
    v.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    v.widgets.hovered.rounding = Rounding::same(6.0);

    v.widgets.active.bg_fill = Color32::from_rgb(48, 60, 84);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(48, 60, 84);
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, BTC_ORANGE);
    v.widgets.active.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    v.widgets.active.rounding = Rounding::same(6.0);

    v.widgets.open.bg_fill = btn_hover;
    v.widgets.open.weak_bg_fill = btn_hover;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, border_hi);
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, ink);

    v.window_stroke = Stroke::new(1.0_f32, border);
    v.window_rounding = Rounding::same(10.0);
    v
}

fn bmc_light_visuals() -> egui::Visuals {
    let mut v = egui::Visuals::light();
    let canvas = Color32::from_rgb(246, 248, 251);   // #f6f8fb soft paper
    let card_bg = Color32::from_rgb(255, 255, 255);  // #ffffff clean card
    let input_bg = Color32::from_rgb(241, 245, 249); // #f1f5f9 soft input
    let btn_bg = Color32::from_rgb(238, 242, 247);
    let btn_hover = Color32::from_rgb(226, 232, 240);
    let border = Color32::from_rgb(218, 226, 236);
    let ink = Color32::from_rgb(22, 30, 46);
    let ink_muted = Color32::from_rgb(86, 101, 122);

    v.override_text_color = Some(ink);
    v.panel_fill = canvas;
    v.window_fill = card_bg;
    v.faint_bg_color = Color32::from_rgb(241, 245, 249);
    v.extreme_bg_color = input_bg;
    v.code_bg_color = input_bg;

    v.selection.bg_fill = Color32::from_rgba_unmultiplied(217, 119, 6, 28);
    v.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(217, 119, 6, 140));

    v.widgets.noninteractive.bg_fill = card_bg;
    v.widgets.noninteractive.weak_bg_fill = card_bg;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, ink_muted);
    v.widgets.noninteractive.rounding = Rounding::same(6.0);

    v.widgets.inactive.bg_fill = btn_bg;
    v.widgets.inactive.weak_bg_fill = btn_bg;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, ink);
    v.widgets.inactive.rounding = Rounding::same(6.0);

    v.widgets.hovered.bg_fill = btn_hover;
    v.widgets.hovered.weak_bg_fill = btn_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(180, 194, 212));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, ink);
    v.widgets.hovered.rounding = Rounding::same(6.0);

    v.window_stroke = Stroke::new(1.0_f32, border);
    v.window_rounding = Rounding::same(10.0);
    v
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Receive,
    Send,
    Psbt,
    History,
    Wallets,
    Node,
}

pub struct BmcApp {
    bridge: RpcBridge,
    cfg: RpcConfig,
    port_text: String,
    tab: Tab,
    dark_mode: bool,

    node: NodeSnapshot,
    wallet: WalletSnapshot,
    last_poll: Instant,
    poll_secs: u64,

    // Toast / status banner
    toast: Option<(bool, String, Instant)>,

    // Receive tab
    recv_label: String,
    recv_amount: String,
    recv_type: String,
    recv_address: String,
    recv_device_status: Option<(bool, String)>,

    // Send & Coin Control tab
    send_recipient: String,
    send_amount_btc: String,
    send_comment: String,
    send_fee_sat_vb: f64,
    fee_initialized_from_node: bool,
    send_psbt_version: i64,
    send_coin_control: bool,
    selected_utxos: HashSet<(String, u32)>,
    send_addr_check: Option<(String, bool, String)>,
    hot_send_preview: Option<HotSendPreview>,
    confirm_psbt_broadcast: bool,
    pending_bump_fee: Option<BumpFeePreview>,

    // Hardware & PSBT workbench
    psbt_text: String,
    psbt_combine_input: String,
    psbt_file_path: String,
    psbt_final_hex: String,
    psbt_complete: bool,
    psbt_decoded_summary: String,
    psbt_decoded_json: String,
    psbt_show_qr: bool,
    hwi_scanned_once: bool,
    last_broadcast_txid: Option<String>,

    // Wallets & Security tab
    new_wallet_name: String,
    new_wallet_watchonly: bool,
    hot_wallet_ack: bool,
    import_desc_text: String,
    import_range: i64,
    rescan_start_height: String,
    rescan_in_progress: Option<i64>,
    last_rescan_status: Option<(bool, String)>,
    passphrase_input: String,
    passphrase_confirm: String,
    unlock_timeout_secs: i64,
    backup_path: String,
    restore_wallet_name: String,
    restore_backup_path: String,
}

impl Drop for BmcApp {
    fn drop(&mut self) {
        zeroize_string(&mut self.passphrase_input);
        zeroize_string(&mut self.passphrase_confirm);
    }
}

impl BmcApp {
    pub fn new(cc: &eframe::CreationContext<'_>, cfg: RpcConfig) -> Self {
        let ctx = cc.egui_ctx.clone();
        let bridge = RpcBridge::spawn(
            cfg.clone(),
            Box::new(move || {
                ctx.request_repaint();
            }),
        );
        bridge.send(WorkerCmd::RefreshAll);

        let port_text = cfg.port.to_string();
        Self {
            bridge,
            cfg,
            port_text,
            tab: Tab::Overview,
            dark_mode: true,
            node: NodeSnapshot::default(),
            wallet: WalletSnapshot::default(),
            last_poll: Instant::now(),
            poll_secs: 5,
            toast: None,
            recv_label: String::new(),
            recv_amount: String::new(),
            recv_type: "bech32".to_string(),
            recv_address: String::new(),
            recv_device_status: None,
            send_recipient: String::new(),
            send_amount_btc: String::new(),
            send_comment: String::new(),
            send_fee_sat_vb: 5.0,
            fee_initialized_from_node: false,
            send_psbt_version: 0,
            send_coin_control: false,
            selected_utxos: HashSet::new(),
            send_addr_check: None,
            hot_send_preview: None,
            confirm_psbt_broadcast: false,
            pending_bump_fee: None,
            psbt_text: String::new(),
            psbt_combine_input: String::new(),
            psbt_file_path: "unsigned.psbt".to_string(),
            psbt_final_hex: String::new(),
            psbt_complete: false,
            psbt_decoded_summary: String::new(),
            psbt_decoded_json: String::new(),
            psbt_show_qr: false,
            hwi_scanned_once: false,
            last_broadcast_txid: None,
            new_wallet_name: "cold_vault".to_string(),
            new_wallet_watchonly: true,
            hot_wallet_ack: false,
            import_desc_text: String::new(),
            import_range: 1000,
            rescan_start_height: "0".to_string(),
            rescan_in_progress: None,
            last_rescan_status: None,
            passphrase_input: String::new(),
            passphrase_confirm: String::new(),
            unlock_timeout_secs: 300,
            backup_path: "bmcwallet.backup".to_string(),
            restore_wallet_name: "restored_wallet".to_string(),
            restore_backup_path: "bmcwallet.backup".to_string(),
        }
    }

    fn set_toast(&mut self, ok: bool, msg: impl Into<String>) {
        self.toast = Some((ok, msg.into(), Instant::now()));
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.bridge.rx.try_recv() {
            match ev {
                WorkerEvent::Snapshot(ns, ws) => {
                    if !self.fee_initialized_from_node {
                        if let Some(f) = ns.fee_normal_sat_vb {
                            self.send_fee_sat_vb = f.round().max(1.0);
                            self.fee_initialized_from_node = true;
                        }
                    }
                    self.node = ns;
                    self.wallet = ws;
                }
                WorkerEvent::AddressGenerated { address, label } => {
                    self.recv_address = address.clone();
                    self.recv_device_status = None;
                    self.set_toast(
                        true,
                        if label.is_empty() {
                            format!("Generated fresh address: {}", address)
                        } else {
                            format!("Generated '{}' address: {}", label, address)
                        },
                    );
                }
                WorkerEvent::AddressValidated {
                    address,
                    valid,
                    detail,
                } => {
                    self.send_addr_check = Some((address, valid, detail));
                }
                WorkerEvent::DeviceVerified(res) => match res {
                    Ok(addr) => {
                        let matches = addr == self.recv_address;
                        self.recv_device_status = Some((
                            matches,
                            if matches {
                                format!("Hardware device confirmed EXACT match: {}", addr)
                            } else {
                                format!("MISMATCH! Device showed: {}", addr)
                            },
                        ));
                    }
                    Err(e) => {
                        self.recv_device_status = Some((false, e));
                    }
                },
                WorkerEvent::PsbtCreated {
                    psbt,
                    fee_sats,
                    changepos,
                } => {
                    self.psbt_text = psbt.clone();
                    self.psbt_final_hex.clear();
                    self.psbt_complete = false;
                    self.tab = Tab::Psbt;
                    self.set_toast(
                        true,
                        format!(
                            "Unsigned PSBT created (fee: {}, changepos: {}) - ready for hardware or air-gapped signing",
                            format_sats(fee_sats as i64),
                            changepos
                        ),
                    );
                    self.bridge.send(WorkerCmd::DecodeAndAnalyzePsbt { psbt });
                }
                WorkerEvent::HotSendPrepared(preview) => {
                    self.hot_send_preview = Some(preview);
                }
                WorkerEvent::PsbtProcessed {
                    psbt,
                    complete,
                    hex,
                    note,
                } => {
                    self.psbt_text = psbt.clone();
                    self.psbt_complete = complete;
                    if let Some(h) = hex {
                        self.psbt_final_hex = h;
                    }
                    self.set_toast(true, note);
                    self.bridge.send(WorkerCmd::DecodeAndAnalyzePsbt { psbt });
                }
                WorkerEvent::PsbtDecoded { summary, raw_json } => {
                    self.psbt_decoded_summary = summary;
                    self.psbt_decoded_json = raw_json;
                }
                WorkerEvent::BroadcastResult(res) => match res {
                    Ok(txid) => {
                        self.last_broadcast_txid = Some(txid.clone());
                        self.set_toast(true, format!("Transaction broadcast! txid: {}", txid));
                    }
                    Err(e) => {
                        self.set_toast(false, format!("Broadcast failed: {}", e));
                    }
                },
                WorkerEvent::SignersListed(res) => match res {
                    Ok(signers) => {
                        let n = signers.len();
                        self.wallet.signers = signers;
                        self.wallet.signer_error = None;
                        self.set_toast(true, format!("Detected {} hardware signer(s)", n));
                    }
                    Err(e) => {
                        self.wallet.signer_error = Some(e.clone());
                        self.set_toast(false, format!("Signer scan failed: {}", e));
                    }
                },
                WorkerEvent::RescanStarted { start_height } => {
                    self.rescan_in_progress = Some(start_height);
                    self.last_rescan_status = None;
                }
                WorkerEvent::RescanFinished { ok, message } => {
                    self.rescan_in_progress = None;
                    self.last_rescan_status = Some((ok, message.clone()));
                    self.set_toast(ok, message);
                }
                WorkerEvent::Toast { ok, message } => {
                    self.set_toast(ok, message);
                }
            }
        }
    }

    fn chain_badge_color(&self) -> Color32 {
        match Chain::from_chain_name(&self.node.chain) {
            Chain::Main => BTC_ORANGE,
            Chain::Signet => PURPLE,
            Chain::Testnet4 => GREEN,
            Chain::Regtest => BLUE,
        }
    }

    fn render_topbar(&mut self, ctx: &egui::Context) {
        let top_bg = if self.dark_mode {
            Color32::from_rgb(19, 24, 34)
        } else {
            Color32::from_rgb(255, 255, 255)
        };
        let top_border = if self.dark_mode {
            Color32::from_rgb(34, 44, 62)
        } else {
            Color32::from_rgb(220, 227, 236)
        };
        egui::TopBottomPanel::top("topbar")
            .exact_height(50.0)
            .frame(
                egui::Frame::none()
                    .fill(top_bg)
                    .stroke(Stroke::new(1.0_f32, top_border))
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    egui::Frame::none()
                        .fill(Color32::from_rgb(230, 154, 62))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("bmc")
                                    .color(Color32::from_rgb(12, 16, 24))
                                    .strong()
                                    .monospace()
                                    .size(13.0),
                            );
                        });
                    ui.label(RichText::new("Bitcoin Machine Code").strong().size(15.5));
                    ui.add_space(4.0);

                    let chain_name = if self.node.chain.is_empty() {
                        self.cfg.chain.display_name().to_string()
                    } else {
                        Chain::from_chain_name(&self.node.chain)
                            .display_name()
                            .to_string()
                    };
                    badge(ui, &chain_name, self.chain_badge_color());

                    if self.node.connected {
                        badge(ui, &format!("Height {}", self.node.blocks), GREEN);
                        badge(ui, &format!("{} peers", self.node.connections), BLUE);
                    } else {
                        badge(ui, "DISCONNECTED", RED);
                    }

                    if self.wallet.loaded {
                        let posture = if self.wallet.watch_only {
                            format!("WATCH-ONLY - {}", self.wallet.name)
                        } else {
                            format!("HOT WALLET - {}", self.wallet.name)
                        };
                        badge(
                            ui,
                            &posture,
                            if self.wallet.watch_only { GREEN } else { AMBER },
                        );
                        if self.wallet.encrypted && !self.wallet.watch_only {
                            let now_s = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            if self.wallet.unlocked_until > now_s {
                                let rem = self.wallet.unlocked_until - now_s;
                                badge(ui, &format!("UNLOCKED ({}s)", rem), AMBER);
                                if ui.small_button("Lock").clicked() {
                                    self.bridge.send(WorkerCmd::LockWallet);
                                }
                            } else {
                                badge(ui, "LOCKED", GREEN);
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(if self.dark_mode { "Light" } else { "Dark" })
                            .clicked()
                        {
                            self.dark_mode = !self.dark_mode;
                        }
                        if ui.button("Refresh").clicked() {
                            self.bridge.send(WorkerCmd::RefreshAll);
                            self.last_poll = Instant::now();
                        }
                    });
                });
            });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        let side_bg = if self.dark_mode {
            Color32::from_rgb(18, 23, 33)
        } else {
            Color32::from_rgb(252, 253, 255)
        };
        let side_border = if self.dark_mode {
            Color32::from_rgb(34, 44, 62)
        } else {
            Color32::from_rgb(220, 227, 236)
        };
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(204.0)
            .frame(
                egui::Frame::none()
                    .fill(side_bg)
                    .stroke(Stroke::new(1.0_f32, side_border))
                    .inner_margin(egui::Margin::symmetric(12.0, 14.0)),
            )
            .show(ctx, |ui| {
                ui.label(RichText::new("NAVIGATION").small().weak().strong());
                ui.add_space(6.0);

                let items = [
                    (Tab::Overview, "Overview"),
                    (Tab::Receive, "Receive & QR"),
                    (Tab::Send, "Send & Coin Control"),
                    (Tab::Psbt, "Hardware & PSBT"),
                    (Tab::History, "UTXOs & History"),
                    (Tab::Wallets, "Wallets & Security"),
                    (Tab::Node, "Node & Connection"),
                ];

                for (tab, label) in items {
                    let selected = self.tab == tab;
                    let fill = if selected {
                        Color32::from_rgba_unmultiplied(242, 146, 32, if self.dark_mode { 32 } else { 26 })
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if selected {
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(242, 146, 32, 95))
                    } else {
                        Stroke::NONE
                    };
                    let text = if selected {
                        RichText::new(label).strong().color(BTC_ORANGE)
                    } else {
                        RichText::new(label)
                    };
                    let btn = egui::Button::new(text)
                        .fill(fill)
                        .stroke(stroke)
                        .rounding(Rounding::same(7.0))
                        .min_size(Vec2::new(178.0, 32.0));
                    if ui.add(btn).clicked() {
                        self.tab = tab;
                    }
                    ui.add_space(2.0);
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(RichText::new("CUSTODY POSTURE").small().weak().strong());
                ui.add_space(4.0);
                if self.wallet.loaded && self.wallet.watch_only {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Watch-only mode active.\nKeys stay off-host on your hardware signer (PSBT/HWI).",
                            )
                            .color(GREEN)
                            .small(),
                        )
                        .wrap(),
                    );
                } else {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Watch-only + Hardware Signer (PSBT) is strongly recommended for real BTC. Hot wallets are experimental.",
                            )
                            .color(AMBER)
                            .small(),
                        )
                        .wrap(),
                    );
                }
            });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        ui.heading("Wallet & Node Overview");
        ui.add_space(6.0);

        if !self.node.connected {
            callout(
                ui,
                RED,
                "Node Not Connected",
                self.node
                    .error
                    .as_deref()
                    .unwrap_or("Start bmcbitcoind or configure host/port/.cookie in the Node & Connection tab."),
            );
            if ui.button("Open Node & Connection Settings").clicked() {
                self.tab = Tab::Node;
            }
            return;
        }

        if self.node.chain == "main" && self.wallet.loaded && !self.wallet.watch_only {
            callout(
                ui,
                AMBER,
                "Experimental Hot Wallet on Mainnet",
                "bmc has not undergone an independent human cryptographic audit. For significant BTC, create a Watch-Only wallet and sign via Hardware Wallet (HWI / Air-Gapped PSBT).",
            );
        }

        if self.wallet.loaded && self.wallet.needs_rescan {
            callout(
                ui,
                AMBER,
                "Initial Wallet Rescan Needed",
                "No wallet scan has completed yet for this wallet. Run a rescan so bmc can track your UTXOs (after the first scan, new blocks and reorgs track automatically).",
            );
            if ui.button("Run rescanblockchain(0) Now").clicked() {
                self.bridge.send(WorkerCmd::RescanBlockchain { start_height: 0 });
                self.set_toast(true, "Started blockchain rescan...");
            }
        }

        // Balance cards (exact integer satoshis)
        ui.columns(3, |cols| {
            metric_card(
                &mut cols[0],
                "CONFIRMED BALANCE",
                &format_sats_as_btc(self.wallet.trusted_sats),
                &format_sats(self.wallet.trusted_sats),
                GREEN,
            );
            metric_card(
                &mut cols[1],
                "UNCONFIRMED (MEMPOOL)",
                &format_sats_as_btc(self.wallet.pending_sats),
                &format_sats(self.wallet.pending_sats),
                BLUE,
            );
            metric_card(
                &mut cols[2],
                "IMMATURE COINBASE",
                &format_sats_as_btc(self.wallet.immature_sats),
                &format!("{} UTXO(s)", self.wallet.utxos.len()),
                AMBER,
            );
        });

        ui.add_space(10.0);

        // Quick action row
        ui.horizontal(|ui| {
            if primary_btn(ui, "Receive Bitcoin").clicked() {
                self.tab = Tab::Receive;
            }
            if ui.button("Send / Build PSBT").clicked() {
                self.tab = Tab::Send;
            }
            if ui.button("Hardware & PSBT Workbench").clicked() {
                self.tab = Tab::Psbt;
            }
            if self.wallet.loaded && ui.button("Rescan Wallet...").clicked() {
                self.tab = Tab::Wallets;
            }
            if !self.wallet.loaded && ui.button("Create Watch-Only Vault").clicked() {
                self.tab = Tab::Wallets;
            }
        });

        if let Some(h) = self.rescan_in_progress {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.colored_label(
                    BLUE,
                    format!("Rescanning bmc block archive from height {} to {}...", h, self.node.blocks),
                );
            });
        }

        ui.add_space(14.0);

        // Sync & Fee Estimator row
        ui.columns(2, |cols| {
            card(&mut cols[0], "Node Sync & Network", |ui| {
                let frac = (self.node.progress as f32).clamp(0.0, 1.0);
                let bar_fill = if self.node.ibd {
                    Color32::from_rgb(190, 114, 24)
                } else {
                    Color32::from_rgb(36, 118, 66)
                };
                ui.add(
                    egui::ProgressBar::new(frac)
                        .fill(bar_fill)
                        .text(format!(
                            "{:.2}% - Block {} / {} {}",
                            frac * 100.0,
                            self.node.blocks,
                            self.node.headers,
                            if self.node.ibd { "(IBD)" } else { "(Synced)" }
                        )),
                );
                ui.add_space(6.0);
                ui.monospace(format!("Client:  {}", self.node.subversion));
                ui.monospace(format!(
                    "Peers:   {} total ({} out / {} in)",
                    self.node.connections, self.node.connections_out, self.node.connections_in
                ));
                ui.monospace(format!(
                    "Mempool: {} txs ({:.2} MB)",
                    self.node.mempool_txs,
                    self.node.mempool_vbytes as f64 / 1_000_000.0
                ));
                if self.node.pruned {
                    ui.colored_label(BLUE, "Pruned storage mode active");
                }
            });

            card(&mut cols[1], "Live Fee Estimates (estimatesmartfee)", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Fast (~1 block):    ");
                    ui.monospace(
                        self.node
                            .fee_fast_sat_vb
                            .map(|f| format!("{:.1} sat/vB", f))
                            .unwrap_or_else(|| "estimating...".to_string()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Normal (~6 blocks): ");
                    ui.monospace(
                        self.node
                            .fee_normal_sat_vb
                            .map(|f| format!("{:.1} sat/vB", f))
                            .unwrap_or_else(|| "estimating...".to_string()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Economy (~144 blk): ");
                    ui.monospace(
                        self.node
                            .fee_econ_sat_vb
                            .map(|f| format!("{:.1} sat/vB", f))
                            .unwrap_or_else(|| "estimating...".to_string()),
                    );
                });
                ui.add_space(4.0);
                ui.monospace(format!(
                    "Hardware Signers: {}",
                    if self.wallet.signers.is_empty() {
                        "none detected (-signer=hwi)".to_string()
                    } else {
                        self.wallet
                            .signers
                            .iter()
                            .map(|s| format!("{} [{}]", s.name, s.fingerprint))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ));
            });
        });

        ui.add_space(14.0);

        card(ui, "Recent Transactions", |ui| {
            if self.wallet.txs.is_empty() {
                ui.weak("No transactions recorded for this wallet yet.");
            } else {
                egui::Grid::new("recent_txs_grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([14.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Type");
                        ui.strong("Amount");
                        ui.strong("Confs");
                        ui.strong("Address");
                        ui.strong("TXID");
                        ui.end_row();
                        for tx in self.wallet.txs.iter().take(8) {
                            let col = if tx.amount_sats >= 0 { GREEN } else { BTC_ORANGE };
                            ui.colored_label(col, &tx.category);
                            ui.monospace(format_signed_sats_as_btc(tx.amount_sats));
                            ui.monospace(tx.confirmations.to_string());
                            ui.monospace(short_str(&tx.address, 22));
                            ui.monospace(short_str(&tx.txid, 18));
                            ui.end_row();
                        }
                    });
            }
        });
    }

    fn render_receive(&mut self, ui: &mut egui::Ui) {
        ui.heading("Receive Bitcoin (Standard BIP44/49/84/86)");
        ui.weak("Each click derives a fresh unused address index (persisted in wallet.idx - never reuses index 0).");
        ui.add_space(10.0);

        ui.columns(2, |cols| {
            card(&mut cols[0], "Generate Fresh Receive Address", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Address Type:");
                    egui::ComboBox::from_id_salt("recv_type")
                        .selected_text(&self.recv_type)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.recv_type, "bech32".to_string(), "bech32 (Native SegWit BIP84)");
                            ui.selectable_value(&mut self.recv_type, "bech32m".to_string(), "bech32m (Taproot BIP86)");
                            ui.selectable_value(&mut self.recv_type, "p2sh-segwit".to_string(), "p2sh-segwit (Nested BIP49)");
                            ui.selectable_value(&mut self.recv_type, "legacy".to_string(), "legacy (P2PKH BIP44)");
                        });
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Label (optional):");
                    ui.text_edit_singleline(&mut self.recv_label);
                });
                ui.horizontal(|ui| {
                    ui.label("Amount BTC (QR):");
                    ui.text_edit_singleline(&mut self.recv_amount);
                });
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    if primary_btn(ui, "Generate Fresh Address").clicked() {
                        self.bridge.send(WorkerCmd::GenerateAddress {
                            label: self.recv_label.clone(),
                            addr_type: if self.wallet.watch_only {
                                String::new()
                            } else {
                                self.recv_type.clone()
                            },
                        });
                    }
                    if !self.recv_address.is_empty() && ui.button("Copy Address").clicked() {
                        ui.ctx().copy_text(self.recv_address.clone());
                        self.set_toast(true, "Address copied to clipboard");
                    }
                });

                if !self.recv_address.is_empty() {
                    ui.add_space(10.0);
                    ui.label(RichText::new("Receiving Address:").strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recv_address.clone())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    if ui.button("Verify on Hardware Wallet Screen (walletdisplayaddress)").clicked() {
                        self.bridge.send(WorkerCmd::VerifyAddressOnDevice {
                            address: self.recv_address.clone(),
                        });
                    }
                    if let Some((ok, msg)) = &self.recv_device_status {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(msg).color(if *ok { GREEN } else { RED }).small(),
                            )
                            .wrap(),
                        );
                    }
                }
            });

            card(&mut cols[1], "BIP21 Payment QR Code", |ui| {
                if self.recv_address.is_empty() {
                    ui.weak("Generate an address on the left to display its BIP21 QR code.");
                } else {
                    let uri = build_bip21_uri(
                        &self.recv_address,
                        if self.recv_amount.trim().is_empty() {
                            None
                        } else {
                            Some(&self.recv_amount)
                        },
                        if self.recv_label.trim().is_empty() {
                            None
                        } else {
                            Some(&self.recv_label)
                        },
                    );
                    ui.vertical_centered(|ui| {
                        if let Err(e) = paint_qr(ui, &uri, 230.0) {
                            ui.colored_label(RED, e);
                        }
                        ui.add_space(6.0);
                        ui.monospace(&uri);
                        if ui.button("Copy BIP21 URI").clicked() {
                            ui.ctx().copy_text(uri);
                            self.set_toast(true, "BIP21 URI copied");
                        }
                    });
                }
            });
        });
    }

    fn render_send(&mut self, ui: &mut egui::Ui) {
        ui.heading("Send Bitcoin & Coin Control");
        ui.add_space(6.0);

        let active_chain = Chain::from_chain_name(if self.node.chain.is_empty() {
            self.cfg.chain.as_str()
        } else {
            &self.node.chain
        });

        card(ui, "Transaction Details", |ui| {
            ui.horizontal(|ui| {
                ui.label("Recipient Address:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.send_recipient)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(420.0),
                );
                if (resp.lost_focus() || ui.button("Validate").clicked())
                    && !self.send_recipient.trim().is_empty()
                {
                    self.bridge.send(WorkerCmd::ValidateAddress {
                        address: self.send_recipient.trim().to_string(),
                    });
                }
            });
            let recip_trimmed = self.send_recipient.trim();
            let local_addr_res = if recip_trimmed.is_empty() {
                Err("Enter a recipient address".to_string())
            } else {
                validate_address_for_chain(recip_trimmed, &active_chain)
            };
            if !recip_trimmed.is_empty() {
                if let Err(err) = &local_addr_res {
                    ui.colored_label(RED, err);
                } else if let Some((addr, valid, detail)) = &self.send_addr_check {
                    if addr == recip_trimmed {
                        ui.colored_label(if *valid { GREEN } else { RED }, detail);
                    }
                }
            }

            ui.add_space(6.0);
            let parsed_sats = parse_btc_to_sats(&self.send_amount_btc);
            ui.horizontal(|ui| {
                ui.label("Amount (BTC):     ");
                ui.add(
                    egui::TextEdit::singleline(&mut self.send_amount_btc)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(180.0),
                );
                match &parsed_sats {
                    Ok(sats) if *sats > 0 => {
                        ui.weak(format!("= {}", format_sats(*sats as i64)));
                        if *sats < 546 {
                            ui.colored_label(AMBER, "(below dust threshold: 546 sats)");
                        }
                    }
                    Err(e) if !self.send_amount_btc.trim().is_empty() => {
                        ui.colored_label(RED, e);
                    }
                    _ => {}
                }
            });

            ui.horizontal(|ui| {
                ui.label("Label / Note:     ");
                ui.add(egui::TextEdit::singleline(&mut self.send_comment).desired_width(300.0));
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Fee Rate (sat/vB):");
                ui.add(egui::Slider::new(&mut self.send_fee_sat_vb, 1.0..=250.0).suffix(" sat/vB"));
                if let Some(f) = self.node.fee_fast_sat_vb {
                    if ui.small_button(format!("Fast ({:.0})", f)).clicked() {
                        self.send_fee_sat_vb = f.max(1.0);
                        self.fee_initialized_from_node = true;
                    }
                }
                if let Some(f) = self.node.fee_normal_sat_vb {
                    if ui.small_button(format!("Normal ({:.0})", f)).clicked() {
                        self.send_fee_sat_vb = f.max(1.0);
                        self.fee_initialized_from_node = true;
                    }
                }
                if let Some(f) = self.node.fee_econ_sat_vb {
                    if ui.small_button(format!("Econ ({:.0})", f)).clicked() {
                        self.send_fee_sat_vb = f.max(1.0);
                        self.fee_initialized_from_node = true;
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.label("PSBT Version:");
                ui.radio_value(&mut self.send_psbt_version, 0, "v0 (BIP174 - max hardware compat)");
                ui.radio_value(&mut self.send_psbt_version, 2, "v2 (BIP370)");
            });

            ui.add_space(6.0);
            ui.checkbox(&mut self.send_coin_control, "Manual Coin Control (select specific UTXOs)");

            if self.send_coin_control {
                ui.add_space(4.0);
                let mut selected_sum_sats: u64 = 0;
                egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                    for u in &self.wallet.utxos {
                        let key = (u.txid.clone(), u.vout);
                        let mut checked = self.selected_utxos.contains(&key);
                        ui.horizontal(|ui| {
                            ui.add_enabled_ui(!u.locked && u.spendable, |ui| {
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        self.selected_utxos.insert(key.clone());
                                    } else {
                                        self.selected_utxos.remove(&key);
                                    }
                                }
                            });
                            if checked {
                                selected_sum_sats = selected_sum_sats.saturating_add(u.amount_sats);
                            }
                            ui.monospace(format_sats_as_btc(u.amount_sats as i64));
                            ui.monospace(format!("{}:{}", short_str(&u.txid, 14), u.vout));
                            ui.weak(format!("{} confs", u.confirmations));
                            if u.locked {
                                badge(ui, "FROZEN", AMBER);
                            }
                        });
                    }
                });
                ui.monospace(format!(
                    "Selected: {} input(s) totaling {} ({})",
                    self.selected_utxos.len(),
                    format_sats_as_btc(selected_sum_sats as i64),
                    format_sats(selected_sum_sats as i64)
                ));
            }

            let rpc_addr_rejected = matches!(
                &self.send_addr_check,
                Some((addr, false, _)) if addr == recip_trimmed
            );
            let can_submit = self.node.connected
                && !self.node.chain_mismatch
                && self.wallet.loaded
                && local_addr_res.is_ok()
                && !rpc_addr_rejected
                && matches!(parsed_sats, Ok(s) if s > 0);

            ui.add_space(12.0);
            ui.add_enabled_ui(can_submit, |ui| {
                ui.horizontal(|ui| {
                    if primary_btn(ui, "Build Unsigned PSBT (Hardware / Air-Gapped)").clicked() {
                        if let Ok(sats) = parsed_sats {
                            let inputs = if self.send_coin_control {
                                self.selected_utxos.iter().cloned().collect()
                            } else {
                                Vec::new()
                            };
                            self.bridge.send(WorkerCmd::CreateFundedPsbt {
                                recipient: self.send_recipient.trim().to_string(),
                                amount_sats: sats,
                                fee_rate_sat_vb: self.send_fee_sat_vb,
                                selected_inputs: inputs,
                                psbt_version: self.send_psbt_version,
                            });
                        }
                    }

                    if !self.wallet.watch_only {
                        if ui.button("Review & Send (Hot Wallet)...").clicked() {
                            if let Ok(sats) = parsed_sats {
                                let inputs = if self.send_coin_control {
                                    self.selected_utxos.iter().cloned().collect()
                                } else {
                                    Vec::new()
                                };
                                self.bridge.send(WorkerCmd::PrepareHotSend {
                                    recipient: self.send_recipient.trim().to_string(),
                                    amount_sats: sats,
                                    fee_rate_sat_vb: self.send_fee_sat_vb,
                                    selected_inputs: inputs,
                                });
                            }
                        }
                    }
                });
            });
        });

        if let Some(preview) = self.hot_send_preview.clone() {
            egui::Window::new("Confirm Hot-Wallet Transaction Broadcast")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.colored_label(
                        AMBER,
                        "Verify every character of the recipient, exact fee, and change output before signing!",
                    );
                    ui.add_space(6.0);
                    ui.monospace(format!("Network:   {}", preview.chain));
                    ui.monospace(format!("Recipient: {}", chunk_address(&preview.recipient)));
                    ui.monospace(format!(
                        "Amount:    {} ({})",
                        format_sats_as_btc(preview.amount_sats as i64),
                        format_sats(preview.amount_sats as i64)
                    ));
                    let fee_pct = if preview.amount_sats > 0 {
                        (preview.fee_sats as f64 / preview.amount_sats as f64) * 100.0
                    } else {
                        0.0
                    };
                    ui.monospace(format!(
                        "Fee:       {} ({:.1} sat/vB, {:.2}% of send)",
                        format_sats(preview.fee_sats as i64),
                        preview.fee_rate_sat_vb,
                        fee_pct
                    ));
                    ui.monospace(format!(
                        "Inputs:    {} | Outputs: {}{}",
                        preview.input_count,
                        preview.output_count,
                        preview
                            .estimated_vsize
                            .map(|v| format!(" | Est. {} vB", v))
                            .unwrap_or_default()
                    ));
                    if let Some(ch_sats) = preview.change_sats {
                        ui.monospace(format!(
                            "Change:    {} -> {}",
                            format_sats_as_btc(ch_sats as i64),
                            preview
                                .change_address
                                .as_deref()
                                .map(chunk_address)
                                .unwrap_or_else(|| "<wallet change>".to_string())
                        ));
                    } else {
                        ui.monospace("Change:    none (exact spend)");
                    }
                    for w in &preview.warnings {
                        ui.add_space(4.0);
                        ui.colored_label(RED, format!("WARNING: {}", w));
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if primary_btn(ui, "Confirm, Sign & Broadcast").clicked() {
                            self.bridge.send(WorkerCmd::ExecuteHotSend {
                                psbt: preview.psbt.clone(),
                            });
                            self.hot_send_preview = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.hot_send_preview = None;
                        }
                    });
                });
        }
    }

    fn render_psbt(&mut self, ui: &mut egui::Ui) {
        if !self.hwi_scanned_once && self.node.connected && !self.node.chain_mismatch {
            self.hwi_scanned_once = true;
            self.bridge.send(WorkerCmd::EnumerateSigners);
        }

        ui.heading("Hardware Signer (HWI) & PSBT Workbench");
        ui.weak("Create, update, inspect, hardware-sign (via -signer=hwi), combine, finalize, dry-run, and broadcast PSBTs.");
        ui.add_space(8.0);

        // Connected Hardware Signers card
        card(ui, "Connected Hardware Signers (HWI)", |ui| {
            ui.horizontal(|ui| {
                if ui.button("Scan USB Hardware Signers").clicked() {
                    self.bridge.send(WorkerCmd::EnumerateSigners);
                }
                if self.wallet.signers.is_empty() {
                    ui.weak(
                        self.wallet
                            .signer_error
                            .as_deref()
                            .unwrap_or("No hardware signers detected. Start bmcbitcoind with -signer=hwi or use Air-Gapped QR/File below."),
                    );
                } else {
                    for s in &self.wallet.signers {
                        badge(ui, &format!("{} [{}]", s.name, s.fingerprint), GREEN);
                    }
                }
            });
        });

        ui.add_space(8.0);

        card(ui, "PSBT Payload (Binary BIP174 File & Base64)", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut self.psbt_text)
                    .font(egui::TextStyle::Monospace)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .hint_text("Paste a base64 PSBT here, load a binary/base64 .psbt file, or build one in the Send tab..."),
            );
            ui.add_space(6.0);

            // File save / load row (standard binary BIP174 .psbt on save; auto-detect binary or base64 on load)
            ui.horizontal(|ui| {
                ui.label("PSBT File:");
                ui.text_edit_singleline(&mut self.psbt_file_path);
                if ui.button("Save .psbt (Binary BIP174)").clicked() {
                    match encode_psbt_file_bytes(&self.psbt_text) {
                        Ok(raw) => match fs::write(&self.psbt_file_path, raw) {
                            Ok(_) => self.set_toast(
                                true,
                                format!("Saved binary BIP174 PSBT to {}", self.psbt_file_path),
                            ),
                            Err(e) => self.set_toast(false, format!("Save failed: {}", e)),
                        },
                        Err(e) => self.set_toast(false, e),
                    }
                }
                if ui.button("Load .psbt").clicked() {
                    match fs::read(&self.psbt_file_path) {
                        Ok(bytes) => match decode_psbt_file_bytes(&bytes) {
                            Ok(b64) => {
                                self.psbt_text = b64;
                                self.bridge.send(WorkerCmd::DecodeAndAnalyzePsbt {
                                    psbt: self.psbt_text.clone(),
                                });
                                self.set_toast(true, format!("Loaded PSBT from {}", self.psbt_file_path));
                            }
                            Err(e) => self.set_toast(false, format!("Invalid PSBT file: {}", e)),
                        },
                        Err(e) => self.set_toast(false, format!("Load failed: {}", e)),
                    }
                }
                if ui.button("Copy Base64").clicked() {
                    ui.ctx().copy_text(self.psbt_text.clone());
                    self.set_toast(true, "PSBT base64 copied to clipboard");
                }
                ui.checkbox(&mut self.psbt_show_qr, "Show QR");
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let psbt = self.psbt_text.trim().to_string();
                let has_psbt = !psbt.is_empty() && !self.node.chain_mismatch;
                ui.add_enabled_ui(has_psbt, |ui| {
                    if ui.button("1. Inspect (Decode + Analyze)").clicked() {
                        self.bridge.send(WorkerCmd::DecodeAndAnalyzePsbt { psbt: psbt.clone() });
                    }
                    if ui.button("2. Update Metadata (Air-Gap Export)").clicked() {
                        self.bridge.send(WorkerCmd::ProcessPsbt {
                            psbt: psbt.clone(),
                            sign: false,
                            finalize: false,
                        });
                    }
                    if primary_btn(
                        ui,
                        if self.wallet.watch_only {
                            "3. Sign via Hardware Device (HWI signtx)"
                        } else {
                            "3. Sign with Active Wallet"
                        },
                    )
                    .clicked()
                    {
                        self.bridge.send(WorkerCmd::ProcessPsbt {
                            psbt: psbt.clone(),
                            sign: true,
                            finalize: true,
                        });
                    }
                    if ui.button("4. Finalize PSBT").clicked() {
                        self.bridge.send(WorkerCmd::FinalizePsbt { psbt: psbt.clone() });
                    }
                });
            });

            if self.psbt_show_qr && !self.psbt_text.trim().is_empty() {
                ui.add_space(8.0);
                if let Err(e) = paint_qr(ui, self.psbt_text.trim(), 240.0) {
                    ui.colored_label(
                        AMBER,
                        format!("PSBT exceeds single static QR capacity ({}) - use Save .psbt for SD-card air-gap transfer.", e),
                    );
                }
            }

            if !self.psbt_decoded_summary.is_empty() {
                ui.add_space(8.0);
                ui.colored_label(BLUE, &self.psbt_decoded_summary);
                egui::CollapsingHeader::new("Decoded PSBT JSON").show(ui, |ui| {
                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                        ui.monospace(&self.psbt_decoded_json);
                    });
                });
            }
        });

        ui.add_space(8.0);
        card(ui, "Combine Multisig / Partial PSBTs", |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.psbt_combine_input)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(420.0)
                        .hint_text("Paste second signed PSBT to combine with payload above..."),
                );
                if ui.button("Combine PSBTs").clicked()
                    && !self.psbt_text.trim().is_empty()
                    && !self.psbt_combine_input.trim().is_empty()
                {
                    self.bridge.send(WorkerCmd::CombinePsbts {
                        psbts: vec![
                            self.psbt_text.trim().to_string(),
                            self.psbt_combine_input.trim().to_string(),
                        ],
                    });
                }
            });
        });

        if !self.psbt_final_hex.is_empty() {
            ui.add_space(8.0);
            card(ui, "Finalized Transaction Ready to Broadcast", |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.psbt_final_hex)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.add_enabled_ui(!self.node.chain_mismatch, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Dry-Run (testmempoolaccept)").clicked() {
                            self.bridge.send(WorkerCmd::TestMempoolAccept {
                                raw_hex: self.psbt_final_hex.trim().to_string(),
                            });
                        }
                        if primary_btn(ui, "Review & Broadcast to Network...").clicked() {
                            self.confirm_psbt_broadcast = true;
                        }
                    });
                });
            });
        }

        if self.confirm_psbt_broadcast {
            egui::Window::new("Confirm PSBT Transaction Broadcast")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.colored_label(
                        AMBER,
                        "Broadcasting a signed transaction is irreversible. Verify decoded outputs & fee!",
                    );
                    ui.add_space(6.0);
                    ui.monospace(format!("Network: {}", self.node.chain));
                    if !self.psbt_decoded_summary.is_empty() {
                        ui.monospace(&self.psbt_decoded_summary);
                    }
                    ui.monospace(format!("Raw TX bytes: {}", self.psbt_final_hex.trim().len() / 2));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if primary_btn(ui, "Confirm Broadcast").clicked() {
                            self.bridge.send(WorkerCmd::BroadcastRawTx {
                                raw_hex: self.psbt_final_hex.trim().to_string(),
                            });
                            self.confirm_psbt_broadcast = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_psbt_broadcast = false;
                        }
                    });
                });
        }

        if let Some(txid) = &self.last_broadcast_txid {
            ui.add_space(8.0);
            callout(ui, GREEN, "Last Broadcast TXID", txid);
        }
    }

    fn render_history(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("UTXOs (Coin Control) & Transaction History");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.rescan_in_progress.is_some() {
                    ui.spinner();
                    ui.weak("Rescanning...");
                } else if ui.button("Rescan Blockchain...").clicked() {
                    self.tab = Tab::Wallets;
                }
            });
        });
        ui.add_space(8.0);

        card(ui, &format!("Unspent Outputs ({})", self.wallet.utxos.len()), |ui| {
            if self.wallet.utxos.is_empty() {
                ui.weak("No unspent outputs found.");
            } else {
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    egui::Grid::new("utxo_table")
                        .striped(true)
                        .num_columns(6)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Amount");
                            ui.strong("Confs");
                            ui.strong("Address");
                            ui.strong("Outpoint");
                            ui.strong("Status");
                            ui.strong("Action");
                            ui.end_row();

                            for u in &self.wallet.utxos {
                                ui.monospace(format_sats_as_btc(u.amount_sats as i64));
                                ui.monospace(u.confirmations.to_string());
                                ui.monospace(short_str(&u.address, 24));
                                ui.monospace(format!("{}:{}", short_str(&u.txid, 14), u.vout));
                                if u.locked {
                                    badge(ui, "FROZEN", AMBER);
                                } else if !u.spendable {
                                    badge(ui, "IMMATURE", PURPLE);
                                } else {
                                    badge(ui, "SPENDABLE", GREEN);
                                }
                                let lbl = if u.locked { "Unfreeze" } else { "Freeze" };
                                if ui.small_button(lbl).clicked() {
                                    self.bridge.send(WorkerCmd::ToggleLockUtxo {
                                        txid: u.txid.clone(),
                                        vout: u.vout,
                                        unlock: u.locked,
                                    });
                                }
                                ui.end_row();
                            }
                        });
                });
            }
        });

        ui.add_space(10.0);
        card(ui, &format!("Transactions ({})", self.wallet.txs.len()), |ui| {
            if self.wallet.txs.is_empty() {
                ui.weak("No transactions in wallet history.");
            } else {
                egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                    egui::Grid::new("tx_hist_table")
                        .striped(true)
                        .num_columns(6)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Category");
                            ui.strong("Amount");
                            ui.strong("Confs");
                            ui.strong("Address");
                            ui.strong("TXID");
                            ui.strong("RBF");
                            ui.end_row();
                            for tx in &self.wallet.txs {
                                let col = if tx.amount_sats >= 0 { GREEN } else { BTC_ORANGE };
                                ui.colored_label(col, &tx.category);
                                ui.monospace(format_signed_sats_as_btc(tx.amount_sats));
                                ui.monospace(tx.confirmations.to_string());
                                ui.monospace(short_str(&tx.address, 22));
                                ui.monospace(short_str(&tx.txid, 18));
                                if tx.confirmations == 0 && tx.category == "send" && !self.node.chain_mismatch {
                                    if ui.small_button("Bump Fee...").clicked() {
                                        self.pending_bump_fee = Some(BumpFeePreview {
                                            txid: tx.txid.clone(),
                                            original_fee_sats: tx.fee_sats.map(|f| f.unsigned_abs()),
                                            amount_sats: tx.amount_sats,
                                            address: tx.address.clone(),
                                            chain: self.node.chain.clone(),
                                        });
                                    }
                                } else {
                                    ui.weak("-");
                                }
                                ui.end_row();
                            }
                        });
                });
            }
        });

        if let Some(bump) = self.pending_bump_fee.clone() {
            egui::Window::new("Confirm RBF Fee Bump")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.colored_label(
                        AMBER,
                        "Replace-By-Fee will create and broadcast a higher-fee replacement transaction.",
                    );
                    ui.add_space(6.0);
                    ui.monospace(format!("Network: {}", bump.chain));
                    ui.monospace(format!("TXID:    {}", bump.txid));
                    ui.monospace(format!("To:      {}", chunk_address(&bump.address)));
                    ui.monospace(format!("Amount:  {}", format_signed_sats_as_btc(bump.amount_sats)));
                    if let Some(of) = bump.original_fee_sats {
                        ui.monospace(format!("Old Fee: {}", format_sats(of as i64)));
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if primary_btn(ui, "Confirm RBF Bump").clicked() {
                            self.bridge.send(WorkerCmd::ConfirmBumpFee {
                                txid: bump.txid.clone(),
                            });
                            self.pending_bump_fee = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_bump_fee = None;
                        }
                    });
                });
        }
    }

    fn render_wallets(&mut self, ui: &mut egui::Ui) {
        ui.heading("Wallets, Descriptors & Encryption");
        ui.add_space(8.0);

        ui.columns(2, |cols| {
            card(&mut cols[0], "Active & Available Wallets", |ui| {
                if self.wallet.loaded {
                    ui.horizontal(|ui| {
                        ui.label("Active:");
                        ui.strong(&self.wallet.name);
                        badge(
                            ui,
                            if self.wallet.watch_only { "WATCH-ONLY" } else { "HOT SEED" },
                            if self.wallet.watch_only { GREEN } else { AMBER },
                        );
                        if ui.small_button("Unload").clicked() {
                            self.bridge.send(WorkerCmd::UnloadWallet);
                        }
                    });
                } else {
                    ui.weak("No wallet currently loaded.");
                }

                ui.add_space(8.0);
                ui.label(RichText::new("Switch Wallet:").strong());
                if self.wallet.available_wallets.is_empty() {
                    ui.weak("No named wallets found yet.");
                } else {
                    ui.horizontal_wrapped(|ui| {
                        for wname in self.wallet.available_wallets.clone() {
                            if ui.button(&wname).clicked() {
                                self.bridge.send(WorkerCmd::LoadWallet { name: wname });
                            }
                        }
                    });
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("Create New Wallet").strong());
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.text_edit_singleline(&mut self.new_wallet_name);
                });
                ui.checkbox(
                    &mut self.new_wallet_watchonly,
                    "Watch-Only (disable private keys - Recommended for Hardware Wallets)",
                );
                if !self.new_wallet_watchonly {
                    ui.colored_label(
                        AMBER,
                        "Hot wallet custody ceremony: encrypt with Argon2id passphrase and create a verified backup immediately before funding.",
                    );
                    ui.checkbox(
                        &mut self.hot_wallet_ack,
                        "I understand I must encrypt and back up this hot wallet before receiving BTC",
                    );
                }
                ui.add_space(6.0);
                let can_create = !self.new_wallet_name.trim().is_empty()
                    && (self.new_wallet_watchonly || self.hot_wallet_ack)
                    && !self.node.chain_mismatch;
                ui.add_enabled_ui(can_create, |ui| {
                    if primary_btn(ui, "Create Wallet").clicked() {
                        self.bridge.send(WorkerCmd::CreateWallet {
                            name: self.new_wallet_name.trim().to_string(),
                            disable_private_keys: self.new_wallet_watchonly,
                        });
                        self.hot_wallet_ack = false;
                    }
                });
            });

            card(&mut cols[1], "Blockchain Rescan (bmc) & Encryption", |ui| {
                ui.label(RichText::new("Rescan Active Wallet").strong());
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Scans your local bmcbitcoind archive from Start height to tip to discover past UTXOs and transactions (saved in wallet_scan.dat). After the first scan, new blocks and reorgs track automatically.",
                        )
                        .small()
                        .weak(),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Presets:").small().weak());
                    if ui.small_button("Genesis (0)").clicked() {
                        self.rescan_start_height = "0".to_string();
                    }
                    if ui.small_button("SegWit (481,824)").clicked() {
                        self.rescan_start_height = "481824".to_string();
                    }
                    if ui.small_button("Taproot (709,632)").clicked() {
                        self.rescan_start_height = "709632".to_string();
                    }
                    let tip = self.node.blocks;
                    if tip > 1_000 && ui.small_button("Last 1,000").clicked() {
                        self.rescan_start_height = (tip - 1_000).to_string();
                    }
                    if tip > 10_000 && ui.small_button("Last 10,000").clicked() {
                        self.rescan_start_height = (tip - 10_000).to_string();
                    }
                });
                ui.add_space(4.0);
                let busy = self.rescan_in_progress.is_some();
                ui.horizontal(|ui| {
                    ui.label("Start height:");
                    ui.add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut self.rescan_start_height).desired_width(96.0),
                    );
                    ui.add_enabled_ui(!busy && self.wallet.loaded && !self.node.chain_mismatch, |ui| {
                        if primary_btn(ui, "Start Rescan").clicked() {
                            let h = self.rescan_start_height.trim().parse::<i64>().unwrap_or(0).max(0);
                            self.bridge.send(WorkerCmd::RescanBlockchain { start_height: h });
                        }
                    });
                    if busy {
                        ui.spinner();
                    }
                });
                if let Some(h) = self.rescan_in_progress {
                    ui.add_space(4.0);
                    ui.colored_label(
                        BLUE,
                        format!(
                            "Scanning blocks {}..{} on bmcbitcoind (full mainnet scans can take a few minutes)...",
                            h, self.node.blocks
                        ),
                    );
                } else if let Some((ok, msg)) = &self.last_rescan_status {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(msg).color(if *ok { GREEN } else { RED }).small(),
                        )
                        .wrap(),
                    );
                } else if !self.wallet.loaded {
                    ui.add_space(4.0);
                    ui.weak("Create or load a wallet on the left before rescanning.");
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("Wallet Encryption & Lock").strong());
                if !self.wallet.loaded {
                    ui.weak("Load a wallet to manage encryption and lock state.");
                } else if self.wallet.watch_only {
                    ui.weak("Watch-only wallet holds no private keys (encryption not applicable).");
                } else {
                    if self.wallet.encrypted {
                        let now_s = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        if self.wallet.unlocked_until > now_s {
                            ui.colored_label(
                                AMBER,
                                format!(
                                    "Status: UNLOCKED ({} seconds remaining before auto-lock)",
                                    self.wallet.unlocked_until - now_s
                                ),
                            );
                        } else {
                            ui.colored_label(GREEN, "Status: LOCKED (keys encrypted at rest with BMCWENC3)");
                        }
                    } else {
                        ui.colored_label(RED, "Status: UNENCRYPTED hot wallet - set a strong passphrase now!");
                    }
                    ui.horizontal(|ui| {
                        ui.label("Passphrase:");
                        ui.add(egui::TextEdit::singleline(&mut self.passphrase_input).password(true));
                    });
                    if !self.wallet.encrypted {
                        ui.horizontal(|ui| {
                            ui.label("Confirm:   ");
                            ui.add(egui::TextEdit::singleline(&mut self.passphrase_confirm).password(true));
                        });
                    }
                    ui.horizontal(|ui| {
                        if !self.wallet.encrypted {
                            if ui.button("Encrypt Wallet").clicked() {
                                if self.passphrase_input.len() < 8 {
                                    self.set_toast(false, "Passphrase must be at least 8 characters");
                                } else if self.passphrase_input != self.passphrase_confirm {
                                    self.set_toast(false, "Passphrases do not match");
                                } else {
                                    let pass = std::mem::take(&mut self.passphrase_input);
                                    zeroize_string(&mut self.passphrase_confirm);
                                    self.bridge.send(WorkerCmd::EncryptWallet { passphrase: pass });
                                }
                            }
                        } else {
                            ui.add(
                                egui::DragValue::new(&mut self.unlock_timeout_secs)
                                    .range(10..=3600)
                                    .suffix("s"),
                            );
                            if ui.button("Unlock").clicked() && !self.passphrase_input.is_empty() {
                                let pass = std::mem::take(&mut self.passphrase_input);
                                let secs = self.unlock_timeout_secs.clamp(10, 3600);
                                self.bridge.send(WorkerCmd::UnlockWallet {
                                    passphrase: pass,
                                    timeout_secs: secs,
                                });
                            }
                            if ui.button("Lock Now").clicked() {
                                zeroize_string(&mut self.passphrase_input);
                                self.bridge.send(WorkerCmd::LockWallet);
                            }
                        }
                    });
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Backup file:");
                    ui.text_edit_singleline(&mut self.backup_path);
                    if ui.button("Backup").clicked() && !self.backup_path.trim().is_empty() {
                        self.bridge.send(WorkerCmd::BackupWallet {
                            destination: self.backup_path.trim().to_string(),
                        });
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Restore as:");
                    ui.add(egui::TextEdit::singleline(&mut self.restore_wallet_name).desired_width(110.0));
                    ui.label("from:");
                    ui.add(egui::TextEdit::singleline(&mut self.restore_backup_path).desired_width(130.0));
                    if ui.button("Restore").clicked()
                        && !self.restore_wallet_name.trim().is_empty()
                        && !self.restore_backup_path.trim().is_empty()
                    {
                        self.bridge.send(WorkerCmd::RestoreWallet {
                            name: self.restore_wallet_name.trim().to_string(),
                            backup_file: self.restore_backup_path.trim().to_string(),
                        });
                    }
                });
            });
        });

        ui.add_space(10.0);
        card(ui, "Import Watch-Only Output Descriptors (Coldcard / Jade / Trezor / Sparrow)", |ui| {
            ui.weak("Paste one descriptor per line, e.g. wpkh([fingerprint/84h/0h/0h]xpub.../0/*) and .../1/*");
            ui.add(
                egui::TextEdit::multiline(&mut self.import_desc_text)
                    .font(egui::TextStyle::Monospace)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                ui.label("Key range:");
                ui.add(egui::DragValue::new(&mut self.import_range).range(10..=1000));
                if primary_btn(ui, "Import Descriptors").clicked() {
                    let descs: Vec<String> = self
                        .import_desc_text
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                    if !descs.is_empty() {
                        self.bridge.send(WorkerCmd::ImportDescriptors {
                            descriptors: descs,
                            range: self.import_range,
                        });
                    }
                }
            });
        });

        ui.add_space(10.0);
        card(ui, "Active Wallet Descriptors (listdescriptors)", |ui| {
            if self.wallet.descriptors.is_empty() {
                ui.weak("No active descriptors.");
            } else {
                let mut copied = false;
                for d in &self.wallet.descriptors {
                    ui.horizontal(|ui| {
                        ui.monospace(d);
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(d.clone());
                            copied = true;
                        }
                    });
                }
                if copied {
                    self.set_toast(true, "Descriptor copied");
                }
            }
        });
    }

    fn render_node(&mut self, ui: &mut egui::Ui) {
        ui.heading("Node Connection, Peers & Indexes");
        ui.add_space(8.0);

        card(ui, "JSON-RPC Connection Settings (bmcbitcoind Only)", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "bmc-gui connects exclusively to Bitcoin Machine Code (bmcbitcoind) nodes; Bitcoin Core endpoints are refused.",
                    )
                    .small()
                    .weak(),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Network:");
                for c in [Chain::Main, Chain::Signet, Chain::Testnet4, Chain::Regtest] {
                    if ui
                        .selectable_label(self.cfg.chain == c, c.display_name())
                        .clicked()
                    {
                        self.cfg.chain = c.clone();
                        self.cfg.port = c.default_rpc_port();
                        self.port_text = self.cfg.port.to_string();
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Host:");
                ui.add(egui::TextEdit::singleline(&mut self.cfg.host).desired_width(180.0));
                ui.label("Port:");
                ui.add(egui::TextEdit::singleline(&mut self.port_text).desired_width(70.0));
            });
            if !is_loopback_host(&self.cfg.host) {
                ui.colored_label(
                    RED,
                    "Non-loopback RPC host sends plaintext HTTP credentials! Prefer an SSH/WireGuard tunnel to 127.0.0.1.",
                );
                ui.checkbox(
                    &mut self.cfg.allow_insecure_remote_http,
                    "Allow insecure plaintext HTTP to non-loopback RPC host (NOT recommended)",
                );
            }
            ui.checkbox(&mut self.cfg.use_cookie, "Authenticate via local .cookie file (recommended)");
            if self.cfg.use_cookie {
                ui.horizontal(|ui| {
                    ui.label("Datadir:");
                    ui.add(egui::TextEdit::singleline(&mut self.cfg.datadir).desired_width(360.0));
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label("RPC User:");
                    ui.add(egui::TextEdit::singleline(&mut self.cfg.username).desired_width(160.0));
                    ui.label("RPC Pass:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cfg.password)
                            .password(true)
                            .desired_width(200.0),
                    );
                });
            }
            ui.add_space(6.0);
            if primary_btn(ui, "Apply & Reconnect").clicked() {
                if let Ok(p) = self.port_text.trim().parse::<u16>() {
                    self.cfg.port = p;
                }
                let _ = self.cfg.save();
                self.bridge.send(WorkerCmd::UpdateConfig(self.cfg.clone()));
                self.set_toast(true, format!("Saved & connecting to {}:{}...", self.cfg.host, self.cfg.port));
            }
        });

        ui.add_space(10.0);
        ui.columns(2, |cols| {
            card(&mut cols[0], &format!("Connected Peers ({})", self.node.peers.len()), |ui| {
                egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                    egui::Grid::new("peers_grid")
                        .striped(true)
                        .num_columns(4)
                        .spacing([10.0, 5.0])
                        .show(ui, |ui| {
                            ui.strong("Addr");
                            ui.strong("Dir/Proto");
                            ui.strong("Agent");
                            ui.strong("Ping");
                            ui.end_row();
                            for p in &self.node.peers {
                                ui.monospace(short_str(&p.addr, 24));
                                let dir = if p.inbound { "IN" } else { "OUT" };
                                let proto = if p.v2 { "v2" } else { "v1" };
                                badge(ui, &format!("{} {}", dir, proto), if p.v2 { GREEN } else { BLUE });
                                ui.monospace(short_str(&p.subver, 22));
                                ui.monospace(
                                    p.ping_ms
                                        .map(|m| format!("{:.0} ms", m))
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                                ui.end_row();
                            }
                        });
                });
            });

            card(&mut cols[1], "Active Node Indexes", |ui| {
                if self.node.indexes.is_empty() {
                    ui.weak("No optional indexes reported.");
                } else {
                    for (name, synced, height) in &self.node.indexes {
                        ui.horizontal(|ui| {
                            ui.monospace(name);
                            badge(
                                ui,
                                if *synced { "SYNCED" } else { "SYNCING" },
                                if *synced { GREEN } else { AMBER },
                            );
                            ui.weak(format!("height {}", height));
                        });
                    }
                }
            });
        });
    }
}

impl eframe::App for BmcApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.set_visuals(if self.dark_mode {
            bmc_dark_visuals()
        } else {
            bmc_light_visuals()
        });

        self.drain_events();

        if self.last_poll.elapsed() >= Duration::from_secs(self.poll_secs) {
            self.bridge.send(WorkerCmd::RefreshAll);
            self.last_poll = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        self.render_topbar(ctx);
        self.render_sidebar(ctx);

        let content_bg = if self.dark_mode {
            Color32::from_rgb(14, 18, 26)
        } else {
            Color32::from_rgb(246, 248, 251)
        };
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(content_bg)
                    .inner_margin(egui::Margin::symmetric(20.0, 16.0)),
            )
            .show(ctx, |ui| {
                if self.node.connected && self.node.chain_mismatch {
                    callout(
                        ui,
                        RED,
                        "NETWORK MISMATCH - ALL WALLET & SEND OPERATIONS BLOCKED",
                        &format!(
                            "Configured network is {} but connected node reported '{}'. Select the matching network in Node & Connection before transacting.",
                            self.cfg.chain.display_name(),
                            self.node.chain
                        ),
                    );
                }
                if let Some((ok, msg, ts)) = self.toast.clone() {
                    if ts.elapsed() < Duration::from_secs(12) {
                        callout(ui, if ok { GREEN } else { RED }, if ok { "Status" } else { "Error" }, &msg);
                    } else {
                        self.toast = None;
                    }
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    Tab::Overview => self.render_overview(ui),
                    Tab::Receive => self.render_receive(ui),
                    Tab::Send => self.render_send(ui),
                    Tab::Psbt => self.render_psbt(ui),
                    Tab::History => self.render_history(ui),
                    Tab::Wallets => self.render_wallets(ui),
                    Tab::Node => self.render_node(ui),
                });
            });
    }
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let dark = ui.visuals().dark_mode;
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if dark { 26 } else { 22 });
    let stroke_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if dark { 85 } else { 110 });
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, stroke_col))
        .rounding(Rounding::same(999.0))
        .inner_margin(egui::Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).strong().small().monospace());
        });
}

fn primary_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(230, 154, 62)
    } else {
        Color32::from_rgb(218, 134, 34)
    };
    let ink = Color32::from_rgb(12, 16, 24);
    ui.add(
        egui::Button::new(RichText::new(label).color(ink).strong())
            .fill(fill)
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(7.0))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

fn card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(22, 28, 41)
    } else {
        Color32::WHITE
    };
    let stroke = if dark {
        Stroke::new(1.0_f32, Color32::from_rgb(38, 48, 68))
    } else {
        Stroke::new(1.0_f32, Color32::from_rgb(218, 226, 236))
    };
    egui::Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().size(14.5));
            ui.add_space(8.0);
            body(ui);
        });
}

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, sub: &str, accent: Color32) {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(22, 28, 41)
    } else {
        Color32::WHITE
    };
    let stroke = if dark {
        Stroke::new(1.0_f32, Color32::from_rgb(38, 48, 68))
    } else {
        Stroke::new(1.0_f32, Color32::from_rgb(218, 226, 236))
    };
    egui::Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).small().weak().strong());
            ui.add_space(5.0);
            ui.label(RichText::new(value).color(accent).strong().monospace().size(18.5));
            ui.add_space(2.0);
            ui.weak(sub);
        });
}

fn callout(ui: &mut egui::Ui, color: Color32, title: &str, msg: &str) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 100);
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(8.0))
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).color(color).strong());
            ui.add(egui::Label::new(msg).wrap());
        });
    ui.add_space(8.0);
}

fn short_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", head)
    }
}
