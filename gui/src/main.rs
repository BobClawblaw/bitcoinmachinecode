//! Entry point for `bmc-gui` - native cross-platform Bitcoin Machine Code desktop app.

mod qr;
mod rpc;
mod state;
mod ui;

use crate::rpc::{Chain, RpcConfig};
use crate::ui::BmcApp;
use eframe::egui;

fn parse_cli_config() -> RpcConfig {
    let mut cfg = RpcConfig::load_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    for arg in args {
        if let Some(v) = arg.strip_prefix("--datadir=") {
            cfg.datadir = v.to_string();
        } else if let Some(v) = arg.strip_prefix("--chain=") {
            cfg.chain = Chain::from_chain_name(v);
            cfg.port = cfg.chain.default_rpc_port();
        } else if arg == "--signet" {
            cfg.chain = Chain::Signet;
            cfg.port = cfg.chain.default_rpc_port();
        } else if arg == "--testnet4" {
            cfg.chain = Chain::Testnet4;
            cfg.port = cfg.chain.default_rpc_port();
        } else if arg == "--regtest" {
            cfg.chain = Chain::Regtest;
            cfg.port = cfg.chain.default_rpc_port();
        } else if let Some(v) = arg.strip_prefix("--rpchost=") {
            cfg.host = v.to_string();
        } else if let Some(v) = arg.strip_prefix("--rpcport=") {
            if let Ok(p) = v.parse::<u16>() {
                cfg.port = p;
            }
        } else if let Some(v) = arg.strip_prefix("--rpcuser=") {
            cfg.username = v.to_string();
            cfg.use_cookie = false;
        } else if arg.starts_with("--rpcpassword=") || arg == "--rpcpassword" {
            eprintln!(
                "[bmc-gui] WARNING: --rpcpassword CLI argument is disabled for security (exposes secrets in process list). Use local .cookie auth or enter the RPC password in Node & Connection."
            );
        } else if arg == "--allow-insecure-remote-rpc" {
            cfg.allow_insecure_remote_http = true;
        }
    }
    cfg
}

fn main() -> eframe::Result<()> {
    let cfg = parse_cli_config();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Bitcoin Machine Code (bmc) - Wallet & Node")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Bitcoin Machine Code (bmc)",
        native_options,
        Box::new(move |cc| Ok(Box::new(BmcApp::new(cc, cfg)))),
    )
}
