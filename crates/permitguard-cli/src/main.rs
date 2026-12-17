//! PermitGuard CLI entrypoint:
//! - `permitguard proxy --port 8545`
//! - `permitguard demo <bybit|eip7702|permit2|solana_clock> [--redacted] [--svg]`
//! - `permitguard inspect <file.json>`
//! - `permitguard mcp`

mod mcp;
mod proxy;

use clap::{Parser, Subcommand};
use permitguard_core::invariants::FirewallPolicy;
use permitguard_core::prefetch::CacheTier;
use permitguard_core::{
    demo_bybit_safe_hijack, demo_permit2_batch_drain, demo_solana_clock_toctou,
    demo_tradertraitor_eip7702, evaluate_firewall, EvaluationRequest,
};
use std::fs;

#[derive(Parser)]
#[command(
    name = "permitguard",
    version = "1.0.0",
    about = "Non-custodial sub-50ms EVM/SVM transaction & AI-agent blast-radius firewall"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the local JSON-RPC 2.0 firewall proxy
    Proxy {
        #[arg(long, default_value_t = 8545)]
        port: u16,
        #[arg(long, default_value_t = 100)]
        max_slippage_bps: u64,
    },
    /// Run one of the 4 canonical live exploit demos
    Demo {
        /// Demo name: bybit | eip7702 | permit2 | solana_clock
        name: String,
        #[arg(long)]
        redacted: bool,
        #[arg(long)]
        svg: bool,
    },
    /// Inspect an EvaluationRequest JSON file locally
    Inspect {
        path: String,
        #[arg(long)]
        redacted: bool,
    },
    /// Start the Model Context Protocol (MCP) JSON-RPC stdio server
    Mcp,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Proxy {
            port,
            max_slippage_bps,
        } => {
            let mut policy = FirewallPolicy::default();
            policy.max_slippage_bps = max_slippage_bps;
            if let Err(e) = proxy::run_proxy_server(port, policy).await {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Demo {
            name,
            redacted,
            svg,
        } => {
            let req = match name.as_str() {
                "bybit" => demo_bybit_safe_hijack(),
                "eip7702" => demo_tradertraitor_eip7702(),
                "permit2" => demo_permit2_batch_drain(),
                "solana_clock" => demo_solana_clock_toctou(),
                other => {
                    eprintln!("Unknown demo '{}'. Use: bybit | eip7702 | permit2 | solana_clock", other);
                    std::process::exit(2);
                }
            };
            match evaluate_firewall(&req, CacheTier::LmdbCli) {
                Ok(resp) => {
                    if svg {
                        if redacted {
                            println!("{}", resp.redacted_svg_card);
                        } else {
                            println!("{}", resp.svg_safety_card);
                        }
                    } else if redacted {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&resp.redacted_receipt).unwrap()
                        );
                    } else {
                        println!("{}", serde_json::to_string_pretty(&resp.receipt).unwrap());
                    }
                }
                Err(e) => {
                    eprintln!("Evaluation error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Inspect { path, redacted } => {
            let content = fs::read_to_string(&path).unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {}", path, e);
                std::process::exit(1);
            });
            let req: EvaluationRequest = serde_json::from_str(&content).unwrap_or_else(|e| {
                eprintln!("Invalid EvaluationRequest JSON: {}", e);
                std::process::exit(1);
            });
            match evaluate_firewall(&req, CacheTier::LmdbCli) {
                Ok(resp) => {
                    let target = if redacted {
                        &resp.redacted_receipt
                    } else {
                        &resp.receipt
                    };
                    println!("{}", serde_json::to_string_pretty(target).unwrap());
                }
                Err(e) => {
                    eprintln!("Evaluation error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Mcp => {
            if let Err(e) = mcp::run_mcp_stdio() {
                eprintln!("MCP server error: {}", e);
                std::process::exit(1);
            }
        }
    }
}
