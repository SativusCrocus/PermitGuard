//! Private Relay Routing: Flashbots Protect (`maxBlockNumber = pinned_block + 2`),
//! MEV Blocker (`/noreverts`, `/fullprivacy`), and Solana Jito + Lighthouse assertions.

use crate::invariants::Verdict;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EvmRelayPreference {
    FlashbotsProtect,
    MevBlockerNoReverts,
    MevBlockerFullPrivacy,
}

impl Default for EvmRelayPreference {
    fn default() -> Self {
        Self::FlashbotsProtect
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LighthouseAssertion {
    pub instruction: String, // "AssertAccountInfo" | "AssertTokenAccount"
    pub target_account: String,
    pub min_post_lamports_or_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateRelayRoute {
    pub broadcast_allowed: bool,
    pub signature_status: String, // "SIGNATURE NEVER PRODUCED" | "READY_FOR_PRIVATE_RELAY"
    pub relay_name: String,
    pub endpoint_url: String,
    pub rpc_method: String,
    pub pinned_block_or_slot: u64,
    pub max_block_number: Option<u64>,
    pub lighthouse_assertions: Vec<LighthouseAssertion>,
    pub payload_template: serde_json::Value,
}

pub fn build_private_relay_route(
    verdict: Verdict,
    is_solana: bool,
    pinned_block_or_slot: u64,
    sender: &str,
    evm_pref: EvmRelayPreference,
) -> PrivateRelayRoute {
    if verdict == Verdict::BLOCK {
        return PrivateRelayRoute {
            broadcast_allowed: false,
            signature_status: "SIGNATURE NEVER PRODUCED".to_string(),
            relay_name: "BLOCKED_BY_PERMITGUARD".to_string(),
            endpoint_url: "none://blocked".to_string(),
            rpc_method: "NONE".to_string(),
            pinned_block_or_slot,
            max_block_number: None,
            lighthouse_assertions: Vec::new(),
            payload_template: serde_json::json!({
                "blocked": true,
                "reason": "Hard-fail invariant violated; signing & broadcast suppressed"
            }),
        };
    }

    if is_solana {
        let assertions = vec![
            LighthouseAssertion {
                instruction: "AssertAccountInfo".to_string(),
                target_account: sender.to_string(),
                min_post_lamports_or_tokens: 1,
            },
            LighthouseAssertion {
                instruction: "AssertTokenAccount".to_string(),
                target_account: format!("ATA({})", sender),
                min_post_lamports_or_tokens: 1,
            },
        ];
        return PrivateRelayRoute {
            broadcast_allowed: true,
            signature_status: "READY_FOR_PRIVATE_RELAY".to_string(),
            relay_name: "Jito Staked Bundle + Solana Lighthouse".to_string(),
            endpoint_url: "https://mainnet.block-engine.jito.wtf/api/v1/bundles".to_string(),
            rpc_method: "sendBundle".to_string(),
            pinned_block_or_slot,
            max_block_number: Some(pinned_block_or_slot + 2),
            lighthouse_assertions: assertions.clone(),
            payload_template: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "sendBundle",
                "params": [[
                    "<SIGNED_TX_WITH_LIGHTHOUSE_ASSERT_ACCOUNT_INFO_AND_ASSERT_TOKEN_ACCOUNT>"
                ]],
                "lighthouse_program": "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95",
                "assertions": assertions
            }),
        };
    }

    let max_block = pinned_block_or_slot.saturating_add(2);
    match evm_pref {
        EvmRelayPreference::FlashbotsProtect => PrivateRelayRoute {
            broadcast_allowed: true,
            signature_status: "READY_FOR_PRIVATE_RELAY".to_string(),
            relay_name: "Flashbots Protect".to_string(),
            endpoint_url: "https://rpc.flashbots.net/fast".to_string(),
            rpc_method: "eth_sendPrivateTransaction".to_string(),
            pinned_block_or_slot,
            max_block_number: Some(max_block),
            lighthouse_assertions: Vec::new(),
            payload_template: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_sendPrivateTransaction",
                "params": [{
                    "tx": "<SIGNED_RAW_TX>",
                    "maxBlockNumber": format!("0x{:x}", max_block),
                    "preferences": { "fast": true, "privacy": { "hints": ["hash"] } }
                }]
            }),
        },
        EvmRelayPreference::MevBlockerNoReverts => PrivateRelayRoute {
            broadcast_allowed: true,
            signature_status: "READY_FOR_PRIVATE_RELAY".to_string(),
            relay_name: "MEV Blocker (/noreverts)".to_string(),
            endpoint_url: "https://rpc.mevblocker.io/noreverts".to_string(),
            rpc_method: "eth_sendRawTransaction".to_string(),
            pinned_block_or_slot,
            max_block_number: Some(max_block),
            lighthouse_assertions: Vec::new(),
            payload_template: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_sendRawTransaction",
                "params": ["<SIGNED_RAW_TX>"]
            }),
        },
        EvmRelayPreference::MevBlockerFullPrivacy => PrivateRelayRoute {
            broadcast_allowed: true,
            signature_status: "READY_FOR_PRIVATE_RELAY".to_string(),
            relay_name: "MEV Blocker (/fullprivacy)".to_string(),
            endpoint_url: "https://rpc.mevblocker.io/fullprivacy".to_string(),
            rpc_method: "eth_sendRawTransaction".to_string(),
            pinned_block_or_slot,
            max_block_number: Some(max_block),
            lighthouse_assertions: Vec::new(),
            payload_template: serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_sendRawTransaction",
                "params": ["<SIGNED_RAW_TX>"]
            }),
        },
    }
}
