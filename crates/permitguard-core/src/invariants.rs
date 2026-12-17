//! Five Hard-Fail (`BLOCK`) Invariant Gates (`INV-01` .. `INV-05`) with 4-point Temporal Fuzz Matrix.

use crate::crypto::{decode_hex, normalize_hex, parse_multisend_strict};
use crate::envelopes::{execute_envelope, EnvelopeContext, FirewallEnvelope};
use crate::vm::{
    BlockEnv, CacheDb, ExecutionTrace, ERC1967_ADMIN_SLOT, ERC1967_BEACON_SLOT,
    ERC1967_IMPLEMENTATION_SLOT, SAFE_FALLBACK_HANDLER_SLOT, SAFE_GUARD_SLOT,
    SAFE_MASTER_COPY_SLOT, SAFE_OWNERS_SLOT, SAFE_OWNER_COUNT_SLOT, SAFE_THRESHOLD_SLOT,
};
use serde::{Deserialize, Serialize};

/// Canonical Safe `MultiSendCallOnly` deployments allowed under `INV-03`.
pub const CANONICAL_MULTISEND_CALL_ONLY: [&str; 3] = [
    "0x40a2accbd92bca938b02010e17a5b8929b49130d",
    "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",
    "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallPolicy {
    /// Max allowed slippage in basis points (default: 100 bps = 1.0%)
    pub max_slippage_bps: u64,
    /// Allowlisted EIP-7702 delegates (e.g. audited MetaMask/Coinbase/Safe 7702 delegates)
    pub eip7702_delegate_allowlist: Vec<String>,
    /// Hardware 2FA admin mode unlocks `INV-02` authority-slot mutations
    pub hardware_2fa_admin_mode: bool,
    /// Max USD blast radius before blocking autonomous AI-agent calls (0 = disabled)
    pub max_agent_blast_radius_usd: f64,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self {
            max_slippage_bps: 100,
            eip7702_delegate_allowlist: vec![
                "0x75cf11467937ce3f2f357ce24ffc3dbf8fd5c226".to_string(),
            ],
            hardware_2fa_admin_mode: false,
            max_agent_blast_radius_usd: 50_000.0,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    ALLOW,
    ATTENUATE,
    BLOCK,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantFinding {
    pub id: String,       // "INV-01" .. "INV-05" or "PARITY"
    pub code: String,     // e.g. "CRITICAL_TOCTOU_TRAP", "BYBIT_DELEGATECALL_VIOLATION"
    pub severity: String, // "BLOCK" | "ATTENUATE" | "PASS"
    pub message: String,
    pub remediated_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemporalFuzzPoint {
    pub label: String,
    pub block_or_slot: u64,
    pub timestamp: u64,
    pub coinbase: String,
    pub state_digest: String,
    pub outgoing_usd: f64,
    pub diverged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantEvaluation {
    pub verdict: Verdict,
    pub findings: Vec<InvariantFinding>,
    pub temporal_fuzz_runs: u8,
    pub temporal_diverged: bool,
    pub temporal_fuzz_matrix: Vec<TemporalFuzzPoint>,
    pub amm_perturbed_reverted: Option<bool>,
}

fn is_authority_slot(slot: &str) -> bool {
    let norm = normalize_hex(slot);
    matches!(
        norm.as_str(),
        SAFE_MASTER_COPY_SLOT
            | ERC1967_IMPLEMENTATION_SLOT
            | ERC1967_ADMIN_SLOT
            | ERC1967_BEACON_SLOT
            | SAFE_OWNERS_SLOT
            | SAFE_OWNER_COUNT_SLOT
            | SAFE_THRESHOLD_SLOT
            | SAFE_FALLBACK_HANDLER_SLOT
            | SAFE_GUARD_SLOT
    )
}

/// Evaluates all 5 hard-fail (`BLOCK`) invariant gates + envelope parity checks + 4-point RAM fuzz matrix.
pub fn evaluate_invariants(
    envelope: &FirewallEnvelope,
    base_db: &CacheDb,
    base_env: &BlockEnv,
    base_trace: &ExecutionTrace,
    ctx: &EnvelopeContext,
    policy: &FirewallPolicy,
) -> InvariantEvaluation {
    let mut findings = Vec::new();
    let mut blocked = false;
    let mut attenuated = false;
    let mut amm_perturbed_reverted = None;

    for err in &ctx.parity_errors {
        blocked = true;
        findings.push(InvariantFinding {
            id: "PARITY".to_string(),
            code: "ENVELOPE_PARITY_FAILURE".to_string(),
            severity: "BLOCK".to_string(),
            message: err.clone(),
            remediated_action: None,
        });
    }

    // -------------------------------------------------------------------------
    // INV-01: Asymmetric Balance Blast-Radius & Reorg-Proof Slippage Floor
    // -------------------------------------------------------------------------
    if let FirewallEnvelope::EthSendTransaction(tx) = envelope {
        if let Some(swap) = &tx.swap {
            if base_trace.simulated_out_amount > swap.amount_in {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-01".to_string(),
                    code: "FEE_ON_TRANSFER_DRAIN".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "Outgoing asset {} exceeded declared input {} (0% upward tolerance violated)",
                        base_trace.simulated_out_amount, swap.amount_in
                    ),
                    remediated_action: None,
                });
            }

            let min_policy_out = base_trace
                .simulated_in_amount
                .saturating_mul(10_000u128.saturating_sub(policy.max_slippage_bps as u128))
                / 10_000;
            let floor = swap.amount_out_min.max(min_policy_out);

            if swap.amount_out_min == 0 {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-01".to_string(),
                    code: "ZERO_SLIPPAGE_FLOOR".to_string(),
                    severity: "BLOCK".to_string(),
                    message: "calldata amountOutMin == 0; unprotected against sandwich/MEV drain"
                        .to_string(),
                    remediated_action: Some(format!("Set amountOutMin >= {}", min_policy_out)),
                });
            } else if base_trace.simulated_in_amount < floor {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-01".to_string(),
                    code: "SLIPPAGE_FLOOR_BREACH".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "Simulated swap output {} below required floor {}",
                        base_trace.simulated_in_amount, floor
                    ),
                    remediated_action: None,
                });
            }

            // Perturb target AMM pool slot0/reserves by -10% in revm CacheDB and assert on-chain revert
            let mut perturbed_db = base_db.clone();
            perturbed_db.perturb_amm_pools_minus_10pct();
            let (perturbed_trace, _) = execute_envelope(envelope, &perturbed_db, base_env, 0);
            let did_revert = !perturbed_trace.success;
            amm_perturbed_reverted = Some(did_revert);

            if !did_revert {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-01".to_string(),
                    code: "REORG_SLIPPAGE_NO_REVERT".to_string(),
                    severity: "BLOCK".to_string(),
                    message: "Under -10% AMM slot0/reserve perturbation, tx did NOT revert on-chain"
                        .to_string(),
                    remediated_action: None,
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // INV-02: Authority-Slot Immutability
    // -------------------------------------------------------------------------
    if !policy.hardware_2fa_admin_mode {
        for sstore in &base_trace.sstores {
            if is_authority_slot(&sstore.slot) {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-02".to_string(),
                    code: "AUTHORITY_SLOT_MUTATION".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "Blocked SSTORE mutating authority slot {} on {} (requires hardware 2FA admin mode)",
                        sstore.slot, sstore.contract
                    ),
                    remediated_action: None,
                });
            }
        }

        if base_trace.solana_authority_mutated {
            blocked = true;
            findings.push(InvariantFinding {
                id: "INV-02".to_string(),
                code: "SOLANA_BPF_AUTHORITY_MUTATION".to_string(),
                severity: "BLOCK".to_string(),
                message: "Blocked Solana BPFLoaderUpgradeable authority mutation".to_string(),
                remediated_action: None,
            });
        }

        let allowlist_norm: Vec<String> = policy
            .eip7702_delegate_allowlist
            .iter()
            .map(|a| normalize_hex(a))
            .collect();

        for (eoa, delegate) in &base_trace.eip7702_delegations {
            if !allowlist_norm.contains(&normalize_hex(delegate)) {
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-02".to_string(),
                    code: "EIP7702_UNTRUSTED_DELEGATE".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "Blocked EIP-7702 0xef0100 delegation from {} to non-allowlisted delegate {}",
                        eoa, delegate
                    ),
                    remediated_action: Some(
                        "Add audited delegate address to policy.eip7702_delegate_allowlist or enable Hardware 2FA Admin Mode"
                            .to_string(),
                    ),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // INV-03: Bybit DELEGATECALL Rule
    // -------------------------------------------------------------------------
    for dc in &base_trace.delegate_calls {
        let target = normalize_hex(&dc.target);
        if !CANONICAL_MULTISEND_CALL_ONLY.contains(&target.as_str()) {
            blocked = true;
            findings.push(InvariantFinding {
                id: "INV-03".to_string(),
                code: "BYBIT_DELEGATECALL_VIOLATION".to_string(),
                severity: "BLOCK".to_string(),
                message: format!(
                    "Blocked DELEGATECALL from {} to non-canonical target {} (only MultiSendCallOnly allowed)",
                    dc.caller, target
                ),
                remediated_action: None,
            });
        } else {
            match decode_hex(&dc.calldata_hex).and_then(|bytes| parse_multisend_strict(&bytes)) {
                Ok(subcalls) => {
                    for (idx, sc) in subcalls.iter().enumerate() {
                        if sc.operation != 0 {
                            blocked = true;
                            findings.push(InvariantFinding {
                                id: "INV-03".to_string(),
                                code: "MULTISEND_NESTED_DELEGATECALL".to_string(),
                                severity: "BLOCK".to_string(),
                                message: format!(
                                    "Blocked MultiSendCallOnly sub-call #{} with op={} (expected op=0 CALL)",
                                    idx, sc.operation
                                ),
                                remediated_action: None,
                            });
                        }
                    }
                }
                Err(framing_err) => {
                    blocked = true;
                    findings.push(InvariantFinding {
                        id: "INV-03".to_string(),
                        code: "MULTISEND_ABI_FRAMING_ERROR".to_string(),
                        severity: "BLOCK".to_string(),
                        message: format!("Blocked malformed MultiSendCallOnly payload: {}", framing_err),
                        remediated_action: None,
                    });
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // INV-04: Latent Permit & Session-Key Bounds
    // -------------------------------------------------------------------------
    if let Some(cid) = ctx.permit_chain_id {
        if cid == 0 {
            blocked = true;
            findings.push(InvariantFinding {
                id: "INV-04".to_string(),
                code: "PERMIT_ZERO_CHAIN_ID".to_string(),
                severity: "BLOCK".to_string(),
                message: "Blocked permit/permission omitting chainId (chainId == 0; cross-chain replay risk)".to_string(),
                remediated_action: None,
            });
        }
    }

    if ctx.permit_max_approval_detected {
        blocked = true;
        findings.push(InvariantFinding {
            id: "INV-04".to_string(),
            code: "UNBOUNDED_PERMIT_APPROVAL".to_string(),
            severity: "BLOCK".to_string(),
            message: format!(
                "Blocked uint160.max/uint256.max Permit2/EIP-2612 approval (latent blast radius: ${:.2})",
                base_trace.total_outgoing_usd
            ),
            remediated_action: Some("Attenuate permit amount to exact spend + <= 30d expiry".to_string()),
        });
    }

    if ctx.permit_exceeds_30d_expiry {
        if ctx.is_adjustment_allowed && !ctx.erc7715_missing_allowlist && !ctx.permit_max_approval_detected {
            attenuated = true;
            findings.push(InvariantFinding {
                id: "INV-04".to_string(),
                code: "PERMIT_EXPIRY_AUTO_ATTENUATED".to_string(),
                severity: "ATTENUATE".to_string(),
                message: "ERC-7715 expiry exceeded 30 days; auto-attenuated to 30d via isAdjustmentAllowed=true".to_string(),
                remediated_action: Some(format!("Set expiry = {}", base_env.timestamp + 30 * 86_400)),
            });
        } else {
            blocked = true;
            findings.push(InvariantFinding {
                id: "INV-04".to_string(),
                code: "PERMIT_EXPIRY_EXCEEDS_30D".to_string(),
                severity: "BLOCK".to_string(),
                message: "Blocked permit/session-key with expiry > 30 days or missing expiry".to_string(),
                remediated_action: None,
            });
        }
    }

    if ctx.erc7715_missing_expiry || ctx.erc7715_missing_allowlist {
        if ctx.is_adjustment_allowed && !ctx.erc7715_missing_allowlist {
            attenuated = true;
            findings.push(InvariantFinding {
                id: "INV-04".to_string(),
                code: "ERC7715_EXPIRY_ATTENUATED".to_string(),
                severity: "ATTENUATE".to_string(),
                message: "Injected 24h expiry into ERC-7715 grant (isAdjustmentAllowed=true)".to_string(),
                remediated_action: Some(format!("expiry={}", base_env.timestamp + 86_400)),
            });
        } else {
            blocked = true;
            findings.push(InvariantFinding {
                id: "INV-04".to_string(),
                code: "ERC7715_UNBOUNDED_SESSION".to_string(),
                severity: "BLOCK".to_string(),
                message: format!(
                    "Blocked ERC-7715 permission missing explicit expiry ({}) or target allowlist ({})",
                    ctx.erc7715_missing_expiry, ctx.erc7715_missing_allowlist
                ),
                remediated_action: None,
            });
        }
    }

    // -------------------------------------------------------------------------
    // INV-05: Zero-RPC Multi-Point Temporal Fuzzing (4x in RAM <3ms)
    // -------------------------------------------------------------------------
    let mut temporal_diverged = false;
    let mut temporal_fuzz_matrix = Vec::with_capacity(4);
    let fuzz_runs: u8 = 4;

    if ctx.is_solana {
        for &warp in &[1u64, 30, 75, 150] {
            let (fuzzed, _) = execute_envelope(envelope, base_db, base_env, warp);
            let diverged = fuzzed.state_digest != base_trace.state_digest;
            temporal_fuzz_matrix.push(TemporalFuzzPoint {
                label: format!("Clock +{} slots", warp),
                block_or_slot: base_env.number.saturating_add(warp),
                timestamp: base_env.timestamp.saturating_add(warp / 2),
                coinbase: base_env.coinbase.clone(),
                state_digest: fuzzed.state_digest.clone(),
                outgoing_usd: (fuzzed.total_outgoing_usd * 100.0).round() / 100.0,
                diverged,
            });
            if diverged && !temporal_diverged {
                temporal_diverged = true;
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-05".to_string(),
                    code: "CRITICAL_TOCTOU_TRAP".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "Solana Clock-flip drainer detected at +{} slots: outgoing blast radius jumped from ${:.2} to ${:.2}",
                        warp, base_trace.total_outgoing_usd, fuzzed.total_outgoing_usd
                    ),
                    remediated_action: None,
                });
            }
        }
    } else {
        let fuzz_envs = [
            (
                "block+1, T+12s",
                BlockEnv {
                    number: base_env.number + 1,
                    timestamp: base_env.timestamp + 12,
                    coinbase: base_env.coinbase.clone(),
                    chain_id: base_env.chain_id,
                },
            ),
            (
                "block+25, T+300s",
                BlockEnv {
                    number: base_env.number + 25,
                    timestamp: base_env.timestamp + 300,
                    coinbase: base_env.coinbase.clone(),
                    chain_id: base_env.chain_id,
                },
            ),
            (
                "mutated coinbase",
                BlockEnv {
                    number: base_env.number,
                    timestamp: base_env.timestamp,
                    coinbase: "0x111111111111111111111111111111111111dead".to_string(),
                    chain_id: base_env.chain_id,
                },
            ),
            (
                "block+25, T+300s, coinbase",
                BlockEnv {
                    number: base_env.number + 25,
                    timestamp: base_env.timestamp + 300,
                    coinbase: "0x111111111111111111111111111111111111dead".to_string(),
                    chain_id: base_env.chain_id,
                },
            ),
        ];

        for (label, fenv) in &fuzz_envs {
            let (fuzzed, _) = execute_envelope(envelope, base_db, fenv, 0);
            let diverged = fuzzed.state_digest != base_trace.state_digest;
            temporal_fuzz_matrix.push(TemporalFuzzPoint {
                label: (*label).to_string(),
                block_or_slot: fenv.number,
                timestamp: fenv.timestamp,
                coinbase: fenv.coinbase.clone(),
                state_digest: fuzzed.state_digest.clone(),
                outgoing_usd: (fuzzed.total_outgoing_usd * 100.0).round() / 100.0,
                diverged,
            });
            if diverged && !temporal_diverged {
                temporal_diverged = true;
                blocked = true;
                findings.push(InvariantFinding {
                    id: "INV-05".to_string(),
                    code: "CRITICAL_TOCTOU_TRAP".to_string(),
                    severity: "BLOCK".to_string(),
                    message: format!(
                        "State divergence detected under temporal fuzz ({}): outgoing ${:.2} -> ${:.2}",
                        label, base_trace.total_outgoing_usd, fuzzed.total_outgoing_usd
                    ),
                    remediated_action: None,
                });
            }
        }
    }

    let verdict = if blocked {
        Verdict::BLOCK
    } else if attenuated {
        Verdict::ATTENUATE
    } else {
        Verdict::ALLOW
    };

    InvariantEvaluation {
        verdict,
        findings,
        temporal_fuzz_runs: fuzz_runs,
        temporal_diverged,
        temporal_fuzz_matrix,
        amm_perturbed_reverted,
    }
}
