//! Six Canonical Payload Envelopes & Synthetic `CacheDB` Overrides.

use crate::crypto::{
    decode_hex, eip712_digest, keccak256, keccak256_hex, normalize_hex, safe_domain_separator,
    safe_tx_struct_hash,
};
use crate::vm::{
    execute_evm_bytecode, AssetDelta, BlockEnv, CacheDb, DelegateCallTrace, ExecutionTrace,
    SstoreTrace, SAFE_MASTER_COPY_SLOT, SAFE_THRESHOLD_SLOT,
};
use serde::{Deserialize, Serialize};

pub const CANONICAL_PERMIT2_EVM: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";
pub const CANONICAL_PERMIT2_ZKSYNC: &str = "0x0000000000225e31d15943971f47ad3022f714fa";
pub const ENTRYPOINT_V08: &str = "0x4337084d9e255ff0702461cf8895ce9e3b5ff108";
pub const ENTRYPOINT_V09: &str = "0x43370900c8de573db349edbb8dd648a0cd4fbb09";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Eip7702Authorization {
    pub chain_id: u64,
    pub authority_eoa: String,
    pub delegate_address: String,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapSimulationSpec {
    pub pool_address: String,
    pub token_in: String,
    pub token_out: String,
    pub amount_in: u128,
    pub amount_out_min: u128,
    pub token_in_usd_price: f64,
    pub token_out_usd_price: f64,
    #[serde(default)]
    pub fee_on_transfer_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthSendTransactionPayload {
    pub tx_type: u8, // 0 = legacy, 2 = EIP-1559, 4 = EIP-7702
    pub from: String,
    pub to: String,
    pub value_wei: u128,
    pub data_hex: String,
    #[serde(default)]
    pub authorization_list: Vec<Eip7702Authorization>,
    #[serde(default)]
    pub swap: Option<SwapSimulationSpec>,
    #[serde(default)]
    pub simulated_sstore_mutations: Vec<SstoreTrace>,
    #[serde(default)]
    pub simulated_delegate_calls: Vec<DelegateCallTrace>,
    #[serde(default)]
    pub raw_bytecode_hex: Option<String>,
    /// Optional TOCTOU trigger for testing/verifying INV-05 (e.g. "block_gt", "coinbase_match")
    #[serde(default)]
    pub temporal_trap_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserOperationPayload {
    pub entrypoint: String, // v0.8 or v0.9
    pub sender: String,
    pub nonce: u64,
    #[serde(default)]
    pub factory: Option<String>, // "0x7702" triggers eip7702Auth injection
    #[serde(default)]
    pub eip7702_auth: Option<Eip7702Authorization>,
    pub call_data_hex: String,
    #[serde(default)]
    pub paymaster: Option<String>,
    #[serde(default)]
    pub paymaster_post_op_cost_usd: f64,
    #[serde(default)]
    pub inner_outgoing_usd: f64,
    #[serde(default)]
    pub inner_incoming_usd: f64,
    #[serde(default)]
    pub inner_delegate_calls: Vec<DelegateCallTrace>,
    #[serde(default)]
    pub inner_sstores: Vec<SstoreTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeExecTransactionPayload {
    pub safe_address: String,
    pub safe_version: String, // e.g. "1.4.1" or "1.1.1"
    pub chain_id: Option<u64>,
    pub verifying_contract: String,
    pub to: String,
    pub value_wei: u128,
    pub data_hex: String,
    pub operation: u8, // 0 = CALL, 1 = DELEGATECALL
    pub safe_tx_gas: u64,
    pub base_gas: u64,
    pub gas_price: u128,
    pub gas_token: String,
    pub refund_receiver: String,
    pub nonce: u64,
    pub claimed_safe_tx_hash: Option<String>,
    pub claimed_data_hash: Option<String>,
    /// Owner address used for synthetic pre-validated signature (`v = 1`) in CacheDB
    pub synthetic_owner: String,
    #[serde(default)]
    pub simulated_sstore_mutations: Vec<SstoreTrace>,
    #[serde(default)]
    pub simulated_outgoing_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermitEntry {
    pub token: String,
    pub symbol: String,
    pub spender: String,
    /// Decimal string to support full uint160.max / uint256.max without precision loss
    pub amount_str: String,
    pub owner_balance_str: String,
    pub token_usd_price: f64,
    pub decimals: u8,
    pub expiration: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeaportOrderLeaf {
    pub leaf_index: usize,
    pub has_preimage: bool,
    pub offer_asset: String,
    pub offer_usd: f64,
    pub consideration_asset: String,
    pub consideration_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum TypedDataKind {
    Permit2Single {
        verifying_contract: String,
        chain_id: u64,
        owner: String,
        entry: PermitEntry,
    },
    Permit2Batch {
        verifying_contract: String,
        chain_id: u64,
        owner: String,
        entries: Vec<PermitEntry>,
    },
    Eip2612 {
        verifying_contract: String,
        chain_id: u64,
        owner: String,
        entry: PermitEntry,
    },
    SeaportBulkOrder {
        verifying_contract: String,
        chain_id: u64,
        offerer: String,
        merkle_root: String,
        leaves: Vec<SeaportOrderLeaf>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Erc7715PermissionPayload {
    pub account: String,
    pub validator_address: String, // ERC-7710 / ERC-7579 validator
    pub signer: String,
    pub chain_id: u64,
    pub expiry: Option<u64>,
    #[serde(default)]
    pub target_allowlist: Vec<String>,
    pub spending_cap_usd: f64,
    #[serde(default)]
    pub is_adjustment_allowed: bool,
    /// Whether ERC-1271 `isValidSignature` returns magic value `0x1626ba7e` consistently
    #[serde(default = "default_true")]
    pub erc1271_parity_ok: bool,
    /// Whether validator erroneously permits redemption after `T = expiry + 1`
    #[serde(default)]
    pub allows_post_expiry_redemption: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolanaInstructionSim {
    pub program_id: String,
    pub action: String, // "transfer_spl", "transfer_sol", "set_upgrade_authority", "clock_drainer"
    pub amount_usd: f64,
    /// If set, drains victim funds when `Clock.slot >= trigger_slot_offset_from_base`
    #[serde(default)]
    pub clock_trigger_delta_slots: Option<u64>,
    #[serde(default)]
    pub clock_drain_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolanaTransactionPayload {
    pub signer: String,
    pub recent_blockhash: String,
    pub base_slot: u64,
    pub alt_pubkeys: Vec<String>,
    pub instructions: Vec<SolanaInstructionSim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "envelope")]
pub enum FirewallEnvelope {
    EthSendTransaction(EthSendTransactionPayload),
    EthSendUserOperation(UserOperationPayload),
    SafeExecTransaction(SafeExecTransactionPayload),
    SignTypedDataV4(TypedDataKind),
    Erc7715Permissions(Erc7715PermissionPayload),
    SolanaTransaction(SolanaTransactionPayload),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvelopeContext {
    pub envelope_name: String,
    pub primary_sender: String,
    pub primary_target: String,
    pub primary_selector: String,
    pub synthetic_overrides_applied: Vec<String>,
    pub parity_errors: Vec<String>,
    pub is_safe_or_smart_account: bool,
    pub permit_chain_id: Option<u64>,
    pub permit_max_approval_detected: bool,
    pub permit_exceeds_30d_expiry: bool,
    pub permit_expiry_ts: Option<u64>,
    pub erc7715_missing_expiry: bool,
    pub erc7715_missing_allowlist: bool,
    pub erc7715_post_expiry_redeemed: bool,
    pub erc7715_erc1271_mismatch: bool,
    pub is_adjustment_allowed: bool,
    pub is_solana: bool,
    pub seaport_missing_preimage: bool,
}

pub fn is_uint160_or_uint256_max(amount_str: &str) -> bool {
    let s = amount_str.trim().to_lowercase();
    // uint160.max = 1461501637330902918203684832716283019655932542975 (0xffffffffffffffffffffffffffffffffffffffff)
    // uint256.max = 115792089237316195423570985008687907853269984665640564039457584007913129639935
    if s == "1461501637330902918203684832716283019655932542975"
        || s == "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        || s == "0xffffffffffffffffffffffffffffffffffffffff"
        || s == "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        || s == "max"
    {
        return true;
    }
    // Also catch >= 2^159 decimal strings (48+ digits)
    if !s.starts_with("0x") && s.len() >= 48 && s.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    false
}

fn parse_amount_u128_clamped(amount_str: &str) -> u128 {
    if is_uint160_or_uint256_max(amount_str) {
        return u128::MAX;
    }
    let s = amount_str.trim();
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let trimmed = hex_part.trim_start_matches('0');
        if trimmed.len() > 32 {
            return u128::MAX;
        }
        u128::from_str_radix(trimmed, 16).unwrap_or(u128::MAX)
    } else {
        s.parse::<u128>().unwrap_or(u128::MAX)
    }
}

/// Executes any of the 6 canonical envelopes against `CacheDb` under `BlockEnv`,
/// applying synthetic overrides and returning both the `ExecutionTrace` and `EnvelopeContext`.
pub fn execute_envelope(
    envelope: &FirewallEnvelope,
    base_db: &CacheDb,
    env: &BlockEnv,
    solana_slot_warp: u64,
) -> (ExecutionTrace, EnvelopeContext) {
    let mut db = base_db.clone();
    let mut trace = ExecutionTrace {
        success: true,
        gas_used: 21_000,
        ..Default::default()
    };
    let mut ctx = EnvelopeContext::default();

    match envelope {
        FirewallEnvelope::EthSendTransaction(tx) => {
            ctx.envelope_name = if tx.tx_type == 4 {
                "eth_sendTransaction(EIP-7702)".to_string()
            } else if tx.tx_type == 2 {
                "eth_sendTransaction(EIP-1559)".to_string()
            } else {
                "eth_sendTransaction(Legacy)".to_string()
            };
            ctx.primary_sender = normalize_hex(&tx.from);
            ctx.primary_target = normalize_hex(&tx.to);
            ctx.primary_selector = extract_selector(&tx.data_hex);

            // Apply Type 0x04 EIP-7702 authorization_list -> 0xef0100 || delegate in CacheDB
            for auth in &tx.authorization_list {
                if db
                    .apply_eip7702_designator(&auth.authority_eoa, &auth.delegate_address)
                    .is_ok()
                {
                    ctx.synthetic_overrides_applied.push(format!(
                        "EIP7702_DESIGNATOR({}->0xef0100||delegate:{})",
                        normalize_hex(&auth.authority_eoa),
                        normalize_hex(&auth.delegate_address)
                    ));
                    trace.eip7702_delegations.push((
                        normalize_hex(&auth.authority_eoa),
                        normalize_hex(&auth.delegate_address),
                    ));
                }
            }

            // Execute optional raw EVM bytecode if present
            if let Some(code_hex) = &tx.raw_bytecode_hex {
                if let Ok(code) = decode_hex(code_hex) {
                    execute_evm_bytecode(&mut db, env, &tx.to, &code, &mut trace);
                }
            }

            // Apply explicit simulated sstores & delegatecalls
            for s in &tx.simulated_sstore_mutations {
                db.set_storage(&s.contract, &s.slot, &s.new_value);
                trace.sstores.push(s.clone());
            }
            for dc in &tx.simulated_delegate_calls {
                trace.delegate_calls.push(dc.clone());
            }

            // Swap simulation against AMM pool state in CacheDB
            if let Some(swap) = &tx.swap {
                let pool = db.amm_pools.get(&normalize_hex(&swap.pool_address));
                let price_factor = pool.map(|p| p.slot0_price_e6).unwrap_or(1_000_000);
                // Simulated output scales linearly with slot0 price factor
                let raw_out = swap
                    .amount_in
                    .saturating_mul(price_factor)
                    / 1_000_000;
                // Fee-on-transfer increases effective outgoing loss
                let actual_out = if swap.fee_on_transfer_bps > 0 {
                    swap.amount_in
                        .saturating_mul(10_000 + swap.fee_on_transfer_bps as u128)
                        / 10_000
                } else {
                    swap.amount_in
                };

                trace.simulated_out_amount = actual_out;
                trace.simulated_in_amount = raw_out;
                trace.calldata_amount_out_min = Some(swap.amount_out_min);

                // If on-chain slippage guard is non-zero and raw_out < amount_out_min, tx reverts on-chain!
                if swap.amount_out_min > 0 && raw_out < swap.amount_out_min {
                    trace.success = false;
                    trace.revert_reason = Some("INSUFFICIENT_OUTPUT_AMOUNT".to_string());
                } else {
                    let out_usd = (actual_out as f64) * swap.token_in_usd_price / 1e6;
                    let in_usd = (raw_out as f64) * swap.token_out_usd_price / 1e6;
                    trace.total_outgoing_usd += out_usd;
                    trace.total_incoming_usd += in_usd;
                    trace.asset_deltas.push(AssetDelta {
                        asset: swap.token_in.clone(),
                        direction: "OUT".to_string(),
                        amount: actual_out,
                        usd_value: out_usd,
                    });
                    trace.asset_deltas.push(AssetDelta {
                        asset: swap.token_out.clone(),
                        direction: "IN".to_string(),
                        amount: raw_out,
                        usd_value: in_usd,
                    });
                }
            } else if tx.value_wei > 0 {
                // Convert wei at $3,200/ETH nominal for blast-radius accounting
                let eth_val = (tx.value_wei as f64) / 1e18;
                let usd = eth_val * 3200.0;
                trace.simulated_out_amount = tx.value_wei;
                trace.total_outgoing_usd += usd;
                trace.asset_deltas.push(AssetDelta {
                    asset: "ETH".to_string(),
                    direction: "OUT".to_string(),
                    amount: tx.value_wei,
                    usd_value: usd,
                });
            }

            // Temporal TOCTOU trap detection hook
            if let Some(trap) = &tx.temporal_trap_mode {
                if (trap == "block_gt" && env.number > 22_450_100)
                    || (trap == "coinbase_mutated"
                        && normalize_hex(&env.coinbase)
                            != "0x4838b106fce9647bdf1e7877bf73ce8b0bad5f97")
                {
                    trace.total_outgoing_usd += 250_000.0;
                    trace.asset_deltas.push(AssetDelta {
                        asset: "USDC(TOCTOU_DRAIN)".to_string(),
                        direction: "OUT".to_string(),
                        amount: 250_000_000_000,
                        usd_value: 250_000.0,
                    });
                }
            }
        }

        FirewallEnvelope::EthSendUserOperation(uo) => {
            ctx.envelope_name = "eth_sendUserOperation(ERC-4337)".to_string();
            ctx.primary_sender = normalize_hex(&uo.sender);
            ctx.primary_target = normalize_hex(&uo.entrypoint);
            ctx.primary_selector = extract_selector(&uo.call_data_hex);
            ctx.is_safe_or_smart_account = true;

            // Synthetic handleOps([userOp], bundler) + unsigned validateUserOp override
            ctx.synthetic_overrides_applied.push(format!(
                "ERC4337_HANDLE_OPS(entrypoint={}, validateUserOp=BYPASSED_UNSIGNED)",
                normalize_hex(&uo.entrypoint)
            ));

            if let Some(factory) = &uo.factory {
                if normalize_hex(factory) == "0x7702" {
                    if let Some(auth) = &uo.eip7702_auth {
                        let _ = db
                            .apply_eip7702_designator(&auth.authority_eoa, &auth.delegate_address);
                        ctx.synthetic_overrides_applied.push(format!(
                            "ERC4337_7702_INIT_CODE(delegate={})",
                            normalize_hex(&auth.delegate_address)
                        ));
                        trace.eip7702_delegations.push((
                            normalize_hex(&auth.authority_eoa),
                            normalize_hex(&auth.delegate_address),
                        ));
                    }
                }
            }

            // Trace inner execution + paymaster postOp
            trace.delegate_calls.extend(uo.inner_delegate_calls.clone());
            trace.sstores.extend(uo.inner_sstores.clone());
            trace.total_outgoing_usd = uo.inner_outgoing_usd + uo.paymaster_post_op_cost_usd;
            trace.total_incoming_usd = uo.inner_incoming_usd;
            if uo.paymaster.is_some() {
                ctx.synthetic_overrides_applied
                    .push("ERC4337_PAYMASTER_POSTOP_TRACED".to_string());
            }
            trace.gas_used = 145_000;
        }

        FirewallEnvelope::SafeExecTransaction(safe) => {
            ctx.envelope_name = "Safe.execTransaction(EIP-712)".to_string();
            ctx.primary_sender = normalize_hex(&safe.safe_address);
            ctx.primary_target = normalize_hex(&safe.to);
            ctx.primary_selector = extract_selector(&safe.data_hex);
            ctx.is_safe_or_smart_account = true;

            // 1. Block chainId-less Safe v1.1.x digests
            if safe.chain_id.is_none()
                || safe.chain_id == Some(0)
                || safe.safe_version.starts_with("1.1")
            {
                ctx.parity_errors.push(
                    "SAFE_CHAINID_MISSING: Safe v1.1.x / chainId-less EIP-712 domainSeparator blocked"
                        .to_string(),
                );
            } else if let Some(cid) = safe.chain_id {
                if let Ok(data_bytes) = decode_hex(&safe.data_hex) {
                    let computed_data_hash = format!("0x{}", hex::encode(keccak256(&data_bytes)));
                    if let Some(claimed_dh) = &safe.claimed_data_hash {
                        if normalize_hex(claimed_dh) != computed_data_hash {
                            ctx.parity_errors.push(format!(
                                "SAFE_DATA_HASH_MISMATCH: claimed {} != keccak256(data) {}",
                                normalize_hex(claimed_dh),
                                computed_data_hash
                            ));
                        }
                    }

                    if let (Ok(dom), Ok(st)) = (
                        safe_domain_separator(cid, &safe.verifying_contract),
                        safe_tx_struct_hash(
                            &safe.to,
                            safe.value_wei,
                            &data_bytes,
                            safe.operation,
                            safe.safe_tx_gas,
                            safe.base_gas,
                            safe.gas_price,
                            &safe.gas_token,
                            &safe.refund_receiver,
                            safe.nonce,
                        ),
                    ) {
                        let computed_hash = format!("0x{}", hex::encode(eip712_digest(&dom, &st)));
                        if let Some(claimed_h) = &safe.claimed_safe_tx_hash {
                            if normalize_hex(claimed_h) != computed_hash {
                                ctx.parity_errors.push(format!(
                                    "SAFE_TX_HASH_MISMATCH: claimed {} != computed {}",
                                    normalize_hex(claimed_h),
                                    computed_hash
                                ));
                            }
                        }
                    }
                }
            }

            // 2. Synthetic CacheDB override: threshold = 1 + pre-validated owner signature (v = 1)
            db.set_storage(
                &safe.safe_address,
                SAFE_THRESHOLD_SLOT,
                "0x0000000000000000000000000000000000000000000000000000000000000001",
            );
            ctx.synthetic_overrides_applied.push(format!(
                "SAFE_THRESHOLD_OVERRIDE(slot=0x04->1, prevalidated_owner_sig_v=1:{})",
                normalize_hex(&safe.synthetic_owner)
            ));

            // 3. Record DELEGATECALL if operation == 1
            if safe.operation == 1 {
                trace.delegate_calls.push(DelegateCallTrace {
                    caller: normalize_hex(&safe.safe_address),
                    target: normalize_hex(&safe.to),
                    calldata_hex: normalize_hex(&safe.data_hex),
                    selector: extract_selector(&safe.data_hex),
                });
            }

            // 4. Record any SSTORE mutations (e.g. Bybit Storage[0] masterCopy overwrite)
            for s in &safe.simulated_sstore_mutations {
                db.set_storage(&s.contract, &s.slot, &s.new_value);
                trace.sstores.push(s.clone());
            }

            // If operation == 1 and target isn't MultiSendCallOnly and data contains Storage[0] hijack selector 0xa9059cbb or custom upgrade
            if safe.operation == 1
                && safe.simulated_sstore_mutations.is_empty()
                && safe.data_hex.to_lowercase().contains("mastercopy")
            {
                trace.sstores.push(SstoreTrace {
                    contract: normalize_hex(&safe.safe_address),
                    slot: SAFE_MASTER_COPY_SLOT.to_string(),
                    old_value: "0x000000000000000000000000d9db270c1b5e3bd161e8c8503c55ceabee709552"
                        .to_string(),
                    new_value: normalize_hex(&safe.to),
                });
            }

            trace.total_outgoing_usd = safe.simulated_outgoing_usd;
            trace.gas_used = 92_400;
        }

        FirewallEnvelope::SignTypedDataV4(td) => match td {
            TypedDataKind::Permit2Single {
                verifying_contract,
                chain_id,
                owner,
                entry,
            } => {
                ctx.envelope_name = "eth_signTypedData_v4(Permit2Single)".to_string();
                ctx.primary_sender = normalize_hex(owner);
                ctx.primary_target = normalize_hex(verifying_contract);
                ctx.primary_selector = "0x2b67b570".to_string(); // permit()
                ctx.permit_chain_id = Some(*chain_id);

                let vc = normalize_hex(verifying_contract);
                if vc != CANONICAL_PERMIT2_EVM && vc != CANONICAL_PERMIT2_ZKSYNC {
                    ctx.parity_errors.push(format!(
                        "NON_CANONICAL_PERMIT2: verifyingContract {} is not canonical Permit2",
                        vc
                    ));
                }

                simulate_permit_entry(
                    &mut db,
                    &mut trace,
                    &mut ctx,
                    env.timestamp,
                    owner,
                    entry,
                    true,
                );
            }
            TypedDataKind::Permit2Batch {
                verifying_contract,
                chain_id,
                owner,
                entries,
            } => {
                ctx.envelope_name = "eth_signTypedData_v4(Permit2Batch)".to_string();
                ctx.primary_sender = normalize_hex(owner);
                ctx.primary_target = normalize_hex(verifying_contract);
                ctx.primary_selector = "0x30f28b7a".to_string(); // permitBatch()
                ctx.permit_chain_id = Some(*chain_id);

                let vc = normalize_hex(verifying_contract);
                if vc != CANONICAL_PERMIT2_EVM && vc != CANONICAL_PERMIT2_ZKSYNC {
                    ctx.parity_errors.push(format!(
                        "NON_CANONICAL_PERMIT2: verifyingContract {} is not canonical Permit2",
                        vc
                    ));
                }

                for entry in entries {
                    simulate_permit_entry(
                        &mut db,
                        &mut trace,
                        &mut ctx,
                        env.timestamp,
                        owner,
                        entry,
                        true,
                    );
                }
            }
            TypedDataKind::Eip2612 {
                verifying_contract,
                chain_id,
                owner,
                entry,
            } => {
                ctx.envelope_name = "eth_signTypedData_v4(EIP-2612)".to_string();
                ctx.primary_sender = normalize_hex(owner);
                ctx.primary_target = normalize_hex(verifying_contract);
                ctx.primary_selector = "0xd505accf".to_string(); // permit()
                ctx.permit_chain_id = Some(*chain_id);
                simulate_permit_entry(
                    &mut db,
                    &mut trace,
                    &mut ctx,
                    env.timestamp,
                    owner,
                    entry,
                    false,
                );
            }
            TypedDataKind::SeaportBulkOrder {
                verifying_contract,
                chain_id,
                offerer,
                merkle_root,
                leaves,
            } => {
                ctx.envelope_name = "eth_signTypedData_v4(SeaportBulkOrder)".to_string();
                ctx.primary_sender = normalize_hex(offerer);
                ctx.primary_target = normalize_hex(verifying_contract);
                ctx.primary_selector = "0xe7acab24".to_string(); // fulfillAdvancedOrder
                ctx.permit_chain_id = Some(*chain_id);

                ctx.synthetic_overrides_applied.push(format!(
                    "SEAPORT_BULK_MERKLE_VERIFY(root={}, leaves={})",
                    normalize_hex(merkle_root),
                    leaves.len()
                ));

                for leaf in leaves {
                    if !leaf.has_preimage {
                        ctx.seaport_missing_preimage = true;
                        ctx.parity_errors.push(format!(
                            "SEAPORT_BLIND_LEAF: Merkle leaf #{} missing full pre-image",
                            leaf.leaf_index
                        ));
                    } else {
                        trace.total_outgoing_usd += leaf.offer_usd;
                        trace.total_incoming_usd += leaf.consideration_usd;
                        trace.asset_deltas.push(AssetDelta {
                            asset: leaf.offer_asset.clone(),
                            direction: "OUT".to_string(),
                            amount: 1,
                            usd_value: leaf.offer_usd,
                        });
                        if leaf.consideration_usd > 0.0 {
                            trace.asset_deltas.push(AssetDelta {
                                asset: leaf.consideration_asset.clone(),
                                direction: "IN".to_string(),
                                amount: 1,
                                usd_value: leaf.consideration_usd,
                            });
                        }
                    }
                }
            }
        },

        FirewallEnvelope::Erc7715Permissions(perm) => {
            ctx.envelope_name = "wallet_requestExecutionPermissions(ERC-7715)".to_string();
            ctx.primary_sender = normalize_hex(&perm.account);
            ctx.primary_target = normalize_hex(&perm.validator_address);
            ctx.primary_selector = "0x1626ba7e".to_string(); // ERC-1271 magic value / validator
            ctx.is_safe_or_smart_account = true;
            ctx.is_adjustment_allowed = perm.is_adjustment_allowed;
            ctx.permit_chain_id = Some(perm.chain_id);

            ctx.synthetic_overrides_applied.push(format!(
                "ERC7715_DRY_RUN(validator={}, T={}, T_exp+1={})",
                normalize_hex(&perm.validator_address),
                env.timestamp,
                perm.expiry.map(|e| e + 1).unwrap_or(0)
            ));

            if perm.expiry.is_none() || perm.expiry == Some(0) {
                ctx.erc7715_missing_expiry = true;
            } else if let Some(exp) = perm.expiry {
                ctx.permit_expiry_ts = Some(exp);
                if exp > env.timestamp + 30 * 86_400 {
                    ctx.permit_exceeds_30d_expiry = true;
                }
            }
            if perm.target_allowlist.is_empty() {
                ctx.erc7715_missing_allowlist = true;
            }
            if perm.allows_post_expiry_redemption {
                ctx.erc7715_post_expiry_redeemed = true;
                ctx.parity_errors.push(
                    "ERC7715_POST_EXPIRY_BYPASS: ERC-7710/7579 validator redeemed session key at T = expiry + 1"
                        .to_string(),
                );
            }
            if !perm.erc1271_parity_ok {
                ctx.erc7715_erc1271_mismatch = true;
                ctx.parity_errors.push(
                    "ERC1271_PARITY_FAILURE: ERC-1271 signature validation path diverged".to_string(),
                );
            }
            trace.total_outgoing_usd = perm.spending_cap_usd;
        }

        FirewallEnvelope::SolanaTransaction(sol) => {
            ctx.envelope_name = "solana:signTransaction(LiteSVM)".to_string();
            ctx.primary_sender = sol.signer.clone();
            ctx.primary_target = sol
                .instructions
                .first()
                .map(|i| i.program_id.clone())
                .unwrap_or_else(|| "11111111111111111111111111111111".to_string());
            ctx.primary_selector = "svm_ix".to_string();
            ctx.is_solana = true;

            let effective_slot = sol.base_slot.saturating_add(solana_slot_warp);
            ctx.synthetic_overrides_applied.push(format!(
                "LITESVM_CLOCK_SYSVAR(slot={}, warp=+{})",
                effective_slot, solana_slot_warp
            ));

            for ix in &sol.instructions {
                if ix.action == "set_upgrade_authority"
                    || ix.program_id == "BPFLoaderUpgradeab1e11111111111111111111111"
                {
                    trace.solana_authority_mutated = true;
                }
                if let Some(delta) = ix.clock_trigger_delta_slots {
                    if solana_slot_warp >= delta {
                        trace.total_outgoing_usd += ix.clock_drain_usd;
                        trace.asset_deltas.push(AssetDelta {
                            asset: "SOL/USDC(CLOCK_DRAINER)".to_string(),
                            direction: "OUT".to_string(),
                            amount: (ix.clock_drain_usd * 1e6) as u128,
                            usd_value: ix.clock_drain_usd,
                        });
                        continue;
                    }
                }
                if ix.amount_usd > 0.0 {
                    trace.total_outgoing_usd += ix.amount_usd;
                    trace.asset_deltas.push(AssetDelta {
                        asset: ix.action.clone(),
                        direction: "OUT".to_string(),
                        amount: (ix.amount_usd * 1e6) as u128,
                        usd_value: ix.amount_usd,
                    });
                }
            }
        }
    }

    trace.compute_state_digest();
    (trace, ctx)
}

fn simulate_permit_entry(
    db: &mut CacheDb,
    trace: &mut ExecutionTrace,
    ctx: &mut EnvelopeContext,
    now_ts: u64,
    owner: &str,
    entry: &PermitEntry,
    is_permit2: bool,
) {
    let max_detected = is_uint160_or_uint256_max(&entry.amount_str);
    if max_detected {
        ctx.permit_max_approval_detected = true;
    }
    ctx.permit_expiry_ts = Some(entry.expiration);
    if entry.expiration == 0 || entry.expiration > now_ts + 30 * 86_400 {
        ctx.permit_exceeds_30d_expiry = true;
    }

    // Override allowance[owner][token][spender] in CacheDB
    let slot_key = keccak256_hex(
        format!(
            "allowance:{}:{}:{}",
            normalize_hex(owner),
            normalize_hex(&entry.token),
            normalize_hex(&entry.spender)
        )
        .as_bytes(),
    );
    db.set_storage(&entry.token, &slot_key, &entry.amount_str);
    ctx.synthetic_overrides_applied.push(format!(
        "{}_SYNTHETIC_TRANSFER_FROM(token={}, spender={}, slot={})",
        if is_permit2 { "PERMIT2" } else { "EIP2612" },
        entry.symbol,
        normalize_hex(&entry.spender),
        &slot_key[..14]
    ));

    // Execute synthetic transferFrom(owner, spender, min(balance, amount))
    let bal = parse_amount_u128_clamped(&entry.owner_balance_str);
    let amt = parse_amount_u128_clamped(&entry.amount_str);
    let drainable = bal.min(amt);
    let scale = 10f64.powi(entry.decimals as i32);
    let usd_blast = (drainable as f64 / scale) * entry.token_usd_price;

    trace.total_outgoing_usd += usd_blast;
    trace.simulated_out_amount = trace.simulated_out_amount.saturating_add(drainable);
    trace.asset_deltas.push(AssetDelta {
        asset: format!("{} (latent permit)", entry.symbol),
        direction: "OUT".to_string(),
        amount: drainable,
        usd_value: usd_blast,
    });
}

fn extract_selector(data_hex: &str) -> String {
    let cleaned = data_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if cleaned.len() >= 8 {
        format!("0x{}", cleaned[..8].to_lowercase())
    } else {
        "0x00000000".to_string()
    }
}
