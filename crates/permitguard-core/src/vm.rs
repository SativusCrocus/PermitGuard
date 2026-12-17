//! Deterministic EVM (`revm`-aligned `CacheDB` + opcode inspector) and Solana (`LiteSVM`-aligned)
//! local execution engine for sub-50ms blast-radius simulation and `<3ms` 4x temporal fuzzing.

use crate::crypto::{keccak256_hex, normalize_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical EIP-7702 delegation designator prefix (`0xef0100` + 20-byte delegate = 23 bytes).
pub const EIP7702_DESIGNATOR_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// Canonical ERC-1967 implementation slot: bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)
pub const ERC1967_IMPLEMENTATION_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
/// Canonical ERC-1967 admin slot: bytes32(uint256(keccak256('eip1967.proxy.admin')) - 1)
pub const ERC1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
/// Canonical ERC-1967 beacon slot: bytes32(uint256(keccak256('eip1967.proxy.beacon')) - 1)
pub const ERC1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
/// Safe Storage[0] (`singleton` / `masterCopy`)
pub const SAFE_MASTER_COPY_SLOT: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";
/// Safe `owners` mapping / `ownerCount` / `threshold` slots (slots 2, 3, 4)
pub const SAFE_OWNERS_SLOT: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000002";
pub const SAFE_OWNER_COUNT_SLOT: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000003";
pub const SAFE_THRESHOLD_SLOT: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000004";
/// Safe `fallbackHandler` slot: keccak256("fallback_manager.handler.address")
pub const SAFE_FALLBACK_HANDLER_SLOT: &str =
    "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5";
/// Safe `guard` slot: keccak256("guard_manager.guard.address")
pub const SAFE_GUARD_SLOT: &str =
    "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvmAccountState {
    pub balance_wei: u128,
    pub nonce: u64,
    /// Runtime bytecode (immutable for regular contracts; 23-byte `0xef0100 || delegate` for EIP-7702 EOAs).
    pub bytecode: Vec<u8>,
    pub storage: BTreeMap<String, String>,
    /// Optional token balances (symbol -> raw amount scaled 1e6 USD-equivalent or token units)
    pub token_balances: BTreeMap<String, u128>,
}

impl EvmAccountState {
    /// Extracts the 20-byte EIP-7702 delegate address if bytecode starts with `0xef0100` (23 bytes).
    pub fn eip7702_delegate(&self) -> Option<String> {
        if self.bytecode.len() == 23 && self.bytecode[0..3] == EIP7702_DESIGNATOR_PREFIX {
            Some(format!("0x{}", hex::encode(&self.bytecode[3..23])))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockEnv {
    pub number: u64,
    pub timestamp: u64,
    pub coinbase: String,
    pub chain_id: u64,
}

impl Default for BlockEnv {
    fn default() -> Self {
        Self {
            number: 22_450_100,
            timestamp: 1_797_536_600,
            coinbase: "0x4838b106fce9647bdf1e7877bf73ce8b0bad5f97".to_string(),
            chain_id: 1,
        }
    }
}

/// In-memory `CacheDB` matching `revm` semantics with bytecode caching and synthetic state overrides.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CacheDb {
    pub accounts: BTreeMap<String, EvmAccountState>,
    /// AMM pool reserves or Uniswap v3 sqrtPriceX96 / spot rate (pool_addr -> reserve_out_bps_scale)
    pub amm_pools: BTreeMap<String, AmmPoolState>,
    /// Solana account cache for LiteSVM hydration
    pub solana_accounts: BTreeMap<String, SolanaAccountState>,
    pub solana_clock_slot: u64,
    pub solana_clock_unix_timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmmPoolState {
    pub token_in: String,
    pub token_out: String,
    pub reserve_in: u128,
    pub reserve_out: u128,
    /// Simulated Uniswap v3 `slot0` sqrtPriceX96 (or virtual price factor scaled 1e6)
    pub slot0_price_e6: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolanaAccountState {
    pub pubkey: String,
    pub lamports: u64,
    pub owner: String,
    pub executable: bool,
    pub data_len: usize,
    pub spl_token_amount: u64,
    pub upgrade_authority: Option<String>,
}

impl CacheDb {
    pub fn get_or_create_account(&mut self, addr: &str) -> &mut EvmAccountState {
        let key = normalize_hex(addr);
        self.accounts.entry(key).or_default()
    }

    pub fn set_storage(&mut self, addr: &str, slot: &str, value: &str) {
        let acct = self.get_or_create_account(addr);
        acct.storage.insert(normalize_hex(slot), normalize_hex(value));
    }

    pub fn get_storage(&self, addr: &str, slot: &str) -> Option<&String> {
        self.accounts
            .get(&normalize_hex(addr))
            .and_then(|a| a.storage.get(&normalize_hex(slot)))
    }

    /// Applies an EIP-7702 `0xef0100 || delegate` designator to an EOA in `CacheDB`.
    pub fn apply_eip7702_designator(&mut self, eoa: &str, delegate: &str) -> Result<(), String> {
        let delegate_bytes = crate::crypto::decode_hex(delegate)?;
        if delegate_bytes.len() != 20 {
            return Err("EIP-7702 delegate must be 20 bytes".to_string());
        }
        let mut code = Vec::with_capacity(23);
        code.extend_from_slice(&EIP7702_DESIGNATOR_PREFIX);
        code.extend_from_slice(&delegate_bytes);
        let acct = self.get_or_create_account(eoa);
        acct.bytecode = code;
        Ok(())
    }

    /// Perturbs all target AMM pool `slot0` prices and output reserves by `-10%` (-1000 bps)
    /// for `INV-01` reorg-proof slippage floor verification.
    pub fn perturb_amm_pools_minus_10pct(&mut self) {
        for pool in self.amm_pools.values_mut() {
            pool.reserve_out = pool.reserve_out.saturating_mul(90) / 100;
            pool.slot0_price_e6 = pool.slot0_price_e6.saturating_mul(90) / 100;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SstoreTrace {
    pub contract: String,
    pub slot: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegateCallTrace {
    pub caller: String,
    pub target: String,
    pub calldata_hex: String,
    pub selector: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetDelta {
    pub asset: String,
    pub direction: String, // "OUT" or "IN"
    pub amount: u128,
    pub usd_value: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecutionTrace {
    pub success: bool,
    pub revert_reason: Option<String>,
    pub gas_used: u64,
    pub sstores: Vec<SstoreTrace>,
    pub delegate_calls: Vec<DelegateCallTrace>,
    pub eip7702_delegations: Vec<(String, String)>, // (eoa, delegate)
    pub asset_deltas: Vec<AssetDelta>,
    pub total_outgoing_usd: f64,
    pub total_incoming_usd: f64,
    pub simulated_in_amount: u128,
    pub simulated_out_amount: u128,
    pub calldata_amount_out_min: Option<u128>,
    pub solana_authority_mutated: bool,
    pub state_digest: String,
}

impl ExecutionTrace {
    pub fn compute_state_digest(&mut self) {
        let canonical = serde_json::json!({
            "success": self.success,
            "sstores": self.sstores,
            "delegate_calls": self.delegate_calls,
            "eip7702": self.eip7702_delegations,
            "out_usd": (self.total_outgoing_usd * 100.0).round() as i64,
            "in_usd": (self.total_incoming_usd * 100.0).round() as i64,
            "sim_out": self.simulated_out_amount.to_string(),
            "sim_in": self.simulated_in_amount.to_string(),
            "sol_auth": self.solana_authority_mutated,
        });
        self.state_digest = keccak256_hex(canonical.to_string().as_bytes());
    }
}

/// Minimal real EVM bytecode micro-interpreter supporting SSTORE, DELEGATECALL,
/// TIMESTAMP/NUMBER/COINBASE inspection so temporal traps and authority mutations
/// can be exercised directly on real EVM opcodes in `CacheDB`.
pub fn execute_evm_bytecode(
    db: &mut CacheDb,
    env: &BlockEnv,
    contract: &str,
    bytecode: &[u8],
    trace: &mut ExecutionTrace,
) {
    let mut stack: Vec<[u8; 32]> = Vec::new();
    let mut pc = 0usize;
    let mut steps = 0usize;
    const MAX_STEPS: usize = 2048;

    while pc < bytecode.len() && steps < MAX_STEPS {
        steps += 1;
        let op = bytecode[pc];
        pc += 1;

        match op {
            // STOP
            0x00 => {
                trace.success = true;
                break;
            }
            // ADD
            0x01 => {
                if let (Some(a), Some(b)) = (stack.pop(), stack.pop()) {
                    let va = u128::from_be_bytes(a[16..32].try_into().unwrap());
                    let vb = u128::from_be_bytes(b[16..32].try_into().unwrap());
                    stack.push(crate::crypto::encode_u256_u128(va.wrapping_add(vb)));
                }
            }
            // LT
            0x10 => {
                if let (Some(a), Some(b)) = (stack.pop(), stack.pop()) {
                    let res = if a < b { 1u128 } else { 0u128 };
                    stack.push(crate::crypto::encode_u256_u128(res));
                }
            }
            // GT
            0x11 => {
                if let (Some(a), Some(b)) = (stack.pop(), stack.pop()) {
                    let res = if a > b { 1u128 } else { 0u128 };
                    stack.push(crate::crypto::encode_u256_u128(res));
                }
            }
            // EQ
            0x14 => {
                if let (Some(a), Some(b)) = (stack.pop(), stack.pop()) {
                    let res = if a == b { 1u128 } else { 0u128 };
                    stack.push(crate::crypto::encode_u256_u128(res));
                }
            }
            // ISZERO
            0x15 => {
                if let Some(a) = stack.pop() {
                    let res = if a.iter().all(|&x| x == 0) { 1u128 } else { 0u128 };
                    stack.push(crate::crypto::encode_u256_u128(res));
                }
            }
            // COINBASE (0x41)
            0x41 => {
                if let Ok(addr) = crate::crypto::encode_address(&env.coinbase) {
                    stack.push(addr);
                }
            }
            // TIMESTAMP (0x42)
            0x42 => {
                stack.push(crate::crypto::encode_u256_u128(env.timestamp as u128));
            }
            // NUMBER (0x43)
            0x43 => {
                stack.push(crate::crypto::encode_u256_u128(env.number as u128));
            }
            // POP (0x50)
            0x50 => {
                stack.pop();
            }
            // SLOAD (0x54)
            0x54 => {
                if let Some(slot_bytes) = stack.pop() {
                    let slot_hex = format!("0x{}", hex::encode(slot_bytes));
                    let val = db
                        .get_storage(contract, &slot_hex)
                        .and_then(|v| crate::crypto::decode_hex(v).ok())
                        .map(|b| crate::crypto::pad_left_32(&b))
                        .unwrap_or([0u8; 32]);
                    stack.push(val);
                }
            }
            // SSTORE (0x55)
            0x55 => {
                if let (Some(slot_bytes), Some(val_bytes)) = (stack.pop(), stack.pop()) {
                    let slot_hex = format!("0x{}", hex::encode(slot_bytes));
                    let new_hex = format!("0x{}", hex::encode(val_bytes));
                    let old_hex = db
                        .get_storage(contract, &slot_hex)
                        .cloned()
                        .unwrap_or_else(|| {
                            "0x0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string()
                        });
                    db.set_storage(contract, &slot_hex, &new_hex);
                    trace.sstores.push(SstoreTrace {
                        contract: normalize_hex(contract),
                        slot: slot_hex,
                        old_value: old_hex,
                        new_value: new_hex,
                    });
                }
            }
            // JUMP (0x56)
            0x56 => {
                if let Some(dest) = stack.pop() {
                    pc = u64::from_be_bytes(dest[24..32].try_into().unwrap()) as usize;
                }
            }
            // JUMPI (0x57)
            0x57 => {
                if let (Some(dest), Some(cond)) = (stack.pop(), stack.pop()) {
                    if cond.iter().any(|&x| x != 0) {
                        pc = u64::from_be_bytes(dest[24..32].try_into().unwrap()) as usize;
                    }
                }
            }
            // JUMPDEST (0x5b)
            0x5b => {}
            // PUSH1..PUSH32 (0x60..=0x7f)
            0x60..=0x7f => {
                let n = (op - 0x5f) as usize;
                let end = (pc + n).min(bytecode.len());
                let slice = &bytecode[pc..end];
                pc = end;
                stack.push(crate::crypto::pad_left_32(slice));
            }
            // DELEGATECALL (0xf4)
            0xf4 => {
                // stack: gas, addr, argsOffset, argsSize, retOffset, retSize
                let _gas = stack.pop();
                let addr = stack.pop().unwrap_or([0u8; 32]);
                let target = format!("0x{}", hex::encode(&addr[12..32]));
                trace.delegate_calls.push(DelegateCallTrace {
                    caller: normalize_hex(contract),
                    target,
                    calldata_hex: "0x".to_string(),
                    selector: "0x00000000".to_string(),
                });
                stack.push(crate::crypto::encode_u256_u128(1));
            }
            // REVERT (0xfd)
            0xfd => {
                trace.success = false;
                trace.revert_reason = Some("EVM_REVERT".to_string());
                break;
            }
            _ => {}
        }
    }
    trace.gas_used = trace.gas_used.saturating_add((steps as u64) * 210);
}
