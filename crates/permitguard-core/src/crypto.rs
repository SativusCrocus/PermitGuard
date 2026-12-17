//! Cryptographic primitives: Ethereum Keccak-256, EIP-712 domain/struct hashing,
//! and strict Solidity ABI / MultiSendCallOnly binary framing parsers.

use serde::{Deserialize, Serialize};

const KECCAK_ROUNDS: usize = 24;
const RC: [u64; KECCAK_ROUNDS] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = t.rotate_left(RHO[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            let mut row = [0u64; 5];
            row.copy_from_slice(&st[j..j + 5]);
            for i in 0..5 {
                st[j + i] ^= (!row[(i + 1) % 5]) & row[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

/// Ethereum Keccak-256 (0x01 domain separator, rate = 136 bytes).
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut pos = 0usize;

    for &b in input {
        block[pos] = b;
        pos += 1;
        if pos == RATE {
            for i in 0..(RATE / 8) {
                let w = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
                state[i] ^= w;
            }
            keccak_f1600(&mut state);
            block = [0u8; RATE];
            pos = 0;
        }
    }

    block[pos] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for i in 0..(RATE / 8) {
        let w = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= w;
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

pub fn keccak256_hex(input: &[u8]) -> String {
    format!("0x{}", hex::encode(keccak256(input)))
}

pub fn normalize_hex(input: &str) -> String {
    let trimmed = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    format!("0x{}", trimmed.to_lowercase())
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let padded = if trimmed.len() % 2 == 1 {
        format!("0{}", trimmed)
    } else {
        trimmed.to_string()
    };
    hex::decode(padded).map_err(|e| format!("invalid hex: {}", e))
}

pub fn pad_left_32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    out
}

pub fn encode_u256_u128(val: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&val.to_be_bytes());
    out
}

pub fn encode_address(addr: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(addr)?;
    if bytes.len() != 20 {
        return Err(format!("expected 20-byte address, got {} bytes", bytes.len()));
    }
    Ok(pad_left_32(&bytes))
}

/// Computes canonical EIP-712 domainSeparator for Safe v1.3.0+ (includes chainId + verifyingContract).
pub fn safe_domain_separator(chain_id: u64, verifying_contract: &str) -> Result<[u8; 32], String> {
    // keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
    let type_hash = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)");
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(&type_hash);
    buf.extend_from_slice(&encode_u256_u128(chain_id as u128));
    buf.extend_from_slice(&encode_address(verifying_contract)?);
    Ok(keccak256(&buf))
}

/// Computes SafeTx struct hash per Safe v1.3/v1.4 specification.
#[allow(clippy::too_many_arguments)]
pub fn safe_tx_struct_hash(
    to: &str,
    value: u128,
    data: &[u8],
    operation: u8,
    safe_tx_gas: u64,
    base_gas: u64,
    gas_price: u128,
    gas_token: &str,
    refund_receiver: &str,
    nonce: u64,
) -> Result<[u8; 32], String> {
    let type_hash = keccak256(
        b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
    );
    let data_hash = keccak256(data);
    let mut buf = Vec::with_capacity(32 * 11);
    buf.extend_from_slice(&type_hash);
    buf.extend_from_slice(&encode_address(to)?);
    buf.extend_from_slice(&encode_u256_u128(value));
    buf.extend_from_slice(&data_hash);
    buf.extend_from_slice(&encode_u256_u128(operation as u128));
    buf.extend_from_slice(&encode_u256_u128(safe_tx_gas as u128));
    buf.extend_from_slice(&encode_u256_u128(base_gas as u128));
    buf.extend_from_slice(&encode_u256_u128(gas_price));
    buf.extend_from_slice(&encode_address(gas_token)?);
    buf.extend_from_slice(&encode_address(refund_receiver)?);
    buf.extend_from_slice(&encode_u256_u128(nonce as u128));
    Ok(keccak256(&buf))
}

/// Computes full EIP-712 digest: keccak256(0x1901 || domainSeparator || structHash).
pub fn eip712_digest(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(66);
    buf.push(0x19);
    buf.push(0x01);
    buf.extend_from_slice(domain_separator);
    buf.extend_from_slice(struct_hash);
    keccak256(&buf)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiSendSubCall {
    pub operation: u8,
    pub to: String,
    pub value: u128,
    pub data: Vec<u8>,
}

/// Strict parser for Safe `MultiSendCallOnly.multiSend(bytes transactions)`.
/// Enforces:
/// - 4-byte selector `0x8d80ff0a`
/// - ABI dynamic bytes offset == `0x20`
/// - Zero trailing non-zero padding bytes beyond 32-byte word alignment and exact packed stream end
/// - Returns every unpacked sub-call so INV-03 can enforce `operation == 0` on every sub-call.
pub fn parse_multisend_strict(calldata: &[u8]) -> Result<Vec<MultiSendSubCall>, String> {
    if calldata.len() < 4 + 64 {
        return Err("MultiSend calldata too short".to_string());
    }
    let selector = &calldata[0..4];
    if selector != [0x8d, 0x80, 0xff, 0x0a] {
        return Err(format!(
            "unexpected MultiSend selector 0x{}, expected 0x8d80ff0a",
            hex::encode(selector)
        ));
    }

    // Word 0: offset must be strictly 0x20 (32)
    let offset_word = &calldata[4..36];
    if offset_word[..31].iter().any(|&b| b != 0) || offset_word[31] != 0x20 {
        return Err("MultiSend ABI framing violation: offset != 0x20".to_string());
    }

    // Word 1: length of packed transactions byte stream
    let len_word = &calldata[36..68];
    if len_word[..24].iter().any(|&b| b != 0) {
        return Err("MultiSend ABI length overflow".to_string());
    }
    let packed_len = u64::from_be_bytes(len_word[24..32].try_into().unwrap()) as usize;
    let payload_start = 68;
    let payload_end = payload_start + packed_len;

    if payload_end > calldata.len() {
        return Err("MultiSend ABI framing violation: truncated packed payload".to_string());
    }

    // Enforce zero trailing padding / no smuggled trailing bytes beyond standard 32-byte ABI pad
    let expected_padded_len = ((packed_len + 31) / 32) * 32;
    let expected_total = payload_start + expected_padded_len;
    if calldata.len() != expected_total && calldata.len() != payload_end {
        return Err(format!(
            "MultiSend ABI framing violation: unexpected trailing bytes (actual {}, expected {} or {})",
            calldata.len(),
            payload_end,
            expected_total
        ));
    }
    if calldata[payload_end..].iter().any(|&b| b != 0) {
        return Err("MultiSend ABI framing violation: non-zero trailing padding".to_string());
    }

    let packed = &calldata[payload_start..payload_end];
    let mut cursor = 0usize;
    let mut calls = Vec::new();
    while cursor < packed.len() {
        // Packed layout: uint8 op (1) | address to (20) | uint256 value (32) | uint256 dataLength (32) | bytes data
        if cursor + 85 > packed.len() {
            return Err("MultiSend packed entry truncated".to_string());
        }
        let op = packed[cursor];
        let to = format!("0x{}", hex::encode(&packed[cursor + 1..cursor + 21]));
        let val_slice = &packed[cursor + 21..cursor + 53];
        let value = u128::from_be_bytes(val_slice[16..32].try_into().unwrap());
        let dlen_slice = &packed[cursor + 53..cursor + 85];
        if dlen_slice[..24].iter().any(|&b| b != 0) {
            return Err("MultiSend sub-call data length overflow".to_string());
        }
        let dlen = u64::from_be_bytes(dlen_slice[24..32].try_into().unwrap()) as usize;
        cursor += 85;
        if cursor + dlen > packed.len() {
            return Err("MultiSend sub-call data truncated".to_string());
        }
        let data = packed[cursor..cursor + dlen].to_vec();
        cursor += dlen;
        calls.push(MultiSendSubCall {
            operation: op,
            to,
            value,
            data,
        });
    }

    if calls.is_empty() {
        return Err("MultiSend payload contains zero sub-calls".to_string());
    }
    Ok(calls)
}

/// Redacts a victim wallet address while keeping deterministic prefix/suffix for auditability.
pub fn redact_address(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.starts_with("0x") && trimmed.len() >= 12 {
        format!("{}...REDACTED...{}", &trimmed[..6], &trimmed[trimmed.len() - 4..])
    } else if trimmed.len() >= 12 {
        format!("{}...REDACTED...{}", &trimmed[..4], &trimmed[trimmed.len() - 4..])
    } else {
        "REDACTED".to_string()
    }
}
