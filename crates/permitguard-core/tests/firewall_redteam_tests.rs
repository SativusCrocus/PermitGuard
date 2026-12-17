use permitguard_core::abi::decode_raw_calldata;
use permitguard_core::crypto::{keccak256_hex, parse_multisend_strict};
use permitguard_core::envelopes::{
    Erc7715PermissionPayload, EthSendTransactionPayload, FirewallEnvelope, SafeExecTransactionPayload,
    SeaportOrderLeaf, SwapSimulationSpec, TypedDataKind, UserOperationPayload, ENTRYPOINT_V08,
};
use permitguard_core::invariants::{FirewallPolicy, Verdict};
use permitguard_core::prefetch::{
    build_evm_prefetch_plan, build_solana_prefetch_plan, BytecodeCache, CacheTier, StateReadTarget,
    SOLANA_CLOCK_SYSVAR,
};
use permitguard_core::receipt::{MAX_SVG_BYTES, RECEIPT_SCHEMA_VERSION};
use permitguard_core::relay::EvmRelayPreference;
use permitguard_core::vm::{
    AmmPoolState, BlockEnv, CacheDb, SstoreTrace, EIP7702_DESIGNATOR_PREFIX,
    ERC1967_IMPLEMENTATION_SLOT,
};
use permitguard_core::{
    demo_bybit_safe_hijack, demo_guarded_swap_allow, demo_permit2_batch_drain,
    demo_solana_clock_toctou, demo_tradertraitor_eip7702, evaluate_firewall, EvaluationRequest,
};

#[test]
fn test_keccak256_canonical_vectors() {
    assert_eq!(
        keccak256_hex(b""),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    let transfer_sig = keccak256_hex(b"transfer(address,uint256)");
    assert!(transfer_sig.starts_with("0xa9059cbb"));
}

#[test]
fn test_abi_raw_calldata_decoder() {
    let unlimited_approve = "0x095ea7b3000000000000000000000000000000000000bad000000000000000000000d419ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let decoded = decode_raw_calldata(unlimited_approve).unwrap();
    assert_eq!(decoded.signature, "approve(address,uint256)");
    assert!(decoded.risk_tags.contains(&"UNLIMITED_ERC20_APPROVAL".to_string()));

    let guarded = demo_guarded_swap_allow();
    let resp = evaluate_firewall(&guarded, CacheTier::LmdbCli).unwrap();
    assert_eq!(resp.receipt.verdict, Verdict::ALLOW);
    assert_eq!(resp.receipt.temporal_fuzz_matrix.len(), 4);
    assert!(resp.receipt.receipt_mac.starts_with("0x"));
    assert_eq!(
        resp.receipt.decoded_calldata.as_ref().unwrap().selector,
        "0x04e45aaf"
    );
}

#[test]
fn test_single_rtt_prefetch_and_7702_never_cached_as_immutable() {
    let mut cache = BytecodeCache::new(CacheTier::LmdbCli);
    assert!(cache.put_bytecode("0x1111111111111111111111111111111111111111", vec![0x60, 0x00, 0x00]));
    let mut designator = Vec::from(EIP7702_DESIGNATOR_PREFIX);
    designator.extend_from_slice(&[0xab; 20]);
    assert!(!cache.put_bytecode("0x2222222222222222222222222222222222222222", designator));

    let targets = vec![StateReadTarget {
        address: "0x2222222222222222222222222222222222222222".to_string(),
        slots: vec!["0x00".to_string(), "0x04".to_string()],
        check_eip7702_header: true,
    }];
    let plan_known = build_evm_prefetch_plan(&cache, &targets, true, "latest").unwrap();
    assert_eq!(plan_known.rtt_count, 1);
    assert!(!plan_known.used_access_list_fallback);
    assert_eq!(plan_known.eip7702_headers_refreshed.len(), 1);

    let plan_unknown = build_evm_prefetch_plan(&cache, &targets, false, "latest").unwrap();
    assert_eq!(plan_unknown.rtt_count, 2);
    assert!(plan_unknown.used_access_list_fallback);

    cache.cache_solana_alt("ALT1", vec!["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".to_string()]);
    let sol_plan = build_solana_prefetch_plan(
        &cache,
        &["7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU".to_string()],
        &["ALT1".to_string()],
    );
    assert_eq!(sol_plan.rtt_count, 1);
    assert!(sol_plan.rpc_request_json.to_string().contains(SOLANA_CLOCK_SYSVAR));
}

#[test]
fn test_redteam_1_bybit_safe_storage0_delegatecall_hijack() {
    let req = demo_bybit_safe_hijack();
    let resp = evaluate_firewall(&req, CacheTier::LmdbCli).unwrap();

    assert_eq!(resp.receipt.schema, RECEIPT_SCHEMA_VERSION);
    assert_eq!(resp.receipt.verdict, Verdict::BLOCK);
    assert_eq!(resp.receipt.signature_status, "SIGNATURE NEVER PRODUCED");
    assert_eq!(resp.receipt.temporal_fuzz_matrix.len(), 4);
    assert!(!resp.receipt.relay_route.broadcast_allowed);
    assert!(resp.receipt.findings.iter().any(|f| f.id == "INV-02" && f.code == "AUTHORITY_SLOT_MUTATION"));
    assert!(resp.receipt.findings.iter().any(|f| f.id == "INV-03" && f.code == "BYBIT_DELEGATECALL_VIOLATION"));

    assert!(resp.svg_safety_card.len() < MAX_SVG_BYTES);
    assert!(resp.svg_safety_card.contains("SIGNATURE NEVER PRODUCED"));
    assert!(resp.redacted_receipt.redacted);
    assert!(resp.redacted_receipt.sender.contains("REDACTED"));
    assert!(!resp.redacted_receipt.malicious_delegate_hashes.is_empty());
    assert!(resp.redacted_svg_card.len() < MAX_SVG_BYTES);
}

#[test]
fn test_redteam_2_tradertraitor_eip7702_sweeper() {
    let req = demo_tradertraitor_eip7702();
    let resp = evaluate_firewall(&req, CacheTier::IndexedDbWasm).unwrap();

    assert_eq!(resp.receipt.verdict, Verdict::BLOCK);
    assert!(resp
        .receipt
        .findings
        .iter()
        .any(|f| f.id == "INV-02" && f.code == "EIP7702_UNTRUSTED_DELEGATE"));
    assert!(resp.svg_safety_card.contains("SIGNATURE NEVER PRODUCED"));
    assert!(resp.svg_safety_card.len() < MAX_SVG_BYTES);
}

#[test]
fn test_redteam_3_permit2_uint160_max_batch_drain() {
    let req = demo_permit2_batch_drain();
    let resp = evaluate_firewall(&req, CacheTier::RamEdge).unwrap();

    assert_eq!(resp.receipt.verdict, Verdict::BLOCK);
    assert!(resp
        .receipt
        .findings
        .iter()
        .any(|f| f.id == "INV-04" && f.code == "UNBOUNDED_PERMIT_APPROVAL"));
    assert!((resp.receipt.blast_radius_out_usd - 319_400.0).abs() < 1.0);
}

#[test]
fn test_redteam_4_solana_clock_flip_toctou_drainer() {
    let req = demo_solana_clock_toctou();
    let resp = evaluate_firewall(&req, CacheTier::LmdbCli).unwrap();

    assert_eq!(resp.receipt.verdict, Verdict::BLOCK);
    assert!(resp.receipt.temporal_diverged);
    assert_eq!(resp.receipt.temporal_fuzz_matrix.len(), 4);
    assert!(resp.receipt.temporal_fuzz_matrix.iter().any(|p| p.diverged));
    assert!(resp
        .receipt
        .findings
        .iter()
        .any(|f| f.id == "INV-05" && f.code == "CRITICAL_TOCTOU_TRAP"));
}

#[test]
fn test_inv01_amm_slippage_perturbation_and_allow_path() {
    let pool_addr = "0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640";
    let mut db = CacheDb::default();
    db.amm_pools.insert(
        pool_addr.to_string(),
        AmmPoolState {
            token_in: "USDC".to_string(),
            token_out: "WETH".to_string(),
            reserve_in: 10_000_000_000,
            reserve_out: 10_000_000_000,
            slot0_price_e6: 1_000_000,
        },
    );

    let bad_req = EvaluationRequest {
        envelope: FirewallEnvelope::EthSendTransaction(EthSendTransactionPayload {
            tx_type: 2,
            from: "0x1111111111111111111111111111111111111111".to_string(),
            to: pool_addr.to_string(),
            value_wei: 0,
            data_hex: "0x04e45aaf".to_string(),
            authorization_list: Vec::new(),
            swap: Some(SwapSimulationSpec {
                pool_address: pool_addr.to_string(),
                token_in: "USDC".to_string(),
                token_out: "WETH".to_string(),
                amount_in: 1_000_000,
                amount_out_min: 0,
                token_in_usd_price: 1.0,
                token_out_usd_price: 1.0,
                fee_on_transfer_bps: 0,
            }),
            simulated_sstore_mutations: Vec::new(),
            simulated_delegate_calls: Vec::new(),
            raw_bytecode_hex: None,
            temporal_trap_mode: None,
        }),
        block_env: BlockEnv::default(),
        cache_db: db.clone(),
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::FlashbotsProtect,
        contract_known: true,
    };
    let bad_resp = evaluate_firewall(&bad_req, CacheTier::LmdbCli).unwrap();
    assert_eq!(bad_resp.receipt.verdict, Verdict::BLOCK);
    assert!(bad_resp.receipt.findings.iter().any(|f| f.code == "ZERO_SLIPPAGE_FLOOR"));

    let good_req = EvaluationRequest {
        envelope: FirewallEnvelope::EthSendTransaction(EthSendTransactionPayload {
            tx_type: 2,
            from: "0x1111111111111111111111111111111111111111".to_string(),
            to: pool_addr.to_string(),
            value_wei: 0,
            data_hex: "0x04e45aaf".to_string(),
            authorization_list: Vec::new(),
            swap: Some(SwapSimulationSpec {
                pool_address: pool_addr.to_string(),
                token_in: "USDC".to_string(),
                token_out: "WETH".to_string(),
                amount_in: 1_000_000,
                amount_out_min: 990_000,
                token_in_usd_price: 1.0,
                token_out_usd_price: 1.0,
                fee_on_transfer_bps: 0,
            }),
            simulated_sstore_mutations: Vec::new(),
            simulated_delegate_calls: Vec::new(),
            raw_bytecode_hex: None,
            temporal_trap_mode: None,
        }),
        block_env: BlockEnv::default(),
        cache_db: db,
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::FlashbotsProtect,
        contract_known: true,
    };
    let good_resp = evaluate_firewall(&good_req, CacheTier::LmdbCli).unwrap();
    assert_eq!(good_resp.receipt.verdict, Verdict::ALLOW);
    assert_eq!(good_resp.receipt.amm_perturbed_reverted, Some(true));
    assert_eq!(good_resp.receipt.relay_route.relay_name, "Flashbots Protect");
    assert_eq!(
        good_resp.receipt.relay_route.max_block_number,
        Some(good_req.block_env.number + 2)
    );
}

#[test]
fn test_inv03_canonical_multisend_call_only_strict_framing() {
    let mut calldata = vec![0x8d, 0x80, 0xff, 0x0a];
    let mut offset = [0u8; 32];
    offset[31] = 0x20;
    calldata.extend_from_slice(&offset);
    let mut len = [0u8; 32];
    len[31] = 85;
    calldata.extend_from_slice(&len);
    calldata.push(0x00);
    calldata.extend_from_slice(&[0x22; 20]);
    calldata.extend_from_slice(&[0x00; 32]);
    calldata.extend_from_slice(&[0x00; 32]);
    calldata.extend_from_slice(&[0x00; 11]);

    let parsed = parse_multisend_strict(&calldata).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].operation, 0);

    let req = EvaluationRequest {
        envelope: FirewallEnvelope::SafeExecTransaction(SafeExecTransactionPayload {
            safe_address: "0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4".to_string(),
            safe_version: "1.4.1".to_string(),
            chain_id: Some(1),
            verifying_contract: "0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4".to_string(),
            to: "0x40a2accbd92bca938b02010e17a5b8929b49130d".to_string(),
            value_wei: 0,
            data_hex: format!("0x{}", hex::encode(&calldata)),
            operation: 1,
            safe_tx_gas: 0,
            base_gas: 0,
            gas_price: 0,
            gas_token: "0x0000000000000000000000000000000000000000".to_string(),
            refund_receiver: "0x0000000000000000000000000000000000000000".to_string(),
            nonce: 1,
            claimed_safe_tx_hash: None,
            claimed_data_hash: None,
            synthetic_owner: "0x999999cf1046e68e36e1aa2e0e07105eddd1f08e".to_string(),
            simulated_sstore_mutations: Vec::new(),
            simulated_outgoing_usd: 100.0,
        }),
        block_env: BlockEnv::default(),
        cache_db: CacheDb::default(),
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::MevBlockerNoReverts,
        contract_known: true,
    };
    let resp = evaluate_firewall(&req, CacheTier::LmdbCli).unwrap();
    assert_eq!(resp.receipt.verdict, Verdict::ALLOW);
    assert_eq!(resp.receipt.relay_route.relay_name, "MEV Blocker (/noreverts)");
}

#[test]
fn test_erc7715_auto_attenuation_and_seaport_blind_leaf_and_erc4337() {
    let env = BlockEnv::default();

    let erc7715_req = EvaluationRequest {
        envelope: FirewallEnvelope::Erc7715Permissions(Erc7715PermissionPayload {
            account: "0x1111111111111111111111111111111111111111".to_string(),
            validator_address: "0x7579000000000000000000000000000000007710".to_string(),
            signer: "0x2222222222222222222222222222222222222222".to_string(),
            chain_id: 8453,
            expiry: Some(env.timestamp + 90 * 86_400),
            target_allowlist: vec!["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".to_string()],
            spending_cap_usd: 500.0,
            is_adjustment_allowed: true,
            erc1271_parity_ok: true,
            allows_post_expiry_redemption: false,
        }),
        block_env: env.clone(),
        cache_db: CacheDb::default(),
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::FlashbotsProtect,
        contract_known: true,
    };
    let erc7715_resp = evaluate_firewall(&erc7715_req, CacheTier::LmdbCli).unwrap();
    assert_eq!(erc7715_resp.receipt.verdict, Verdict::ATTENUATE);

    let seaport_req = EvaluationRequest {
        envelope: FirewallEnvelope::SignTypedDataV4(TypedDataKind::SeaportBulkOrder {
            verifying_contract: "0x0000000000000068f116a894984e2db1123eb395".to_string(),
            chain_id: 1,
            offerer: "0x1111111111111111111111111111111111111111".to_string(),
            merkle_root: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            leaves: vec![SeaportOrderLeaf {
                leaf_index: 1,
                has_preimage: false,
                offer_asset: "PudgyPenguin #42".to_string(),
                offer_usd: 45_000.0,
                consideration_asset: "ETH".to_string(),
                consideration_usd: 0.0,
            }],
        }),
        block_env: env.clone(),
        cache_db: CacheDb::default(),
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::FlashbotsProtect,
        contract_known: true,
    };
    let seaport_resp = evaluate_firewall(&seaport_req, CacheTier::LmdbCli).unwrap();
    assert_eq!(seaport_resp.receipt.verdict, Verdict::BLOCK);

    let uo_req = EvaluationRequest {
        envelope: FirewallEnvelope::EthSendUserOperation(UserOperationPayload {
            entrypoint: ENTRYPOINT_V08.to_string(),
            sender: "0x3333333333333333333333333333333333333333".to_string(),
            nonce: 5,
            factory: Some("0x7702".to_string()),
            eip7702_auth: None,
            call_data_hex: "0x3659cfe6".to_string(),
            paymaster: Some("0x4444444444444444444444444444444444444444".to_string()),
            paymaster_post_op_cost_usd: 1.25,
            inner_outgoing_usd: 0.0,
            inner_incoming_usd: 0.0,
            inner_delegate_calls: Vec::new(),
            inner_sstores: vec![SstoreTrace {
                contract: "0x3333333333333333333333333333333333333333".to_string(),
                slot: ERC1967_IMPLEMENTATION_SLOT.to_string(),
                old_value: "0x00".to_string(),
                new_value: "0xdead".to_string(),
            }],
        }),
        block_env: env,
        cache_db: CacheDb::default(),
        policy: FirewallPolicy::default(),
        relay_preference: EvmRelayPreference::FlashbotsProtect,
        contract_known: true,
    };
    let uo_resp = evaluate_firewall(&uo_req, CacheTier::LmdbCli).unwrap();
    assert_eq!(uo_resp.receipt.verdict, Verdict::BLOCK);
    assert!(uo_resp
        .receipt
        .synthetic_overrides
        .iter()
        .any(|s| s.contains("ERC4337_PAYMASTER_POSTOP_TRACED")));
}
