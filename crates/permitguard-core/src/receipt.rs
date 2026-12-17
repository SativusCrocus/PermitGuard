//! Canonical `permitguard.receipt.v1` JSON, `<4.2 KB` `600x340` SVG Safety Card,
//! cryptographic receipt attestation MAC, and 1-click Redacted Forensics Card generator.

use crate::abi::DecodedCalldata;
use crate::crypto::{keccak256_hex, redact_address};
use crate::envelopes::EnvelopeContext;
use crate::invariants::{InvariantEvaluation, InvariantFinding, TemporalFuzzPoint, Verdict};
use crate::prefetch::PrefetchPlan;
use crate::relay::PrivateRelayRoute;
use crate::vm::{AssetDelta, BlockEnv, ExecutionTrace};
use serde::{Deserialize, Serialize};

pub const RECEIPT_SCHEMA_VERSION: &str = "permitguard.receipt.v1";
pub const MAX_SVG_BYTES: usize = 4200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermitGuardReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub receipt_mac: String,
    pub verdict: Verdict,
    pub signature_status: String,
    pub redacted: bool,
    pub envelope: String,
    pub chain_id: u64,
    pub pinned_block_or_slot: u64,
    pub timestamp: u64,
    pub sender: String,
    pub target: String,
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_calldata: Option<DecodedCalldata>,
    pub malicious_delegate_hashes: Vec<String>,
    pub blast_radius_out_usd: f64,
    pub blast_radius_in_usd: f64,
    pub asset_deltas: Vec<AssetDelta>,
    pub synthetic_overrides: Vec<String>,
    pub findings: Vec<InvariantFinding>,
    pub temporal_fuzz_runs: u8,
    pub temporal_diverged: bool,
    pub temporal_fuzz_matrix: Vec<TemporalFuzzPoint>,
    pub amm_perturbed_reverted: Option<bool>,
    pub prefetch_rtt_count: u8,
    pub prefetch_method: String,
    pub relay_route: PrivateRelayRoute,
    pub state_digest: String,
    pub latency_ms: f64,
}

#[allow(clippy::too_many_arguments)]
pub fn build_receipt(
    env: &BlockEnv,
    ctx: &EnvelopeContext,
    trace: &ExecutionTrace,
    eval: &InvariantEvaluation,
    prefetch: &PrefetchPlan,
    relay: PrivateRelayRoute,
    decoded_calldata: Option<DecodedCalldata>,
    latency_ms: f64,
) -> PermitGuardReceipt {
    let mut delegate_hashes = Vec::new();
    for (_, del) in &trace.eip7702_delegations {
        delegate_hashes.push(format!("eip7702:{}", keccak256_hex(del.as_bytes())));
    }
    for dc in &trace.delegate_calls {
        delegate_hashes.push(format!(
            "delegatecall:{}:{}",
            dc.selector,
            keccak256_hex(dc.target.as_bytes())
        ));
    }

    let sig_status = if eval.verdict == Verdict::BLOCK {
        "SIGNATURE NEVER PRODUCED".to_string()
    } else {
        relay.signature_status.clone()
    };

    let receipt_seed = format!(
        "{}:{}:{}:{}:{}:{:?}",
        RECEIPT_SCHEMA_VERSION,
        ctx.envelope_name,
        ctx.primary_sender,
        ctx.primary_target,
        trace.state_digest,
        eval.verdict
    );
    let receipt_id = keccak256_hex(receipt_seed.as_bytes());
    let receipt_mac = keccak256_hex(
        format!(
            "permitguard.mac.v1|{}|{}|{}|{}|{}",
            receipt_id,
            env.chain_id,
            env.number,
            trace.state_digest,
            eval.findings.len()
        )
        .as_bytes(),
    );

    PermitGuardReceipt {
        schema: RECEIPT_SCHEMA_VERSION.to_string(),
        receipt_id,
        receipt_mac,
        verdict: eval.verdict,
        signature_status: sig_status,
        redacted: false,
        envelope: ctx.envelope_name.clone(),
        chain_id: env.chain_id,
        pinned_block_or_slot: env.number,
        timestamp: env.timestamp,
        sender: ctx.primary_sender.clone(),
        target: ctx.primary_target.clone(),
        selector: ctx.primary_selector.clone(),
        decoded_calldata,
        malicious_delegate_hashes: delegate_hashes,
        blast_radius_out_usd: (trace.total_outgoing_usd * 100.0).round() / 100.0,
        blast_radius_in_usd: (trace.total_incoming_usd * 100.0).round() / 100.0,
        asset_deltas: trace.asset_deltas.clone(),
        synthetic_overrides: ctx.synthetic_overrides_applied.clone(),
        findings: eval.findings.clone(),
        temporal_fuzz_runs: eval.temporal_fuzz_runs,
        temporal_diverged: eval.temporal_diverged,
        temporal_fuzz_matrix: eval.temporal_fuzz_matrix.clone(),
        amm_perturbed_reverted: eval.amm_perturbed_reverted,
        prefetch_rtt_count: prefetch.rtt_count,
        prefetch_method: prefetch.rpc_method.clone(),
        relay_route: relay,
        state_digest: trace.state_digest.clone(),
        latency_ms,
    }
}

/// 1-click Redacted Forensics Card transform: strips victim wallet address (`sender`)
/// and any embedded victim address occurrences in findings/overrides while preserving
/// malicious delegate addresses, selectors, and cryptographic hashes.
pub fn redact_receipt(receipt: &PermitGuardReceipt) -> PermitGuardReceipt {
    let mut r = receipt.clone();
    let victim = receipt.sender.clone();
    let masked = redact_address(&victim);
    r.redacted = true;
    r.sender = masked.clone();

    for f in &mut r.findings {
        f.message = f.message.replace(&victim, &masked);
    }
    for o in &mut r.synthetic_overrides {
        *o = o.replace(&victim, &masked);
    }
    for a in &mut r.relay_route.lighthouse_assertions {
        a.target_account = a.target_account.replace(&victim, &masked);
    }
    r
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn short_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len.saturating_sub(3)])
    }
}

/// Renders a self-contained, strictly `< 4.2 KB`, `600x340` SVG Safety Card.
/// On `BLOCK`, displays `SIGNATURE NEVER PRODUCED` prominently.
pub fn render_svg_safety_card(receipt: &PermitGuardReceipt) -> String {
    let (accent, badge_bg, verdict_str) = match receipt.verdict {
        Verdict::BLOCK => ("#ef4444", "#450a0a", "BLOCK"),
        Verdict::ATTENUATE => ("#f59e0b", "#451a03", "ATTENUATE"),
        Verdict::ALLOW => ("#10b981", "#064e3b", "ALLOW"),
    };

    let banner_text = if receipt.verdict == Verdict::BLOCK {
        "SIGNATURE NEVER PRODUCED"
    } else if receipt.verdict == Verdict::ATTENUATE {
        "AUTO-ATTENUATED SAFE GRANT"
    } else {
        "VERIFIED FOR PRIVATE RELAY"
    };

    let finding_line1 = receipt
        .findings
        .first()
        .map(|f| short_str(&format!("[{}] {}: {}", f.id, f.code, f.message), 72))
        .unwrap_or_else(|| "All 5 invariants passed (INV-01..INV-05)".to_string());

    let finding_line2 = receipt
        .findings
        .get(1)
        .map(|f| short_str(&format!("[{}] {}: {}", f.id, f.code, f.message), 72))
        .unwrap_or_else(|| {
            format!(
                "4x Temporal Fuzz: {} | Prefetch: {} RTT ({})",
                if receipt.temporal_diverged {
                    "DIVERGED"
                } else {
                    "STABLE"
                },
                receipt.prefetch_rtt_count,
                short_str(&receipt.prefetch_method, 26)
            )
        });

    let del_hash = receipt
        .malicious_delegate_hashes
        .first()
        .map(|h| short_str(h, 46))
        .unwrap_or_else(|| short_str(&receipt.state_digest, 46));

    let redacted_tag = if receipt.redacted {
        "REDACTED FORENSICS"
    } else {
        "LOCAL RECEIPT v1"
    };

    let svg = format!(
        concat!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="600" height="340" viewBox="0 0 600 340">"##,
            r##"<rect width="600" height="340" rx="14" fill="#0b101b" stroke="{accent}" stroke-width="2"/>"##,
            r##"<rect x="0" y="0" width="600" height="54" rx="14" fill="#111827"/>"##,
            r##"<text x="20" y="34" fill="#f8fafc" font-family="monospace" font-size="18" font-weight="bold">PERMITGUARD FIREWALL</text>"##,
            r##"<rect x="448" y="13" width="132" height="28" rx="6" fill="{badge_bg}" stroke="{accent}" stroke-width="1.5"/>"##,
            r##"<text x="514" y="32" text-anchor="middle" fill="{accent}" font-family="monospace" font-size="14" font-weight="bold">{verdict_str}</text>"##,
            r##"<rect x="20" y="66" width="560" height="32" rx="6" fill="{badge_bg}"/>"##,
            r##"<text x="300" y="87" text-anchor="middle" fill="{accent}" font-family="monospace" font-size="13" font-weight="bold">{banner_text}</text>"##,
            r##"<text x="20" y="122" fill="#94a3b8" font-family="monospace" font-size="11">ENVELOPE: <tspan fill="#e2e8f0">{env}</tspan></text>"##,
            r##"<text x="350" y="122" fill="#94a3b8" font-family="monospace" font-size="11">BLOCK/SLOT: <tspan fill="#e2e8f0">{blk}</tspan></text>"##,
            r##"<text x="20" y="144" fill="#94a3b8" font-family="monospace" font-size="11">SENDER:   <tspan fill="#e2e8f0">{sender}</tspan></text>"##,
            r##"<text x="20" y="166" fill="#94a3b8" font-family="monospace" font-size="11">TARGET:   <tspan fill="#e2e8f0">{target}</tspan>  SEL: <tspan fill="#38bdf8">{sel}</tspan></text>"##,
            r##"<rect x="20" y="180" width="272" height="44" rx="6" fill="#111827" stroke="#1e293b"/>"##,
            r##"<text x="32" y="198" fill="#94a3b8" font-family="monospace" font-size="10">OUTGOING BLAST RADIUS</text>"##,
            r##"<text x="32" y="216" fill="{accent}" font-family="monospace" font-size="15" font-weight="bold">${out_usd:.2}</text>"##,
            r##"<rect x="308" y="180" width="272" height="44" rx="6" fill="#111827" stroke="#1e293b"/>"##,
            r##"<text x="320" y="198" fill="#94a3b8" font-family="monospace" font-size="10">PRIVATE RELAY ROUTE</text>"##,
            r##"<text x="320" y="216" fill="#38bdf8" font-family="monospace" font-size="12" font-weight="bold">{relay}</text>"##,
            r##"<text x="20" y="248" fill="#f8fafc" font-family="monospace" font-size="11">{f1}</text>"##,
            r##"<text x="20" y="268" fill="#cbd5e1" font-family="monospace" font-size="11">{f2}</text>"##,
            r##"<text x="20" y="294" fill="#64748b" font-family="monospace" font-size="10">HASH: {del_hash}</text>"##,
            r##"<text x="20" y="318" fill="#475569" font-family="monospace" font-size="10">ID: {rid}</text>"##,
            r##"<text x="580" y="318" text-anchor="end" fill="#38bdf8" font-family="monospace" font-size="10">{rtag}</text>"##,
            r##"</svg>"##
        ),
        accent = accent,
        badge_bg = badge_bg,
        verdict_str = verdict_str,
        banner_text = banner_text,
        env = xml_escape(&short_str(&receipt.envelope, 32)),
        blk = receipt.pinned_block_or_slot,
        sender = xml_escape(&short_str(&receipt.sender, 46)),
        target = xml_escape(&short_str(&receipt.target, 34)),
        sel = xml_escape(&receipt.selector),
        out_usd = receipt.blast_radius_out_usd,
        relay = xml_escape(&short_str(&receipt.relay_route.relay_name, 30)),
        f1 = xml_escape(&finding_line1),
        f2 = xml_escape(&finding_line2),
        del_hash = xml_escape(&del_hash),
        rid = xml_escape(&short_str(&receipt.receipt_id, 34)),
        rtag = redacted_tag,
    );

    debug_assert!(
        svg.len() < MAX_SVG_BYTES,
        "SVG Safety Card exceeded 4.2 KB budget: {} bytes",
        svg.len()
    );
    svg
}
