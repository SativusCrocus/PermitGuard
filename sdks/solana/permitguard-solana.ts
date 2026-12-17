/**
 * PermitGuard Solana SDK — Pre-Sign LiteSVM Clock-Warp Guard + Solana Lighthouse Assertions + Jito Bundles.
 * Designed for Solana Agent Kit & automated trading bots.
 */

export const LIGHTHOUSE_PROGRAM_ID = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95";
export const JITO_MAINNET_BUNDLE_ENDPOINT = "https://mainnet.block-engine.jito.wtf/api/v1/bundles";

export interface SolanaGuardConfig {
  proxyUrl?: string;
  jitoEndpoint?: string;
  maxLossUsd?: number;
}

export interface LighthouseAssertionSpec {
  instruction: "AssertAccountInfo" | "AssertTokenAccount";
  programId: string;
  targetAccount: string;
  minPostBalance: bigint;
}

/**
 * Constructs Solana Lighthouse post-execution assertion specs so even if an on-chain program
 * attempts a post-simulation Clock-flip drain, the transaction atomically reverts on-chain.
 */
export function buildLighthouseAssertions(
  signerPubkey: string,
  tokenAccountPubkey: string,
  minPostLamports: bigint,
  minPostTokenUnits: bigint
): LighthouseAssertionSpec[] {
  return [
    {
      instruction: "AssertAccountInfo",
      programId: LIGHTHOUSE_PROGRAM_ID,
      targetAccount: signerPubkey,
      minPostBalance: minPostLamports,
    },
    {
      instruction: "AssertTokenAccount",
      programId: LIGHTHOUSE_PROGRAM_ID,
      targetAccount: tokenAccountPubkey,
      minPostBalance: minPostTokenUnits,
    },
  ];
}

/**
 * Evaluates a Solana transaction through PermitGuard LiteSVM (+30/+150 slot Clock warp)
 * and throws before signing if `INV-02` (BPFLoaderUpgradeable) or `INV-05` (`CRITICAL_TOCTOU_TRAP`) fires.
 */
export async function guardSolanaTransaction(
  payload: {
    signer: string;
    recent_blockhash: string;
    base_slot: number;
    alt_pubkeys: string[];
    instructions: Array<{ program_id: string; action: string; amount_usd: number }>;
  },
  config: SolanaGuardConfig = {}
): Promise<{ verdict: string; jitoEndpoint: string; lighthouseProgram: string }> {
  const proxyUrl = config.proxyUrl ?? "http://127.0.0.1:8545";
  const res = await fetch(proxyUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: Date.now(),
      method: "permitguard_evaluate",
      params: {
        envelope: { envelope: "SolanaTransaction", ...payload },
        block_env: { number: payload.base_slot, timestamp: Math.floor(Date.now() / 1000), coinbase: "Jito", chain_id: 101 },
      },
    }),
  });
  const json = (await res.json()) as { result?: { receipt: { verdict: string; findings: Array<{ code: string; message: string }> } } };
  const receipt = json.result?.receipt;
  if (!receipt || receipt.verdict === "BLOCK") {
    const msg = receipt?.findings?.map((f) => `${f.code}: ${f.message}`).join("; ") ?? "Blocked by PermitGuard";
    throw new Error(`PERMITGUARD SOLANA BLOCK (SIGNATURE NEVER PRODUCED): ${msg}`);
  }
  return {
    verdict: receipt.verdict,
    jitoEndpoint: config.jitoEndpoint ?? JITO_MAINNET_BUNDLE_ENDPOINT,
    lighthouseProgram: LIGHTHOUSE_PROGRAM_ID,
  };
}
