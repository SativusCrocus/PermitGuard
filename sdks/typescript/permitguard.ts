/**
 * PermitGuard TypeScript SDK — Drop-In Middleware for Viem, Coinbase Agentic Wallet,
 * Base x402 Payments, and Safe DAO Treasury Proposers.
 *
 * Routes signing & broadcast calls through `permitguard proxy --port 8545` (or local WASM)
 * before any private key signature is produced.
 */

export type Verdict = "ALLOW" | "ATTENUATE" | "BLOCK";

export interface PermitGuardReceiptV1 {
  schema: "permitguard.receipt.v1";
  receipt_id: string;
  receipt_mac: string;
  verdict: Verdict;
  signature_status: "SIGNATURE NEVER PRODUCED" | "READY_FOR_PRIVATE_RELAY";
  envelope: string;
  chain_id: number;
  pinned_block_or_slot: number;
  sender: string;
  target: string;
  selector: string;
  blast_radius_out_usd: number;
  blast_radius_in_usd: number;
  findings: Array<{ id: string; code: string; severity: string; message: string; remediated_action?: string }>;
  temporal_fuzz_runs: number;
  temporal_diverged: boolean;
  relay_route: {
    broadcast_allowed: boolean;
    relay_name: string;
    endpoint_url: string;
    rpc_method: string;
    max_block_number?: number;
  };
  latency_ms: number;
}

export interface PermitGuardClientOptions {
  proxyUrl?: string; // Default: http://127.0.0.1:8545
  apiKey?: string;
  failClosed?: boolean; // Default: true (never sign if firewall unreachable)
}

export class PermitGuardBlockedError extends Error {
  public readonly receipt: PermitGuardReceiptV1;
  public readonly svgSafetyCard?: string;

  constructor(receipt: PermitGuardReceiptV1, svgSafetyCard?: string) {
    const reasons = receipt.findings.map((f) => `[${f.id}] ${f.code}: ${f.message}`).join(" | ");
    super(`PERMITGUARD BLOCK (SIGNATURE NEVER PRODUCED): ${reasons}`);
    this.name = "PermitGuardBlockedError";
    this.receipt = receipt;
    this.svgSafetyCard = svgSafetyCard;
  }
}

export class PermitGuardClient {
  private readonly proxyUrl: string;
  private readonly apiKey?: string;
  private readonly failClosed: boolean;

  constructor(opts: PermitGuardClientOptions = {}) {
    this.proxyUrl = opts.proxyUrl ?? "http://127.0.0.1:8545";
    this.apiKey = opts.apiKey;
    this.failClosed = opts.failClosed ?? true;
  }

  async evaluate(request: Record<string, unknown>): Promise<{
    receipt: PermitGuardReceiptV1;
    svg_safety_card: string;
    redacted_receipt: PermitGuardReceiptV1;
    redacted_svg_card: string;
  }> {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.apiKey) headers["X-PermitGuard-Key"] = this.apiKey;

    const res = await fetch(this.proxyUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method: "permitguard_evaluate",
        params: request,
      }),
    });

    const json = (await res.json()) as {
      result?: {
        receipt: PermitGuardReceiptV1;
        svg_safety_card: string;
        redacted_receipt: PermitGuardReceiptV1;
        redacted_svg_card: string;
      };
      error?: { message: string; data?: { receipt?: PermitGuardReceiptV1; svg_safety_card?: string } };
    };

    if (json.error?.data?.receipt) {
      throw new PermitGuardBlockedError(json.error.data.receipt, json.error.data.svg_safety_card);
    }
    if (!json.result) {
      if (this.failClosed) {
        throw new Error(`PermitGuard fail-closed: ${json.error?.message ?? "unreachable"}`);
      }
      throw new Error("PermitGuard returned empty response");
    }
    if (json.result.receipt.verdict === "BLOCK") {
      throw new PermitGuardBlockedError(json.result.receipt, json.result.svg_safety_card);
    }
    return json.result;
  }

  /**
   * Drop-in EIP-1193 / Viem custom transport wrapper for Coinbase Agentic Wallet & Base x402 agents.
   * Intercepts signing methods before delegating to the underlying signer/wallet provider.
   */
  wrapEip1193Provider<T extends { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> }>(
    provider: T
  ): T {
    const guardedMethods = new Set([
      "eth_sendTransaction",
      "eth_sendUserOperation",
      "eth_signTypedData_v4",
      "wallet_requestExecutionPermissions",
      "wallet_grantPermissions",
    ]);

    return {
      ...provider,
      request: async (args: { method: string; params?: unknown[] }) => {
        if (guardedMethods.has(args.method)) {
          const res = await fetch(this.proxyUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method: args.method, params: args.params ?? [] }),
          });
          const body = (await res.json()) as {
            error?: { data?: { receipt?: PermitGuardReceiptV1; svg_safety_card?: string }; message?: string };
          };
          if (body.error?.data?.receipt) {
            throw new PermitGuardBlockedError(body.error.data.receipt, body.error.data.svg_safety_card);
          }
          if (body.error && this.failClosed) {
            throw new Error(`PermitGuard blocked ${args.method}: ${body.error.message}`);
          }
        }
        return provider.request(args);
      },
    };
  }
}
