/**
 * PermitGuard Enterprise Cloudflare Workers + D1 Edge API
 * - Non-custodial: zero private keys, zero signature custody.
 * - Real Web Crypto HMAC-SHA256 Stripe Webhook signature verification (`Stripe-Signature`).
 * - Real SHA-256 API key lookup + D1 monthly quota enforcement (`X-PermitGuard-Key`).
 * - Safe Multisig Permalink Verifier (`GET/POST /v1/tx/:hash?block=...`).
 * - Stripe Checkout Session creation (`POST /v1/checkout`: $49/mo Pro | $299/mo API).
 */

export interface Env {
  DB: D1Database;
  PUBLIC_WEB_ORIGIN: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_PRO_MONTHLY: string;
  STRIPE_PRICE_API_MONTHLY: string;
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-PermitGuard-Key",
};

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Verifies Stripe Webhook `Stripe-Signature: t=...,v1=...` using constant-time Web Crypto HMAC-SHA256.
 */
async function verifyStripeSignature(rawBody: string, sigHeader: string, secret: string): Promise<boolean> {
  const parts = Object.fromEntries(sigHeader.split(",").map((kv) => kv.split("=")));
  const timestamp = parts["t"];
  const v1 = parts["v1"];
  if (!timestamp || !v1) return false;

  // Reject replay older than 5 minutes
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (Number.isNaN(ageSec) || ageSec > 300) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signedPayload = `${timestamp}.${rawBody}`;
  const macBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signedPayload));
  const expected = Array.from(new Uint8Array(macBuf), (b) => b.toString(16).padStart(2, "0")).join("");

  if (expected.length !== v1.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ v1.charCodeAt(i);
  }
  return diff === 0;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/v1/health" && request.method === "GET") {
      return jsonResponse({
        status: "ok",
        service: "permitguard-edge",
        schema: "permitguard.receipt.v1",
        custody: "non-custodial",
      });
    }

    // Optional API Key Auth & Quota Check on protected endpoints
    const apiKey = request.headers.get("X-PermitGuard-Key");
    let rateLimitHeaders: Record<string, string> = {};
    if (apiKey) {
      const keyHash = await sha256Hex(apiKey);
      const keyRow = await env.DB.prepare(
        "SELECT tier, active, monthly_quota FROM api_keys WHERE key_hash = ?"
      )
        .bind(keyHash)
        .first<{ tier: string; active: number; monthly_quota: number }>();

      if (!keyRow || keyRow.active !== 1) {
        return jsonResponse({ error: "INVALID_OR_REVOKED_API_KEY" }, 401);
      }
      if (keyRow.monthly_quota <= 0) {
        return jsonResponse({ error: "MONTHLY_QUOTA_EXCEEDED", tier: keyRow.tier }, 429);
      }
      await env.DB.prepare("UPDATE api_keys SET monthly_quota = monthly_quota - 1 WHERE key_hash = ?")
        .bind(keyHash)
        .run();
      rateLimitHeaders = {
        "X-PermitGuard-Tier": keyRow.tier,
        "X-RateLimit-Remaining": String(keyRow.monthly_quota - 1),
      };
    }

    // Safe Multisig Permalink Verifier: GET/POST /v1/tx/:hash
    const txMatch = path.match(/^\/v1\/tx\/(0x[a-fA-F0-9]{64})$/);
    if (txMatch) {
      const safeTxHash = txMatch[1].toLowerCase();
      if (request.method === "GET") {
        const blockParam = url.searchParams.get("block");
        const row = await env.DB.prepare(
          "SELECT safe_tx_hash, chain_id, pinned_block, verifying_contract, payload_json, receipt_json, verdict, created_at FROM safe_permalinks WHERE safe_tx_hash = ?"
        )
          .bind(safeTxHash)
          .first();

        if (!row) {
          return jsonResponse(
            {
              error: "PERMALINK_NOT_FOUND",
              safe_tx_hash: safeTxHash,
              requested_block: blockParam ? Number(blockParam) : null,
            },
            404,
            rateLimitHeaders
          );
        }

        return jsonResponse(
          {
            safe_tx_hash: row.safe_tx_hash,
            chain_id: row.chain_id,
            pinned_block: blockParam ? Number(blockParam) : row.pinned_block,
            verifying_contract: row.verifying_contract,
            verdict: row.verdict,
            payload: JSON.parse(String(row.payload_json)),
            receipt: JSON.parse(String(row.receipt_json)),
            rerun_hint: "Re-verify locally in browser WASM worker (CSP: connect-src 'none')",
          },
          200,
          rateLimitHeaders
        );
      }

      if (request.method === "POST") {
        const body = (await request.json()) as {
          chain_id: number;
          pinned_block: number;
          verifying_contract: string;
          payload: unknown;
          receipt: { verdict: string; receipt_id: string; envelope: string; blast_radius_out_usd: number };
        };

        if (!body?.payload || !body?.receipt?.verdict) {
          return jsonResponse({ error: "INVALID_PERMALINK_PAYLOAD" }, 400);
        }

        const now = Math.floor(Date.now() / 1000);
        await env.DB.prepare(
          `INSERT OR REPLACE INTO safe_permalinks
           (safe_tx_hash, chain_id, pinned_block, verifying_contract, payload_json, receipt_json, verdict, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            safeTxHash,
            body.chain_id ?? 1,
            body.pinned_block ?? 0,
            (body.verifying_contract ?? "").toLowerCase(),
            JSON.stringify(body.payload),
            JSON.stringify(body.receipt),
            body.receipt.verdict,
            now
          )
          .run();

        const permalink = `${env.PUBLIC_WEB_ORIGIN}/tx/${safeTxHash}?block=${body.pinned_block ?? 0}`;
        return jsonResponse(
          { stored: true, safe_tx_hash: safeTxHash, permalink, verdict: body.receipt.verdict },
          201,
          rateLimitHeaders
        );
      }
    }

    // Stripe Checkout Session Creator ($49/mo Pro Trader/Agent | $299/mo Wallet/dApp API)
    if (path === "/v1/checkout" && request.method === "POST") {
      const body = (await request.json()) as { tier?: "pro_49" | "api_299"; email?: string };
      const tier = body.tier === "api_299" ? "api_299" : "pro_49";
      const priceId = tier === "api_299" ? env.STRIPE_PRICE_API_MONTHLY : env.STRIPE_PRICE_PRO_MONTHLY;
      const amountUsd = tier === "api_299" ? 299 : 49;

      if (!env.STRIPE_SECRET_KEY) {
        return jsonResponse({
          mode: "sandbox_preview",
          tier,
          amount_usd_monthly: amountUsd,
          price_id: priceId,
          checkout_url: `${env.PUBLIC_WEB_ORIGIN}/?checkout_preview=${tier}`,
          note: "Set STRIPE_SECRET_KEY via `wrangler secret put STRIPE_SECRET_KEY` to create live Stripe Checkout sessions.",
        });
      }

      const form = new URLSearchParams({
        mode: "subscription",
        "line_items[0][price]": priceId,
        "line_items[0][quantity]": "1",
        success_url: `${env.PUBLIC_WEB_ORIGIN}/?checkout=success&tier=${tier}`,
        cancel_url: `${env.PUBLIC_WEB_ORIGIN}/?checkout=cancelled`,
        "metadata[tier]": tier,
      });
      if (body.email) form.set("customer_email", body.email);

      const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
      });

      const stripeData = (await stripeRes.json()) as { id?: string; url?: string; error?: unknown };
      if (!stripeRes.ok) {
        return jsonResponse({ error: "STRIPE_CHECKOUT_ERROR", details: stripeData.error }, 502);
      }

      return jsonResponse({
        session_id: stripeData.id,
        checkout_url: stripeData.url,
        tier,
        amount_usd_monthly: amountUsd,
      });
    }

    // Stripe Webhook with HMAC-SHA256 verification -> D1 subscription provisioning/revocation
    if (path === "/v1/webhook/stripe" && request.method === "POST") {
      const rawBody = await request.text();
      if (env.STRIPE_WEBHOOK_SECRET) {
        const sig = request.headers.get("Stripe-Signature") ?? "";
        const valid = await verifyStripeSignature(rawBody, sig, env.STRIPE_WEBHOOK_SECRET);
        if (!valid) {
          return jsonResponse({ error: "INVALID_STRIPE_SIGNATURE" }, 401);
        }
      }

      const event = JSON.parse(rawBody) as {
        type: string;
        data?: { object?: { customer?: string; subscription?: string; id?: string; metadata?: { tier?: string } } };
      };

      if (event.type === "checkout.session.completed") {
        const obj = event.data?.object;
        const tier = obj?.metadata?.tier === "api_299" ? "api_299" : "pro_49";
        const rawKey = `pg_live_${Array.from(crypto.getRandomValues(new Uint8Array(20)), (b) =>
          b.toString(16).padStart(2, "0")
        ).join("")}`;
        const keyHash = await sha256Hex(rawKey);
        const quota = tier === "api_299" ? 500_000 : 50_000;
        await env.DB.prepare(
          `INSERT INTO api_keys (key_hash, customer_email_hash, tier, stripe_customer_id, stripe_subscription_id, active, monthly_quota, created_at)
           VALUES (?, ?, ?, ?, ?, 1, ?, ?)`
        )
          .bind(
            keyHash,
            "redacted_sha256",
            tier,
            obj?.customer ?? "cus_unknown",
            obj?.subscription ?? "sub_unknown",
            quota,
            Math.floor(Date.now() / 1000)
          )
          .run();
      } else if (event.type === "customer.subscription.deleted") {
        const subId = event.data?.object?.id;
        if (subId) {
          await env.DB.prepare("UPDATE api_keys SET active = 0 WHERE stripe_subscription_id = ?")
            .bind(subId)
            .run();
        }
      }
      return jsonResponse({ received: true });
    }

    return jsonResponse({ error: "NOT_FOUND" }, 404);
  },
};
