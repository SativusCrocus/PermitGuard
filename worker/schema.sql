-- PermitGuard Cloudflare D1 Schema (Non-Custodial: Zero Private Keys, Zero Victim PII)

CREATE TABLE IF NOT EXISTS safe_permalinks (
  safe_tx_hash TEXT PRIMARY KEY,
  chain_id INTEGER NOT NULL,
  pinned_block INTEGER NOT NULL,
  verifying_contract TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  receipt_json TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('ALLOW', 'ATTENUATE', 'BLOCK')),
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_safe_permalinks_block ON safe_permalinks (chain_id, pinned_block);

CREATE TABLE IF NOT EXISTS api_keys (
  key_hash TEXT PRIMARY KEY,
  customer_email_hash TEXT NOT NULL,
  tier TEXT NOT NULL CHECK (tier IN ('pro_49', 'api_299')),
  stripe_customer_id TEXT,
  stripe_subscription_id TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  monthly_quota INTEGER NOT NULL DEFAULT 50000,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS receipt_digests (
  receipt_id TEXT PRIMARY KEY,
  verdict TEXT NOT NULL,
  envelope TEXT NOT NULL,
  chain_id INTEGER NOT NULL,
  pinned_block INTEGER NOT NULL,
  blast_radius_out_usd REAL NOT NULL,
  malicious_delegate_hash TEXT,
  created_at INTEGER NOT NULL
);
