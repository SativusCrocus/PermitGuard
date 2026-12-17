<p align="center"><img src="web/mark.svg" width="54" alt=""></p>
<h1 align="center">PermitGuard</h1>
<p align="center">See what a signature could authorise before a wallet gets involved.</p>
<p align="center"><a href="https://permitguard.vercel.app/"><b>Open the simulator</b></a>　 ·　 <a href="https://permitguard.vercel.app/walkthrough.mp4">Watch the 54-second film</a>　 ·　 <a href="#run-locally">Run locally</a></p>

[![PermitGuard showing the blocked Permit2 sample and its two findings](docs/console.png)](https://permitguard.vercel.app/)

## Follow one approval

One Permit2 request can cover several assets. In the **Batch permit** sample, the policy flags an unlimited approval and an expiry outside the permitted window. Open **Asset changes** to see how the model arrives at **$319,400** in potential outflow.

| Permission | Modelled exposure |
| --- | ---: |
| USDC | $185,000 |
| WETH | $134,400 |

Open **Receipt** to inspect the result, switch to the redacted version or save a JSON file or SVG card. Then try **Guarded swap**. Its $1,000 outflow passes the sample policy. The amount alone does not determine the verdict.

> The browser runs five predefined scenarios. It never connects to a wallet, reads live balances, signs or broadcasts. ALLOW means the model found no blocking rule for that input. It provides no guarantee about a live transaction.

## Inside the browser

![Animated flow from a sample and settings through asset modelling and policy checks in a Web Worker to a local receipt](docs/architecture.svg)

The page loads a [WebAssembly module](web/permitguard_wasm.wasm) and passes it to a [dedicated worker](web/sim-worker.js). The worker calls the [Rust interface](crates/permitguard-wasm/src/lib.rs). The [policy engine](crates/permitguard-core/src/invariants.rs) evaluates the modelled trace and returns findings, asset changes and exportable receipts. Vercel serves the worker with `connect-src 'none'`.

**Calldata decoder** is a separate path. Load the example or enter public EVM calldata to inspect supported selectors, parameters and risk tags. Decoding cannot establish a transaction’s safety. Keep keys and recovery phrases out of the tool.

| Sample | What to inspect | Default verdict |
| --- | --- | --- |
| Batch permit | Token limits and expiry | BLOCK |
| Safe takeover | Control changes during a delegated call | BLOCK |
| Account delegation | Unapproved EIP-7702 delegate | BLOCK |
| Delayed transfer | Changed behaviour at a later Solana slot | BLOCK |
| Guarded swap | Expected asset return and slippage | ALLOW |

## Run locally

Serve the static directory from the repository root with Python 3. Open [localhost:8080](http://localhost:8080) in a modern browser.

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Test the checked-in browser module with Node.js 20 or later. The suite checks all five verdicts, receipt redaction flags, SVG output, Permit2 exposure, a pinned block override and an ABI decode.

```sh
node tests/browser.mjs
```

### Rust development

With stable Rust and rustup installed, run the workspace tests and a CLI example. To replace the browser binary, build the WASM target and copy the output before repeating the browser tests.

```sh
cargo test --locked --workspace --all-targets
cargo run --locked -p permitguard-cli -- demo permit2 --redacted
rustup target add wasm32-unknown-unknown
cargo build --locked --release -p permitguard-wasm --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/permitguard_wasm.wasm web/
node tests/browser.mjs
```

## Deployment boundaries

[Vercel configuration](vercel.json) publishes only `web/`. The [CLI and MCP adapter](crates/permitguard-cli/src), [SDKs](sdks) and [Cloudflare service](worker) are separate development components. The public site has no billing, hosted verification or live relay integration. Review the source and independently validate the model before considering any use with real assets. Check exported receipts for identifying details before sharing them.
