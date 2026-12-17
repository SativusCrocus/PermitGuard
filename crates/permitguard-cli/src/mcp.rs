//! Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for AI agents
//! (Coinbase Agentic Wallet, Base x402, Solana Agent Kit, Claude/Gemini MCP clients).

use permitguard_core::prefetch::CacheTier;
use permitguard_core::{
    demo_bybit_safe_hijack, demo_permit2_batch_drain, demo_solana_clock_toctou,
    demo_tradertraitor_eip7702, evaluate_firewall, EvaluationRequest,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

pub fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                writeln!(stdout, "{}", err).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };

        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "permitguard-mcp", "version": "1.0.0" }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "permitguard_evaluate",
                            "description": "Simulate any EVM/SVM transaction, SafeTx, Permit2/Seaport typed data, ERC-4337 UserOp, or ERC-7715 session permission against all 5 hard-fail invariants (INV-01..INV-05) and return permitguard.receipt.v1 + 600x340 SVG Safety Card.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "request": { "type": "object" }
                                },
                                "required": ["request"]
                            }
                        },
                        {
                            "name": "permitguard_run_demo",
                            "description": "Run one of the 4 live exploit demos (bybit | eip7702 | permit2 | solana_clock) and inspect the blocked receipt and redacted forensics card.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "demo": { "type": "string", "enum": ["bybit", "eip7702", "permit2", "solana_clock"] }
                                },
                                "required": ["demo"]
                            }
                        }
                    ]
                }
            }),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or_default();
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_default();
                let call_result = match tool_name {
                    "permitguard_evaluate" => {
                        let req_val = args.get("request").cloned().unwrap_or_default();
                        match serde_json::from_value::<EvaluationRequest>(req_val)
                            .map_err(|e| e.to_string())
                            .and_then(|r| evaluate_firewall(&r, CacheTier::LmdbCli))
                        {
                            Ok(res) => json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&res).unwrap_or_default() }]
                            }),
                            Err(e) => json!({
                                "isError": true,
                                "content": [{ "type": "text", "text": e }]
                            }),
                        }
                    }
                    "permitguard_run_demo" => {
                        let demo = args.get("demo").and_then(|v| v.as_str()).unwrap_or("bybit");
                        let eval_req = match demo {
                            "bybit" => demo_bybit_safe_hijack(),
                            "eip7702" => demo_tradertraitor_eip7702(),
                            "permit2" => demo_permit2_batch_drain(),
                            "solana_clock" => demo_solana_clock_toctou(),
                            _ => demo_bybit_safe_hijack(),
                        };
                        match evaluate_firewall(&eval_req, CacheTier::LmdbCli) {
                            Ok(res) => json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&res).unwrap_or_default() }]
                            }),
                            Err(e) => json!({
                                "isError": true,
                                "content": [{ "type": "text", "text": e }]
                            }),
                        }
                    }
                    _ => json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("unknown tool: {}", tool_name) }]
                    }),
                };
                json!({ "jsonrpc": "2.0", "id": id, "result": call_result })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {}", method) }
            }),
        };

        writeln!(stdout, "{}", response).map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }

    Ok(())
}
