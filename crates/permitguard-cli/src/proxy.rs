//! Native local JSON-RPC 2.0 Firewall Proxy (`permitguard proxy --port 8545`).
//!
//! Intercepts `eth_sendTransaction`, `eth_sendUserOperation`, `eth_signTypedData_v4`,
//! `wallet_requestExecutionPermissions`, `wallet_grantPermissions`, `signTransaction`,
//! and `signAndSendTransaction` before any signature is produced.

use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use permitguard_core::envelopes::{
    EthSendTransactionPayload, FirewallEnvelope, SafeExecTransactionPayload,
};
use permitguard_core::invariants::{FirewallPolicy, Verdict};
use permitguard_core::prefetch::CacheTier;
use permitguard_core::relay::EvmRelayPreference;
use permitguard_core::vm::{BlockEnv, CacheDb};
use permitguard_core::{evaluate_firewall, EvaluationRequest};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct ProxyState {
    pub policy: Arc<FirewallPolicy>,
    pub relay_pref: EvmRelayPreference,
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    #[serde(default)]
    pub jsonrpc: String,
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    #[allow(dead_code)]
    #[serde(default)]
    pub jsonrpc: String,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<serde_json::Value>,
}

pub async fn run_proxy_server(port: u16, policy: FirewallPolicy) -> Result<(), String> {
    let state = ProxyState {
        policy: Arc::new(policy),
        relay_pref: EvmRelayPreference::FlashbotsProtect,
    };
    let app = Router::new()
        .route("/", post(handle_rpc))
        .route("/rpc", post(handle_rpc))
        .with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {}: {}", addr, e))?;

    eprintln!(
        "[PermitGuard] Non-custodial JSON-RPC firewall proxy listening on http://{}",
        addr
    );
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("proxy server error: {}", e))
}

async fn handle_rpc(
    State(state): State<ProxyState>,
    Json(req): Json<JsonRpcRequest>,
) -> (StatusCode, Json<JsonRpcResponse>) {
    // Support direct PermitGuard envelope evaluation via `permitguard_evaluate`
    if req.method == "permitguard_evaluate" {
        if let Ok(eval_req) = serde_json::from_value::<EvaluationRequest>(req.params.clone()) {
            return match evaluate_firewall(&eval_req, CacheTier::LmdbCli) {
                Ok(resp) => (
                    StatusCode::OK,
                    Json(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: Some(serde_json::to_value(resp).unwrap_or_default()),
                        error: None,
                    }),
                ),
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: None,
                        error: Some(serde_json::json!({"code": -32602, "message": e})),
                    }),
                ),
            };
        }
    }

    // Parse standard JSON-RPC wallet/agent signing methods into a FirewallEnvelope
    let envelope = match req.method.as_str() {
        "eth_sendTransaction" => {
            let p0 = req.params.get(0).cloned().unwrap_or_default();
            let from = p0
                .get("from")
                .and_then(|v| v.as_str())
                .unwrap_or("0x0000000000000000000000000000000000000000")
                .to_string();
            let to = p0
                .get("to")
                .and_then(|v| v.as_str())
                .unwrap_or("0x0000000000000000000000000000000000000000")
                .to_string();
            let data = p0
                .get("data")
                .or_else(|| p0.get("input"))
                .and_then(|v| v.as_str())
                .unwrap_or("0x")
                .to_string();
            let tx_type = p0.get("type").and_then(|v| v.as_u64()).unwrap_or(2) as u8;
            let auth_list = p0
                .get("authorizationList")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();

            FirewallEnvelope::EthSendTransaction(EthSendTransactionPayload {
                tx_type,
                from,
                to,
                value_wei: 0,
                data_hex: data,
                authorization_list: auth_list,
                swap: None,
                simulated_sstore_mutations: Vec::new(),
                simulated_delegate_calls: Vec::new(),
                raw_bytecode_hex: None,
                temporal_trap_mode: None,
            })
        }
        "safe_execTransaction" => {
            match serde_json::from_value::<SafeExecTransactionPayload>(
                req.params.get(0).cloned().unwrap_or_default(),
            ) {
                Ok(safe) => FirewallEnvelope::SafeExecTransaction(safe),
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(JsonRpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(serde_json::json!({
                                "code": -32602,
                                "message": format!("invalid SafeTx params: {}", e)
                            })),
                        }),
                    );
                }
            }
        }
        "eth_sendUserOperation"
        | "eth_signTypedData_v4"
        | "wallet_requestExecutionPermissions"
        | "wallet_grantPermissions"
        | "signTransaction"
        | "signAndSendTransaction" => {
            match serde_json::from_value::<FirewallEnvelope>(
                req.params.get(0).cloned().unwrap_or_default(),
            ) {
                Ok(env) => env,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(JsonRpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(serde_json::json!({
                                "code": -32602,
                                "message": format!("could not decode {} envelope: {}", req.method, e)
                            })),
                        }),
                    );
                }
            }
        }
        _ => {
            return (
                StatusCode::OK,
                Json(JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req.id,
                    result: Some(serde_json::json!({
                        "status": "PASSTHROUGH_READ_ONLY",
                        "method": req.method
                    })),
                    error: None,
                }),
            );
        }
    };

    let eval_req = EvaluationRequest {
        envelope,
        block_env: BlockEnv::default(),
        cache_db: CacheDb::default(),
        policy: (*state.policy).clone(),
        relay_preference: state.relay_pref,
        contract_known: true,
    };

    match evaluate_firewall(&eval_req, CacheTier::LmdbCli) {
        Ok(resp) => {
            if resp.receipt.verdict == Verdict::BLOCK {
                (
                    StatusCode::FORBIDDEN,
                    Json(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: None,
                        error: Some(serde_json::json!({
                            "code": -32001,
                            "message": "BLOCKED BY PERMITGUARD: SIGNATURE NEVER PRODUCED",
                            "data": resp
                        })),
                    }),
                )
            } else {
                (
                    StatusCode::OK,
                    Json(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: Some(serde_json::to_value(resp).unwrap_or_default()),
                        error: None,
                    }),
                )
            }
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                result: None,
                error: Some(serde_json::json!({"code": -32000, "message": e})),
            }),
        ),
    }
}
