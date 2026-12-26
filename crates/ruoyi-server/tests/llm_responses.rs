//! OpenAI Responses 协议（`/v1/responses`）与「仅开放 Responses」网关自动回退集成测试（无需数据库）。

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use ruoyi_harness::{
    ModelProvider, ModelRequest, OpenAiCompatProvider, ProviderConfig, ToolCall, TranscriptMessage,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Capture {
    paths: Vec<String>,
    uas: Vec<String>,
    bodies: Vec<Value>,
}

async fn start_server() -> (String, Arc<Mutex<Capture>>, tokio::task::JoinHandle<()>) {
    let cap = Arc::new(Mutex::new(Capture::default()));
    let cap2 = cap.clone();
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                |State(cap): State<Arc<Mutex<Capture>>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    {
                        let mut c = cap.lock().unwrap();
                        c.paths.push("/v1/chat/completions".into());
                        c.uas.push(
                            headers
                                .get("user-agent")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string(),
                        );
                        c.bodies.push(body);
                    }
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": {
                                "code": "invalid_request_error",
                                "message": "本站当前仅开放 OpenAI Responses 协议（/v1/responses），请在客户端切换到 Responses 接口模式（如 Codex CLI / OpenCode）",
                                "type": "invalid_request_error"
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/responses",
            post(
                |State(cap): State<Arc<Mutex<Capture>>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let want_stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
                    let has_tool_output = body
                        .get("input")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .any(|i| i.get("type").and_then(|t| t.as_str()) == Some("function_call_output"))
                        })
                        .unwrap_or(false);
                    {
                        let mut c = cap.lock().unwrap();
                        c.paths.push("/v1/responses".into());
                        c.uas.push(
                            headers
                                .get("user-agent")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string(),
                        );
                        c.bodies.push(body);
                    }
                    if want_stream {
                        let sse = concat!(
                            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hel\"}\n\n",
                            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"lo\"}\n\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"Hello\"}]}],\"usage\":{\"input_tokens\":10,\"output_tokens\":2,\"total_tokens\":12}}}\n\n",
                            "data: [DONE]\n\n"
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(axum::body::Body::from(sse))
                            .unwrap();
                    }
                    let output = if has_tool_output {
                        json!([{"type":"message","content":[{"type":"output_text","text":"北京晴 25 度"}]}])
                    } else {
                        json!([
                            {"type":"message","content":[{"type":"output_text","text":"OK"}]},
                            {"type":"function_call","id":"fc_1","call_id":"call_77","name":"get_weather","arguments":"{\"city\":\"北京\"}"}
                        ])
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "completed",
                            "output": output,
                            "usage": {"input_tokens": 54, "output_tokens": 18, "total_tokens": 72}
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(cap2);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1"), cap, handle)
}

fn req_with_tool() -> ModelRequest {
    ModelRequest {
        model: "gpt-6.3-astra".into(),
        system: "You are a probe.".into(),
        messages: vec![TranscriptMessage::user("北京天气")],
        tools: vec![json!({
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "weather",
                "parameters": {"type":"object","properties":{"city":{"type":"string"}}}
            }
        })],
    }
}

#[tokio::test]
async fn openai_responses_protocol_and_auto_fallback_work() {
    let (base, cap, handle) = start_server().await;
    let ua = "codex_cli_rs/0.125.0 (Ubuntu 22.4.0; x86_64) xterm-256color";

    // 1) 显式 openai-responses：直接打 /v1/responses，不经过 chat/completions
    let p = OpenAiCompatProvider::new(&base, "sk-test", "gpt-6.3-astra")
        .with_config(ProviderConfig {
            format: "openai-responses".into(),
            user_agent: ua.into(),
            ..Default::default()
        })
        .unwrap();
    let r = p.complete(req_with_tool()).await.unwrap();
    assert_eq!(r.content, "OK");
    assert_eq!(r.tool_calls.len(), 1);
    assert_eq!(r.tool_calls[0].id, "call_77");
    assert_eq!(r.tool_calls[0].name, "get_weather");
    assert_eq!(r.tool_calls[0].arguments["city"], "北京");
    assert_eq!(r.usage.prompt_tokens, 54);
    {
        let c = cap.lock().unwrap();
        assert_eq!(c.paths, vec!["/v1/responses"]);
        assert_eq!(c.uas[0], ua);
        assert_eq!(c.bodies[0]["tools"][0]["name"], "get_weather");
    }

    // 2) 多轮工具结果回放（assistant function_call + tool function_call_output）
    let mut req2 = req_with_tool();
    req2.messages.push(TranscriptMessage::assistant(
        "",
        vec![ToolCall {
            id: "call_77".into(),
            name: "get_weather".into(),
            arguments: json!({"city": "北京"}),
        }],
    ));
    req2.messages.push(TranscriptMessage::tool(
        "call_77",
        "get_weather",
        "晴 25 度",
    ));
    let r2 = p.complete(req2).await.unwrap();
    assert_eq!(r2.content, "北京晴 25 度");

    // 3) openai 协议配置但网关只开放 Responses：自动回退到 /responses
    let cap_before = cap.lock().unwrap().paths.len();
    let p_auto = OpenAiCompatProvider::new(&base, "sk-test", "gpt-6.3-astra")
        .with_config(ProviderConfig {
            format: "openai".into(),
            user_agent: ua.into(),
            ..Default::default()
        })
        .unwrap();
    let r3 = p_auto.complete(req_with_tool()).await.unwrap();
    assert_eq!(r3.content, "OK");
    assert_eq!(r3.tool_calls.len(), 1);
    {
        let c = cap.lock().unwrap();
        assert_eq!(c.paths[cap_before], "/v1/chat/completions");
        assert_eq!(c.paths[cap_before + 1], "/v1/responses");
    }

    // 4) 流式 Responses：增量转发 + 完整结果
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let mut req4 = req_with_tool();
    req4.tools.clear();
    let rs = p.complete_stream(req4, tx).await.unwrap();
    assert_eq!(rs.content, "Hello");
    assert_eq!(rs.usage.total_tokens, 12);
    let mut got = String::new();
    while let Ok(Some(d)) =
        tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await
    {
        got.push_str(&d);
    }
    assert_eq!(got, "Hello");

    handle.abort();
}
