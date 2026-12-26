//! 模型提供方抽象：`ModelProvider` trait + 确定性 Mock + OpenAI 兼容网关。

use crate::freehand::TranscriptMessage;
use crate::gdr::{Candidate, DecisionBank};
use crate::guard::Guard;
use crate::meter::Usage;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<TranscriptMessage>,
    pub tools: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    pub finish_reason: String,
}

#[async_trait]
pub trait ModelProvider: Send + Sync {
    async fn complete(&self, req: ModelRequest) -> Result<ModelResponse, String>;
    /// 流式补全：把增量文本片段发送到 `tx`，最终返回完整响应（默认实现退化为非流式一次性发送）。
    async fn complete_stream(
        &self,
        req: ModelRequest,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> Result<ModelResponse, String> {
        let resp = self.complete(req).await?;
        let _ = tx.send(resp.content.clone()).await;
        Ok(resp)
    }
    fn name(&self) -> &str {
        "model-provider"
    }
}

/// 脚本化 Mock 步骤。
#[derive(Debug, Clone)]
pub enum MockStep {
    Tool {
        content: String,
        calls: Vec<ToolCall>,
        prompt_tokens: u64,
        completion_tokens: u64,
    },
    Final {
        content: String,
        prompt_tokens: u64,
        completion_tokens: u64,
    },
}

/// 确定性 Mock 模型：离线演示 / 测试专用，不调用任何真实 API。
pub struct MockProvider {
    steps: Vec<MockStep>,
    idx: AtomicUsize,
    model: String,
}

impl MockProvider {
    pub fn new(steps: Vec<MockStep>) -> Self {
        Self {
            steps,
            idx: AtomicUsize::new(0),
            model: "mock-ruoyi-agent".into(),
        }
    }

    pub fn with_model(mut self, model: &str) -> Self {
        self.model = model.to_string();
        self
    }

    /// 默认渗透测试演示脚本：
    /// 慢调用 1 探测健康接口并内联 `<CHISEL_PLAN>` 决策库（A/B/C 三级未来回调）；
    /// 之后 A/B/C 由 GDR+CCS 快速路径依次执行（跳过 3 次慢模型调用）；
    /// 慢调用 2 给出最终中文总结。
    pub fn default_pentest_script() -> Self {
        let bank = build_default_bank();
        let bank_json = serde_json::to_string(&json!({
            "root_id": bank.root_id,
            "candidates": bank.candidates,
        }))
        .unwrap_or_else(|_| "{}".into());
        let content1 = format!(
            "先探测目标健康接口，并登记后续可复用决策库（GDR/CCS）：\n<CHISEL_PLAN>{bank_json}</CHISEL_PLAN>"
        );
        let steps = vec![
            MockStep::Tool {
                content: content1,
                calls: vec![ToolCall {
                    id: "call-1".into(),
                    name: "bash".into(),
                    arguments: json!({
                        "command": "curl -s http://127.0.0.1:8080/api/health",
                        "description": "探测目标健康接口",
                        "timeout_s": 20
                    }),
                }],
                prompt_tokens: 900,
                completion_tokens: 260,
            },
            MockStep::Final {
                content: "已完成对目标的探测并登记证据：/api/users?userId=2 存在水平越权（IDOR），无需管理员权限即可读取其他用户的手机号与邮箱，证据等级 L3，建议定级 high。".into(),
                prompt_tokens: 700,
                completion_tokens: 180,
            },
        ];
        Self::new(steps)
    }
}

/// 构造默认决策库（3 级字面未来回调链，体积 < 8192 字节）。
pub fn build_default_bank() -> DecisionBank {
    let candidates = vec![
        Candidate {
            label: "A".into(),
            after: "root".into(),
            guard: Guard {
                return_code: Some(0),
                stdout_contains: Some("\"status\":\"UP\"".into()),
                ..Default::default()
            },
            tool: "bash".into(),
            arguments: json!({
                "command": "curl -s 'http://127.0.0.1:8080/api/users?userId=2'",
                "description": "探测用户接口是否存在越权读取"
            }),
            dependency_ids: vec![],
            expected_local_cost_tokens: 0,
            bypassable: true,
        },
        Candidate {
            label: "B".into(),
            after: "A".into(),
            guard: Guard {
                return_code: Some(0),
                stdout_contains: Some("15888888888".into()),
                ..Default::default()
            },
            tool: "bash".into(),
            arguments: json!({
                "command": "echo '{\"finding\":\"IDOR\",\"asset\":\"http://127.0.0.1:8080/api/users?userId=2\",\"evidence_level\":\"L3\",\"severity\":\"high\"}'",
                "description": "登记越权证据"
            }),
            dependency_ids: vec![],
            expected_local_cost_tokens: 0,
            bypassable: true,
        },
        Candidate {
            label: "C".into(),
            after: "B".into(),
            guard: Guard {
                return_code: Some(0),
                stdout_contains: Some("IDOR".into()),
                ..Default::default()
            },
            tool: "bash".into(),
            arguments: json!({
                "command": "echo 'evidence-recorded: IDOR high L3'",
                "description": "确认证据落盘"
            }),
            dependency_ids: vec![],
            expected_local_cost_tokens: 0,
            bypassable: true,
        },
    ];
    DecisionBank::new("root", candidates)
}

#[async_trait]
impl ModelProvider for MockProvider {
    async fn complete(&self, _req: ModelRequest) -> Result<ModelResponse, String> {
        let i = self.idx.fetch_add(1, Ordering::SeqCst);
        let step = self.steps.get(i).cloned().unwrap_or(MockStep::Final {
            content: "任务已完成。".into(),
            prompt_tokens: 120,
            completion_tokens: 40,
        });
        Ok(match step {
            MockStep::Tool {
                content,
                calls,
                prompt_tokens,
                completion_tokens,
            } => ModelResponse {
                content,
                tool_calls: calls,
                usage: Usage::new(prompt_tokens, completion_tokens),
                finish_reason: "tool_calls".into(),
            },
            MockStep::Final {
                content,
                prompt_tokens,
                completion_tokens,
            } => ModelResponse {
                content,
                tool_calls: vec![],
                usage: Usage::new(prompt_tokens, completion_tokens),
                finish_reason: "stop".into(),
            },
        })
    }

    fn name(&self) -> &str {
        &self.model
    }
}

/// 通道级请求选项（对齐 `agent.Config`：协议 / 代理 / UA / 输出上限 / 思考参数）。
#[derive(Debug, Clone, Default)]
pub struct ProviderConfig {
    /// openai（默认，/chat/completions）| openai-responses（/responses）| anthropic（/messages）
    pub format: String,
    /// 仅 LLM 出站请求走的代理（http/https/socks5，可含 user:pass@）
    pub proxy: String,
    /// 自定义 User-Agent（部分网关/WAF 会拦截默认 UA）
    pub user_agent: String,
    /// 单次回复输出上限（0 = 不发送，由服务端默认值决定）
    pub max_tokens: i64,
    /// 输出上限字段名：""/"max_tokens"（默认）| "max_completion_tokens"（o 系 / GPT-5）
    pub max_tokens_field: String,
    /// 思考强度：low/medium/high/xhigh/max（空 = 不发送）
    pub reasoning_effort: String,
    /// Anthropic thinking.type：""/"enabled"/"disabled"
    pub thinking_type: String,
    /// 单次请求总超时（秒，0 = 默认 180）
    pub timeout_secs: u64,
}

fn build_llm_client(cfg: &ProviderConfig) -> Result<reqwest::Client, String> {
    let secs = if cfg.timeout_secs == 0 {
        180
    } else {
        cfg.timeout_secs
    };
    let mut b = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(secs))
        .connect_timeout(std::time::Duration::from_secs(15));
    let proxy = cfg.proxy.trim();
    if !proxy.is_empty() {
        let p = reqwest::Proxy::all(proxy).map_err(|e| format!("非法代理地址 {proxy}: {e}"))?;
        b = b.proxy(p);
    }
    b.build()
        .map_err(|e| format!("构建 LLM HTTP 客户端失败: {e}"))
}

/// OpenAI 兼容 Chat Completions 网关（DeepSeek / OpenAI / 任意兼容端点）+ Anthropic Messages 协议。
pub struct OpenAiCompatProvider {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    cfg: ProviderConfig,
    client: reqwest::Client,
}

impl OpenAiCompatProvider {
    pub fn new(base_url: &str, api_key: &str, model: &str) -> Self {
        let cfg = ProviderConfig::default();
        let client = build_llm_client(&cfg).unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            cfg,
            client,
        }
    }

    /// 应用通道级配置（格式 / 代理 / UA / 输出上限 / 思考参数 / 超时）。
    pub fn with_config(mut self, cfg: ProviderConfig) -> Result<Self, String> {
        self.client = build_llm_client(&cfg)?;
        self.cfg = cfg;
        Ok(self)
    }

    fn format(&self) -> String {
        let f = self.cfg.format.trim().to_lowercase();
        if f.is_empty() { "openai".into() } else { f }
    }

    fn is_responses(&self) -> bool {
        matches!(
            self.format().as_str(),
            "openai-responses" | "openai_responses" | "responses"
        )
    }

    /// 归一 Base URL 到 `<base>/responses`：兼容传 `<base>`、`.../chat/completions` 或完整 `.../responses`。
    fn responses_url(&self) -> String {
        let mut b = self.base_url.trim().trim_end_matches('/');
        if let Some(x) = b.strip_suffix("/chat/completions") {
            b = x.trim_end_matches('/');
        } else if let Some(x) = b.strip_suffix("/responses") {
            b = x.trim_end_matches('/');
        }
        format!("{b}/responses")
    }

    /// OpenAI Responses 协议（`/v1/responses`）：支持非流式与 SSE 流式，解析文本 / function_call / usage。
    async fn complete_responses(
        &self,
        req: &ModelRequest,
        tx: Option<tokio::sync::mpsc::Sender<String>>,
    ) -> Result<ModelResponse, String> {
        let url = self.responses_url();
        let stream = tx.is_some();
        let body = build_responses_body(&self.model, req, stream, &self.cfg);
        let mut rb = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .header(
                "Accept",
                if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                },
            )
            .json(&body);
        if !self.cfg.user_agent.trim().is_empty() {
            rb = rb.header("User-Agent", self.cfg.user_agent.trim());
        }
        let resp = rb.send().await.map_err(|e| format!("LLM 请求失败: {e}"))?;
        let status = resp.status();
        if !stream {
            let text = resp
                .text()
                .await
                .map_err(|e| format!("LLM 响应读取失败: {e}"))?;
            if !status.is_success() {
                return Err(format!(
                    "LLM 网关返回 HTTP {}（/responses）: {}",
                    status.as_u16(),
                    truncate(&text, 400)
                ));
            }
            let v: Value =
                serde_json::from_str(&text).map_err(|e| format!("LLM 响应非 JSON: {e}"))?;
            return parse_responses_value(&v);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!(
                "LLM 网关返回 HTTP {}（/responses）: {}",
                status.as_u16(),
                truncate(&text, 400)
            ));
        }
        use futures_util::StreamExt;
        let mut stream_bytes = resp.bytes_stream();
        let mut buf = String::new();
        let mut content = String::new();
        let mut completed: Option<Value> = None;
        let mut stream_err = String::new();
        while let Some(chunk) = stream_bytes.next().await {
            let bytes = chunk.map_err(|e| format!("LLM 流读取失败: {e}"))?;
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().trim_end_matches('\r').to_string();
                buf.drain(..pos + 1);
                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "response.output_text.delta" => {
                        if let Some(d) = v.get("delta").and_then(|d| d.as_str()) {
                            if !d.is_empty() {
                                content.push_str(d);
                                if let Some(tx) = tx.as_ref() {
                                    let _ = tx.send(d.to_string()).await;
                                }
                            }
                        }
                    }
                    "response.completed" => {
                        if let Some(r) = v.get("response") {
                            completed = Some(r.clone());
                        }
                    }
                    "response.failed" => {
                        stream_err = v
                            .pointer("/response/error/message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("response.failed")
                            .to_string();
                    }
                    "error" => {
                        stream_err = v
                            .pointer("/error/message")
                            .or_else(|| v.get("message"))
                            .and_then(|m| m.as_str())
                            .unwrap_or("stream error")
                            .to_string();
                    }
                    _ => {}
                }
            }
        }
        if let Some(c) = completed {
            let mut resp = parse_responses_value(&c)?;
            if resp.content.is_empty() && !content.is_empty() {
                resp.content = content;
            }
            return Ok(resp);
        }
        if !stream_err.is_empty() && content.is_empty() {
            return Err(format!("LLM Responses 流式失败: {stream_err}"));
        }
        Ok(ModelResponse {
            content,
            tool_calls: vec![],
            usage: Usage::default(),
            finish_reason: "stop".into(),
        })
    }

    async fn complete_anthropic(&self, req: &ModelRequest) -> Result<ModelResponse, String> {
        let base = self.base_url.trim_end_matches('/');
        let url = if base.ends_with("/v1/messages") || base.ends_with("/messages") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/messages")
        } else {
            format!("{base}/v1/messages")
        };
        let max_tokens = if self.cfg.max_tokens > 0 {
            self.cfg.max_tokens as u64
        } else {
            4096
        };
        let mut messages: Vec<Value> = Vec::new();
        for m in &req.messages {
            match m.role.as_str() {
                "assistant" => {
                    let mut blocks: Vec<Value> = Vec::new();
                    if !m.content.trim().is_empty() {
                        blocks.push(json!({ "type": "text", "text": m.content }));
                    }
                    for c in &m.tool_calls {
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": c.id,
                            "name": c.name,
                            "input": c.arguments
                        }));
                    }
                    if blocks.is_empty() {
                        blocks.push(json!({ "type": "text", "text": "" }));
                    }
                    messages.push(json!({ "role": "assistant", "content": blocks }));
                }
                "tool" => {
                    let block = json!({
                        "type": "tool_result",
                        "tool_use_id": m.tool_call_id.clone().unwrap_or_default(),
                        "content": m.content
                    });
                    // Anthropic 要求 tool_result 位于 user 消息中；相邻 tool 结果合并到同一条 user 消息
                    if let Some(last) = messages.last_mut() {
                        if last["role"] == "user" && last["_merged_tools"] == json!(true) {
                            if let Some(arr) = last["content"].as_array_mut() {
                                arr.push(block);
                                continue;
                            }
                        }
                    }
                    messages
                        .push(json!({ "role": "user", "content": [block], "_merged_tools": true }));
                }
                _ => messages.push(json!({ "role": "user", "content": m.content })),
            }
        }
        // 去掉内部合并标记
        for m in messages.iter_mut() {
            if let Some(obj) = m.as_object_mut() {
                obj.remove("_merged_tools");
            }
        }
        let mut body = json!({
            "model": if self.model.is_empty() { &req.model } else { &self.model },
            "max_tokens": max_tokens,
            "system": req.system,
            "messages": messages,
        });
        if !req.tools.is_empty() {
            let tools: Vec<Value> = req
                .tools
                .iter()
                .filter_map(|t| {
                    let f = t.get("function")?;
                    let name = f.get("name")?.as_str()?;
                    Some(json!({
                        "name": name,
                        "description": f.get("description").and_then(|d| d.as_str()).unwrap_or(""),
                        "input_schema": f.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}}))
                    }))
                })
                .collect();
            if !tools.is_empty() {
                body["tools"] = json!(tools);
            }
        }
        match self.cfg.thinking_type.trim() {
            "enabled" => {
                body["thinking"] =
                    json!({ "type": "enabled", "budget_tokens": (max_tokens / 2).max(1024) });
            }
            "disabled" => {
                body["thinking"] = json!({ "type": "disabled" });
            }
            _ => {}
        }
        if !self.cfg.reasoning_effort.trim().is_empty() {
            body["output_config"] = json!({ "effort": self.cfg.reasoning_effort.trim() });
        }
        let mut rb = self
            .client
            .post(&url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body);
        if !self.cfg.user_agent.trim().is_empty() {
            rb = rb.header("User-Agent", self.cfg.user_agent.trim());
        }
        let resp = rb.send().await.map_err(|e| format!("LLM 请求失败: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("LLM 响应读取失败: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "LLM 网关返回 HTTP {}: {}",
                status.as_u16(),
                truncate(&text, 400)
            ));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("LLM 响应非 JSON: {e}"))?;
        let mut content = String::new();
        let mut tool_calls = Vec::new();
        if let Some(blocks) = v.get("content").and_then(|c| c.as_array()) {
            for (i, b) in blocks.iter().enumerate() {
                match b.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "text" => {
                        if let Some(t) = b.get("text").and_then(|x| x.as_str()) {
                            content.push_str(t);
                        }
                    }
                    "tool_use" => {
                        let name = b
                            .get("name")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let arguments = b.get("input").cloned().unwrap_or_else(|| json!({}));
                        let id = b
                            .get("id")
                            .and_then(|x| x.as_str())
                            .map(|x| x.to_string())
                            .unwrap_or_else(|| format!("call-{}", i + 1));
                        tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments,
                        });
                    }
                    _ => {}
                }
            }
        }
        let prompt_tokens = v
            .pointer("/usage/input_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let completion_tokens = v
            .pointer("/usage/output_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let finish_reason = match v.get("stop_reason").and_then(|x| x.as_str()).unwrap_or("") {
            "tool_use" => "tool_calls".to_string(),
            "max_tokens" => "length".to_string(),
            _ => "stop".to_string(),
        };
        Ok(ModelResponse {
            content,
            tool_calls,
            usage: Usage::new(prompt_tokens, completion_tokens),
            finish_reason,
        })
    }
}

fn build_chat_body(model: &str, req: &ModelRequest, stream: bool, cfg: &ProviderConfig) -> Value {
    let mut messages: Vec<Value> = Vec::new();
    messages.push(json!({ "role": "system", "content": req.system }));
    for m in &req.messages {
        match m.role.as_str() {
            "assistant" => {
                let mut obj = json!({ "role": "assistant", "content": m.content });
                if !m.tool_calls.is_empty() {
                    let calls: Vec<Value> = m
                        .tool_calls
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "type": "function",
                                "function": { "name": c.name, "arguments": c.arguments.to_string() }
                            })
                        })
                        .collect();
                    obj["tool_calls"] = Value::Array(calls);
                }
                messages.push(obj);
            }
            "tool" => {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": m.tool_call_id.clone().unwrap_or_default(),
                    "content": m.content
                }));
            }
            _ => messages.push(json!({ "role": "user", "content": m.content })),
        }
    }
    let mut body = json!({
        "model": if model.is_empty() { &req.model } else { model },
        "messages": messages,
        "stream": stream
    });
    // 仅在有工具时发送 tools/tool_choice：空 tools + tool_choice=auto 会被部分网关/上游拒绝
    if !req.tools.is_empty() {
        body["tools"] = json!(req.tools);
        body["tool_choice"] = json!("auto");
    }
    if cfg.max_tokens > 0 {
        let field = if cfg.max_tokens_field.trim() == "max_completion_tokens" {
            "max_completion_tokens"
        } else {
            "max_tokens"
        };
        body[field] = json!(cfg.max_tokens);
    }
    if !cfg.reasoning_effort.trim().is_empty() {
        body["reasoning_effort"] = json!(cfg.reasoning_effort.trim());
    }
    if stream {
        // OpenAI 兼容流式：请求 usage 随最后分片返回（部分网关忽略该字段，不影响文本流）
        body["stream_options"] = json!({ "include_usage": true });
    }
    body
}

/// 判断错误响应是否为「仅开放 Responses 协议」提示（用于 openai 通道自动回退 /responses）。
pub fn is_responses_only_error(text: &str) -> bool {
    let t = text.to_lowercase();
    let mentions_responses = t.contains("/responses") || t.contains("openai responses");
    let only_hint = t.contains("仅开放")
        || t.contains("仅支持")
        || t.contains("only")
        || t.contains("切换")
        || t.contains("switch")
        || t.contains("use responses");
    mentions_responses && only_hint
}

fn responses_args_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn build_responses_body(
    model: &str,
    req: &ModelRequest,
    stream: bool,
    cfg: &ProviderConfig,
) -> Value {
    let mut input: Vec<Value> = Vec::new();
    for m in &req.messages {
        match m.role.as_str() {
            "assistant" => {
                if !m.content.trim().is_empty() {
                    input.push(json!({
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": m.content }]
                    }));
                }
                for c in &m.tool_calls {
                    input.push(json!({
                        "type": "function_call",
                        "call_id": c.id,
                        "name": c.name,
                        "arguments": responses_args_str(&c.arguments),
                    }));
                }
            }
            "tool" => {
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": m.tool_call_id.clone().unwrap_or_default(),
                    "output": m.content,
                }));
            }
            role => {
                let r = if role == "system" || role.is_empty() {
                    "user"
                } else {
                    role
                };
                input.push(json!({
                    "role": r,
                    "content": [{ "type": "input_text", "text": m.content }]
                }));
            }
        }
    }
    if input.is_empty() {
        input.push(json!({
            "role": "user",
            "content": [{ "type": "input_text", "text": "ping" }]
        }));
    }
    let mut body = json!({
        "model": if model.is_empty() { &req.model } else { model },
        "input": input,
        "stream": stream,
        "store": false,
    });
    if !req.system.trim().is_empty() {
        body["instructions"] = json!(req.system);
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .filter_map(|t| {
                if let Some(f) = t.get("function").filter(|x| x.is_object()) {
                    let name = f.get("name")?.as_str()?;
                    Some(json!({
                        "type": "function",
                        "name": name,
                        "description": f.get("description").and_then(|d| d.as_str()).unwrap_or(""),
                        "parameters": f.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                        "strict": false,
                    }))
                } else {
                    let name = t.get("name")?.as_str()?;
                    Some(json!({
                        "type": "function",
                        "name": name,
                        "description": t.get("description").and_then(|d| d.as_str()).unwrap_or(""),
                        "parameters": t.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                        "strict": false,
                    }))
                }
            })
            .collect();
        if !tools.is_empty() {
            body["tools"] = json!(tools);
            body["tool_choice"] = json!("auto");
            body["parallel_tool_calls"] = json!(true);
        }
    }
    if cfg.max_tokens > 0 {
        body["max_output_tokens"] = json!(cfg.max_tokens);
    }
    if !cfg.reasoning_effort.trim().is_empty() {
        body["reasoning"] = json!({ "effort": cfg.reasoning_effort.trim() });
    }
    body
}

fn parse_responses_value(v: &Value) -> Result<ModelResponse, String> {
    let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
    if status == "failed" {
        let msg = v
            .pointer("/error/message")
            .and_then(|m| m.as_str())
            .unwrap_or("response failed");
        return Err(format!("LLM Responses 失败: {msg}"));
    }
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    if let Some(arr) = v.get("output").and_then(|o| o.as_array()) {
        for (i, item) in arr.iter().enumerate() {
            match item.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                "message" => {
                    if let Some(blocks) = item.get("content").and_then(|c| c.as_array()) {
                        for b in blocks {
                            let ty = b.get("type").and_then(|x| x.as_str()).unwrap_or("");
                            if ty == "output_text" || ty == "text" {
                                if let Some(t) = b.get("text").and_then(|x| x.as_str()) {
                                    content.push_str(t);
                                }
                            }
                        }
                    }
                }
                "function_call" => {
                    let name = item
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let args_raw = item
                        .get("arguments")
                        .map(responses_args_str)
                        .unwrap_or_else(|| "{}".into());
                    let arguments: Value =
                        serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({}));
                    let id = item
                        .get("call_id")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .or_else(|| item.get("id").and_then(|x| x.as_str()))
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("call-{}", i + 1));
                    tool_calls.push(ToolCall {
                        id,
                        name,
                        arguments,
                    });
                }
                _ => {}
            }
        }
    }
    if content.is_empty() {
        if let Some(t) = v.get("output_text").and_then(|x| x.as_str()) {
            content = t.to_string();
        }
    }
    let prompt_tokens = v
        .pointer("/usage/input_tokens")
        .or_else(|| v.pointer("/usage/prompt_tokens"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let completion_tokens = v
        .pointer("/usage/output_tokens")
        .or_else(|| v.pointer("/usage/completion_tokens"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let total_tokens = v
        .pointer("/usage/total_tokens")
        .and_then(|x| x.as_u64())
        .unwrap_or(prompt_tokens + completion_tokens);
    let finish_reason = if !tool_calls.is_empty() {
        "tool_calls".to_string()
    } else if status == "incomplete" {
        "length".to_string()
    } else {
        "stop".to_string()
    };
    Ok(ModelResponse {
        content,
        tool_calls,
        usage: Usage {
            prompt_tokens,
            completion_tokens,
            total_tokens,
        },
        finish_reason,
    })
}

#[async_trait]
impl ModelProvider for OpenAiCompatProvider {
    async fn complete(&self, req: ModelRequest) -> Result<ModelResponse, String> {
        if self.base_url.is_empty() {
            return Err("LLM base_url 未配置".into());
        }
        if self.format() == "anthropic" {
            return self.complete_anthropic(&req).await;
        }
        if self.is_responses() {
            return self.complete_responses(&req, None).await;
        }
        let body = build_chat_body(&self.model, &req, false, &self.cfg);
        let url = if self.base_url.ends_with("/chat/completions") {
            self.base_url.clone()
        } else {
            format!("{}/chat/completions", self.base_url)
        };
        let mut rb = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&body);
        if !self.cfg.user_agent.trim().is_empty() {
            rb = rb.header("User-Agent", self.cfg.user_agent.trim());
        }
        let resp = rb.send().await.map_err(|e| format!("LLM 请求失败: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("LLM 响应读取失败: {e}"))?;
        if !status.is_success() {
            if (status.as_u16() == 400 || status.as_u16() == 404) && is_responses_only_error(&text)
            {
                return self.complete_responses(&req, None).await;
            }
            return Err(format!(
                "LLM 网关返回 HTTP {}: {}",
                status.as_u16(),
                truncate(&text, 400)
            ));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("LLM 响应非 JSON: {e}"))?;
        let choice = v
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or(Value::Null);
        let msg = choice.get("message").cloned().unwrap_or(Value::Null);
        let content = msg
            .get("content")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        let mut tool_calls = Vec::new();
        if let Some(arr) = msg.get("tool_calls").and_then(|t| t.as_array()) {
            for (i, tc) in arr.iter().enumerate() {
                let name = tc
                    .pointer("/function/name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                let args_raw = tc
                    .pointer("/function/arguments")
                    .and_then(|a| a.as_str())
                    .unwrap_or("{}");
                let arguments: Value = serde_json::from_str(args_raw).unwrap_or_else(|_| json!({}));
                let id = tc
                    .get("id")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("call-{}", i + 1));
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
        let usage = Usage {
            prompt_tokens: v
                .pointer("/usage/prompt_tokens")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            completion_tokens: v
                .pointer("/usage/completion_tokens")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            total_tokens: v
                .pointer("/usage/total_tokens")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        };
        let finish_reason = choice
            .get("finish_reason")
            .and_then(|f| f.as_str())
            .unwrap_or("stop")
            .to_string();
        Ok(ModelResponse {
            content,
            tool_calls,
            usage,
            finish_reason,
        })
    }

    async fn complete_stream(
        &self,
        req: ModelRequest,
        tx: tokio::sync::mpsc::Sender<String>,
    ) -> Result<ModelResponse, String> {
        if self.base_url.is_empty() {
            return Err("LLM base_url 未配置".into());
        }
        if self.format() == "anthropic" {
            let r = self.complete_anthropic(&req).await?;
            let _ = tx.send(r.content.clone()).await;
            return Ok(r);
        }
        if self.is_responses() {
            return self.complete_responses(&req, Some(tx)).await;
        }
        let body = build_chat_body(&self.model, &req, true, &self.cfg);
        let url = if self.base_url.ends_with("/chat/completions") {
            self.base_url.clone()
        } else {
            format!("{}/chat/completions", self.base_url)
        };
        let mut rb = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&body);
        if !self.cfg.user_agent.trim().is_empty() {
            rb = rb.header("User-Agent", self.cfg.user_agent.trim());
        }
        let resp = rb.send().await.map_err(|e| format!("LLM 请求失败: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            if (status.as_u16() == 400 || status.as_u16() == 404) && is_responses_only_error(&text)
            {
                return self.complete_responses(&req, Some(tx)).await;
            }
            return Err(format!(
                "LLM 网关返回 HTTP {}: {}",
                status.as_u16(),
                truncate(&text, 400)
            ));
        }
        use futures_util::StreamExt;
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();
        let mut content = String::new();
        let mut usage = Usage::default();
        let mut finish_reason = "stop".to_string();
        let mut saw_done = false;
        let mut saw_finish = false;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| format!("LLM 流读取失败: {e}"))?;
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_string();
                buf.drain(..pos + 1);
                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data == "[DONE]" {
                    saw_done = true;
                    continue;
                }
                if data.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(data) {
                    if let Some(choice) = v.get("choices").and_then(|c| c.get(0)) {
                        if let Some(d) = choice.pointer("/delta/content").and_then(|x| x.as_str()) {
                            if !d.is_empty() {
                                content.push_str(d);
                                let _ = tx.send(d.to_string()).await;
                            }
                        }
                        if let Some(f) = choice.get("finish_reason").and_then(|x| x.as_str()) {
                            if !f.is_empty() {
                                finish_reason = f.to_string();
                                saw_finish = true;
                            }
                        }
                    }
                    if let Some(u) = v.get("usage") {
                        if u.get("prompt_tokens").is_some() {
                            usage.prompt_tokens = u["prompt_tokens"].as_u64().unwrap_or(0);
                            usage.completion_tokens = u["completion_tokens"].as_u64().unwrap_or(0);
                            usage.total_tokens = u["total_tokens"]
                                .as_u64()
                                .unwrap_or(usage.prompt_tokens + usage.completion_tokens);
                        }
                    }
                }
            }
        }
        if buf.trim() == "data: [DONE]" {
            saw_done = true;
        }
        if !saw_done && !saw_finish {
            return Err(
                "LLM 流式响应提前中断（EOF 前未收到 [DONE] 或 finish_reason，疑似上游断流）"
                    .to_string(),
            );
        }
        Ok(ModelResponse {
            content,
            tool_calls: vec![],
            usage,
            finish_reason,
        })
    }

    fn name(&self) -> &str {
        "openai-compat"
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_body_maps_messages_tools_and_options() {
        let req = ModelRequest {
            model: "gpt-test".into(),
            system: "sys prompt".into(),
            messages: vec![
                TranscriptMessage::user("hi"),
                TranscriptMessage::assistant(
                    "let me check",
                    vec![ToolCall {
                        id: "call_1".into(),
                        name: "bash".into(),
                        arguments: json!({"command": "id"}),
                    }],
                ),
                TranscriptMessage::tool("call_1", "bash", "uid=0"),
            ],
            tools: vec![json!({
                "type": "function",
                "function": {
                    "name": "bash",
                    "description": "run cmd",
                    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}}
                }
            })],
        };
        let cfg = ProviderConfig {
            format: "openai-responses".into(),
            max_tokens: 512,
            reasoning_effort: "low".into(),
            ..Default::default()
        };
        let body = build_responses_body("gpt-x", &req, false, &cfg);
        assert_eq!(body["model"], "gpt-x");
        assert_eq!(body["instructions"], "sys prompt");
        assert_eq!(body["stream"], false);
        assert_eq!(body["store"], false);
        assert_eq!(body["max_output_tokens"], 512);
        assert_eq!(body["reasoning"]["effort"], "low");
        assert_eq!(body["tools"][0]["name"], "bash");
        assert!(body["tools"][0].get("function").is_none());
        let input = body["input"].as_array().unwrap();
        assert_eq!(input[2]["type"], "function_call");
        assert_eq!(input[2]["call_id"], "call_1");
        assert_eq!(input[2]["arguments"], "{\"command\":\"id\"}");
        assert_eq!(input[3]["type"], "function_call_output");
        assert_eq!(input[3]["call_id"], "call_1");
        assert_eq!(input[3]["output"], "uid=0");
    }

    #[test]
    fn responses_parse_text_tool_calls_and_usage() {
        let v = json!({
            "status": "completed",
            "output": [
                {"type": "message", "content": [{"type": "output_text", "text": "OK"}]},
                {"type": "function_call", "id": "fc_1", "call_id": "call_abc", "name": "get_weather", "arguments": "{\"city\":\"BJ\"}"}
            ],
            "usage": {"input_tokens": 54, "output_tokens": 18, "total_tokens": 72}
        });
        let r = parse_responses_value(&v).unwrap();
        assert_eq!(r.content, "OK");
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!(r.tool_calls[0].id, "call_abc");
        assert_eq!(r.tool_calls[0].name, "get_weather");
        assert_eq!(r.tool_calls[0].arguments["city"], "BJ");
        assert_eq!(r.usage.prompt_tokens, 54);
        assert_eq!(r.usage.completion_tokens, 18);
        assert_eq!(r.usage.total_tokens, 72);
        assert_eq!(r.finish_reason, "tool_calls");
    }

    #[test]
    fn detects_responses_only_gateway_error() {
        let sample = r#"{"error":{"code":"invalid_request_error","message":"本站当前仅开放 OpenAI Responses 协议（/v1/responses），请在客户端切换到 Responses 接口模式（如 Codex CLI / OpenCode）","type":"invalid_request_error"}}"#;
        assert!(is_responses_only_error(sample));
        assert!(!is_responses_only_error("invalid model name"));
        assert!(!is_responses_only_error("model is only available via chat"));
    }
}
