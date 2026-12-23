//! 极简 Harness 主循环：FreeHand 循环 + EDG 追踪 + GDR/CCS 快速路径 + Token 账本。

use crate::ccs::{SubstitutionCertificate, SubstitutionLedger};
use crate::edg::{ExecutableDecisionGraph, build_pentest_harness_graph};
use crate::executor::ToolExecutor;
use crate::freehand::{Transcript, TranscriptMessage, bash_tool_spec, render_runtime_prompt};
use crate::gdr::{BankAdmission, Candidate, DecisionBank, admit_bank, evaluate_bank};
use crate::guard::Receipt;
use crate::meter::TokenLedger;
use crate::provider::{ModelProvider, ModelRequest, ToolCall};
use ruoyi_babeltele::compiler::Tier;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

/// 运行过程观察者：模型每回合、每次工具调用都会回调一次（供宿主落活动流水 / 推进进度）。
pub type RunObserver = std::sync::Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

/// 一次 Harness 运行的选项。
#[derive(Clone)]
pub struct RunOptions {
    pub task_id: i64,
    pub goal: String,
    pub workdir: PathBuf,
    pub transcript_path: PathBuf,
    pub tier: Tier,
    pub max_turns: u32,
    pub model: String,
    /// 平台领域工具（除 bash 外由宿主注入；默认空 = 保持 FreeHand 单一 bash 工具）。
    pub extra_tools: Vec<serde_json::Value>,
    /// 领域工具使用说明（非空时追加到运行时说明之后）。
    pub extra_note: String,
    /// 断点续跑：transcript_path 已存在时从上次回合继续，而不是新建覆盖。
    pub resume: bool,
    /// 实时进度观察者（None = 不回调）。
    pub observer: Option<RunObserver>,
    /// 引擎注入：工具输出命中框架/组件指纹时自动注入「联网搜洞」指令（默认开启）。
    pub engine_hints: bool,
    /// Stop 收工门禁：模型给出最终答复前先做三问自检（默认关闭，真实 LLM 任务开启）。
    pub stop_gate: bool,
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOptions")
            .field("task_id", &self.task_id)
            .field("goal", &self.goal)
            .field("workdir", &self.workdir)
            .field("transcript_path", &self.transcript_path)
            .field("tier", &self.tier)
            .field("max_turns", &self.max_turns)
            .field("model", &self.model)
            .field("extra_tools", &self.extra_tools.len())
            .field("resume", &self.resume)
            .field("observer", &self.observer.is_some())
            .finish()
    }
}

impl RunOptions {
    pub fn new(task_id: i64, goal: &str, workdir: impl Into<PathBuf>) -> Self {
        let workdir = workdir.into();
        let transcript_path = workdir.join(format!("task-{task_id}.transcript.json"));
        Self {
            task_id,
            goal: goal.to_string(),
            workdir,
            transcript_path,
            tier: Tier::L2,
            max_turns: 12,
            model: "mock-ruoyi-agent".into(),
            extra_tools: vec![],
            extra_note: String::new(),
            resume: false,
            observer: None,
            engine_hints: true,
            stop_gate: false,
        }
    }
    /// 引擎注入开关（指纹触发联网搜洞指令）。
    pub fn with_engine_hints(mut self, on: bool) -> Self {
        self.engine_hints = on;
        self
    }
    /// Stop 收工门禁开关（回合结束前三问自检）。
    pub fn with_stop_gate(mut self, on: bool) -> Self {
        self.stop_gate = on;
        self
    }
    /// 注入实时进度观察者（模型回合 / 工具调用回调）。
    pub fn with_observer(mut self, observer: RunObserver) -> Self {
        self.observer = Some(observer);
        self
    }
    pub fn with_resume(mut self, resume: bool) -> Self {
        self.resume = resume;
        self
    }
    pub fn with_extra_tools(
        mut self,
        tools: Vec<serde_json::Value>,
        note: impl Into<String>,
    ) -> Self {
        self.extra_tools = tools;
        self.extra_note = note.into();
        self
    }
    pub fn with_tier(mut self, tier: Tier) -> Self {
        self.tier = tier;
        self
    }
    pub fn with_model(mut self, model: &str) -> Self {
        self.model = model.to_string();
        self
    }
    pub fn with_max_turns(mut self, n: u32) -> Self {
        self.max_turns = n;
        self
    }
}

/// 运行结果（可序列化落库）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub task_id: i64,
    /// completed | max_turns
    pub status: String,
    pub turns: u32,
    pub final_text: String,
    pub ledger: TokenLedger,
    pub certificates: Vec<SubstitutionCertificate>,
    pub graph: ExecutableDecisionGraph,
    pub bank_admission: Option<BankAdmission>,
    pub transcript_path: String,
    pub messages: Vec<TranscriptMessage>,
    pub model: String,
    pub started_at: String,
    pub finished_at: String,
}

pub struct HarnessRuntime;

impl HarnessRuntime {
    /// 运行极简 harness 循环。
    ///
    /// 每回合：
    /// 1. 若上下文文件被模型编辑过，重新加载模型版本（FreeHand：模型自控上下文）；
    /// 2. 若决策库存在合格候选，走 GDR + CCS 快速路径（跳过慢模型调用并签发证书）；
    /// 3. 否则调用模型（慢路径），执行 bash 工具，记录回执与 Token 账本；
    /// 4. 模型不调用工具即结束任务。
    pub async fn run(
        provider: &dyn ModelProvider,
        executor: &dyn ToolExecutor,
        opts: &RunOptions,
    ) -> Result<RunReport, String> {
        std::fs::create_dir_all(&opts.workdir)
            .map_err(|e| format!("create workdir failed: {e}"))?;
        let resumed = opts.resume && opts.transcript_path.exists();
        let mut transcript = if resumed {
            Transcript::load(&opts.transcript_path)
                .map_err(|e| format!("load transcript failed: {e}"))?
        } else {
            Transcript::create(
                &opts.transcript_path,
                &opts.workdir.display().to_string(),
                &opts.goal,
                opts.tier.as_str(),
            )
            .map_err(|e| format!("create transcript failed: {e}"))?
        };

        let graph = build_pentest_harness_graph();
        let mut ledger = TokenLedger::new();
        let mut subs = SubstitutionLedger::new();
        let mut bank: Option<DecisionBank> = None;
        let mut bank_admission: Option<BankAdmission> = None;
        let mut receipts: Vec<Receipt> = Vec::new();
        let mut call_seq = 0u64;
        let mut turns = if resumed {
            (transcript.turn as u32).min(opts.max_turns)
        } else {
            0u32
        };
        let mut final_text = String::new();
        let mut tool_seq = 0usize;
        let mut hinted_fps: HashSet<String> = HashSet::new();
        let mut stop_gate_used = false;
        let started = Instant::now();
        let started_at = now_string();
        let mut system_prompt = render_runtime_prompt(&transcript.path, "{image_part}");
        if !opts.extra_tools.is_empty() {
            system_prompt.push_str("\n\nPlatform tools (in addition to bash): ");
            let names: Vec<String> = opts
                .extra_tools
                .iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            system_prompt.push_str(&names.join(", "));
            if !opts.extra_note.trim().is_empty() {
                system_prompt.push_str("\n");
                system_prompt.push_str(&opts.extra_note);
            }
        }
        let mut tools = vec![bash_tool_spec("root")];
        tools.extend(opts.extra_tools.iter().cloned());

        while turns < opts.max_turns {
            turns += 1;
            // FreeHand：模型可能编辑了上下文文件，下一回合以模型版本为准
            let _ = transcript.reload_if_changed();

            // ---------- GDR + CCS 快速路径 ----------
            if let Some(ref b) = bank {
                let done: HashSet<String> = receipts.iter().map(|r| r.call_id.clone()).collect();
                let decision = evaluate_bank(b, &receipts, ledger.slow_tokens, &done);
                if let Some(cand) = decision.eligible.first().cloned() {
                    let net = decision
                        .rejected
                        .iter()
                        .find(|r| r.label == cand.label)
                        .map(|r| r.estimated_net_saving)
                        .unwrap_or(0);
                    ledger.record_gdr_hit(
                        &cand.label,
                        &format!(
                            "eligible: net_saving={net} threshold={}",
                            decision.threshold_tokens
                        ),
                    );
                    call_seq += 1;
                    let call_id = format!("call-{call_seq}_{}", cand.label);
                    let bypassed = format!("slow-turn-{turns}");
                    subs.register(
                        &call_id,
                        &cand,
                        &b.sha256,
                        &format!("decision-turn-{turns}"),
                        &bypassed,
                    )
                    .map_err(|e| e)?;
                    let cmd_preview = cand
                        .arguments
                        .get("command")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    transcript.append_assistant(
                        format!("[CCS {}] 复用已授权决策：{}", cand.label, cmd_preview),
                        vec![ToolCall {
                            id: call_id.clone(),
                            name: cand.tool.clone(),
                            arguments: cand.arguments.clone(),
                        }],
                    );
                    let t0 = Instant::now();
                    let receipt = executor
                        .execute(&call_id, &cand.tool, &cand.arguments)
                        .await;
                    if let Some(obs) = &opts.observer {
                        obs(
                            "tool_call",
                            serde_json::json!({
                                "turn": turns,
                                "name": cand.tool,
                                "preview": crate::runtime::preview_text(&cmd_preview, 120),
                                "returnCode": receipt.return_code,
                                "durationMs": t0.elapsed().as_millis() as u64,
                                "gdr": true
                            }),
                        );
                    }
                    let cert =
                        subs.observe_tool(&call_id, &cand.tool, &cand.arguments, &receipt)?;
                    ledger.record_substitution(
                        &cand.label,
                        ledger.slow_tokens,
                        &format!("bypassed {bypassed}; cert={} call={call_id}", cert.schema),
                    );
                    transcript.append_tool(&call_id, &cand.tool, format_receipt(&receipt));
                    tool_seq += 1;
                    maybe_inject_fingerprint_hint(
                        &mut transcript,
                        &cand.tool,
                        &receipt,
                        &mut hinted_fps,
                        tool_seq,
                        opts,
                    );
                    receipts.push(receipt);
                    transcript.turn = turns as u64;
                    transcript.total_tokens = ledger.actual_tokens;
                    transcript.cost_usd = ledger.cost_estimate(&opts.model).total_cost_usd;
                    transcript
                        .save()
                        .map_err(|e| format!("save transcript failed: {e}"))?;
                    continue;
                }
            }

            // ---------- 慢路径：调用模型 ----------
            let req = ModelRequest {
                model: opts.model.clone(),
                system: system_prompt.clone(),
                messages: transcript.messages.clone(),
                tools: tools.clone(),
            };
            let t_model = Instant::now();
            let resp = provider.complete(req).await?;
            if let Some(obs) = &opts.observer {
                obs(
                    "model_turn",
                    serde_json::json!({
                        "turn": turns,
                        "toolCalls": resp.tool_calls.len(),
                        "promptTokens": resp.usage.prompt_tokens,
                        "completionTokens": resp.usage.completion_tokens,
                        "durationMs": t_model.elapsed().as_millis() as u64,
                        "preview": preview_text(&strip_plan_block(&resp.content), 100)
                    }),
                );
            }
            subs.record_slow_call(&format!("slow-turn-{turns}"));
            ledger.record_slow_call(
                &format!("turn-{turns}"),
                resp.usage,
                &format!("slow model call via {}", provider.name()),
            );

            if let Some(draft) = parse_bank_from_content(&resp.content) {
                let adm = admit_bank(&draft);
                if adm.admitted {
                    bank = Some(draft);
                }
                bank_admission = Some(adm);
            }
            let visible = strip_plan_block(&resp.content);
            transcript.turn = turns as u64;
            transcript.total_tokens = ledger.actual_tokens;
            transcript.cost_usd = ledger.cost_estimate(&opts.model).total_cost_usd;

            if resp.tool_calls.is_empty() {
                // Stop 收工门禁：真实 LLM 任务在最终答复前强制三问自检（每轮最多一次）
                if opts.stop_gate && !stop_gate_used && turns < opts.max_turns {
                    stop_gate_used = true;
                    transcript.append_assistant(visible.clone(), vec![]);
                    transcript.append_user(
                        "【引擎·收工门禁】收工前请先完成三问自检并逐条简要回答：\n1. 五视角（信息收集 / 认证授权 / 注入 / 业务逻辑 / 配置与依赖）跑完了吗？\n2. 每个放弃点是否记录了 3 种尝试姿势？\n3. 还有哪些角度未测？\n若仍有未测角度、未记录放弃姿势或未验证的高价值方向，请继续调用工具补齐后再收工；确认完成后再给出最终答复（不调用工具）。"
                            .to_string(),
                    );
                    if let Some(obs) = &opts.observer {
                        obs(
                            "engine_hint",
                            serde_json::json!({
                                "kind": "stop_gate",
                                "turn": turns,
                                "preview": preview_text(&visible, 100)
                            }),
                        );
                    }
                    transcript
                        .save()
                        .map_err(|e| format!("save transcript failed: {e}"))?;
                    continue;
                }
                final_text = visible.trim().to_string();
                if let Some(obs) = &opts.observer {
                    obs(
                        "final",
                        serde_json::json!({
                            "turn": turns,
                            "preview": preview_text(&final_text, 140),
                            "promptTokens": resp.usage.prompt_tokens,
                            "completionTokens": resp.usage.completion_tokens
                        }),
                    );
                }
                transcript.append_assistant(visible, vec![]);
                let footer = transcript.footer_line(started.elapsed().as_millis() as u64);
                transcript.append_user(format!("[footer] {footer}"));
                transcript
                    .save()
                    .map_err(|e| format!("save transcript failed: {e}"))?;
                break;
            }

            transcript.append_assistant(visible, resp.tool_calls.clone());
            for tc in &resp.tool_calls {
                call_seq += 1;
                let call_id = if tc.id.trim().is_empty() {
                    format!("call-{call_seq}")
                } else {
                    tc.id.clone()
                };
                let t_tool = Instant::now();
                let receipt = executor.execute(&call_id, &tc.name, &tc.arguments).await;
                if let Some(obs) = &opts.observer {
                    let preview = tc
                        .arguments
                        .get("command")
                        .or_else(|| tc.arguments.get("url"))
                        .or_else(|| tc.arguments.get("target"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    obs(
                        "tool_call",
                        serde_json::json!({
                            "turn": turns,
                            "name": tc.name,
                            "preview": preview_text(preview, 120),
                            "returnCode": receipt.return_code,
                            "durationMs": t_tool.elapsed().as_millis() as u64
                        }),
                    );
                }
                ledger.record_tool(&tc.name, &format!("call {call_id}"));
                transcript.append_tool(&call_id, &tc.name, format_receipt(&receipt));
                tool_seq += 1;
                maybe_inject_fingerprint_hint(
                    &mut transcript,
                    &tc.name,
                    &receipt,
                    &mut hinted_fps,
                    tool_seq,
                    opts,
                );
                receipts.push(receipt);
            }
            transcript
                .save()
                .map_err(|e| format!("save transcript failed: {e}"))?;
        }

        let status = if final_text.is_empty() {
            "max_turns"
        } else {
            "completed"
        }
        .to_string();
        Ok(RunReport {
            task_id: opts.task_id,
            status,
            turns,
            final_text,
            ledger,
            certificates: subs.certificates().to_vec(),
            graph,
            bank_admission,
            transcript_path: transcript.path.clone(),
            messages: transcript.messages.clone(),
            model: opts.model.clone(),
            started_at,
            finished_at: now_string(),
        })
    }
}

// ==================== 引擎注入：指纹触发联网搜洞 ====================

/// 常见框架/组件/中间件指纹（小写子串匹配）。工具输出出现这些信号时，
/// 引擎自动注入联网搜洞指令（最新披露 + 漏洞总量 + PoC 取用），避免漏掉 EOL 平台的新洞。
const FINGERPRINT_SIGNALS: &[(&str, &str)] = &[
    ("microsoft-iis", "Microsoft IIS"),
    ("iis/", "Microsoft IIS"),
    ("tomcat", "Apache Tomcat"),
    ("serv-u", "Serv-U FTP"),
    ("weblogic", "Oracle WebLogic"),
    ("jboss", "JBoss"),
    ("wildfly", "WildFly"),
    ("websphere", "IBM WebSphere"),
    ("tongweb", "TongWeb"),
    ("apache/", "Apache HTTPD"),
    ("apache httpd", "Apache HTTPD"),
    ("nginx/", "Nginx"),
    ("openresty", "OpenResty"),
    ("lighttpd", "Lighttpd"),
    ("jetty", "Jetty"),
    ("undertow", "Undertow"),
    ("php/", "PHP"),
    ("asp.net", "ASP.NET"),
    ("x-powered-by", "X-Powered-By"),
    ("thinkphp", "ThinkPHP"),
    ("spring boot", "Spring Boot"),
    ("springboot", "Spring Boot"),
    ("shiro", "Apache Shiro"),
    ("fastjson", "Fastjson"),
    ("log4j", "Log4j"),
    ("struts", "Struts2"),
    ("宝塔", "宝塔面板"),
    ("baota", "宝塔面板"),
    ("phpstudy", "phpStudy"),
    ("discuz", "Discuz!"),
    ("dedecms", "DedeCMS"),
    ("ecshop", "ECShop"),
    ("seacms", "SeaCMS"),
    ("wordpress", "WordPress"),
    ("drupal", "Drupal"),
    ("joomla", "Joomla"),
    ("jenkins", "Jenkins"),
    ("gitlab", "GitLab"),
    ("confluence", "Confluence"),
    ("jira", "Jira"),
    ("zabbix", "Zabbix"),
    ("grafana", "Grafana"),
    ("kibana", "Kibana"),
    ("elasticsearch", "Elasticsearch"),
    ("solr", "Apache Solr"),
    ("hadoop", "Hadoop"),
    ("couchdb", "CouchDB"),
    ("rabbitmq", "RabbitMQ"),
    ("redis", "Redis"),
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("postgresql", "PostgreSQL"),
    ("mongodb", "MongoDB"),
    ("microsoft sql server", "MSSQL"),
    ("exchange", "Microsoft Exchange"),
    ("sharepoint", "SharePoint"),
    ("citrix", "Citrix"),
    ("fortinet", "Fortinet"),
    ("fortigate", "FortiGate"),
    ("hikvision", "Hikvision"),
    ("dahua", "Dahua"),
    ("ruijie", "Ruijie"),
    ("d-link", "D-Link"),
    ("tp-link", "TP-Link"),
    ("vmware", "VMware"),
    ("esxi", "VMware ESXi"),
    ("openssh", "OpenSSH"),
    ("vsftpd", "vsftpd"),
    ("proftpd", "ProFTPD"),
    ("pure-ftpd", "Pure-FTPd"),
    ("filezilla", "FileZilla"),
    ("bind9", "BIND"),
    ("dnsmasq", "dnsmasq"),
    ("docker", "Docker"),
    ("kubernetes", "Kubernetes"),
    ("minio", "MinIO"),
    ("nexus", "Nexus"),
    ("harbor", "Harbor"),
    ("sonarqube", "SonarQube"),
    ("nextcloud", "Nextcloud"),
    ("owncloud", "ownCloud"),
    ("roundcube", "Roundcube"),
    ("coremail", "Coremail"),
    ("seeyon", "致远 OA"),
    ("weaver", "泛微 OA"),
    ("landray", "蓝凌 OA"),
    ("kingdee", "金蝶"),
    ("yonyou", "用友"),
    ("traefik", "Traefik"),
    ("haproxy", "HAProxy"),
    ("caddy", "Caddy"),
    ("f5 big-ip", "F5 BIG-IP"),
    ("netscaler", "Citrix NetScaler"),
    ("sangfor", "深信服"),
    ("h3c", "H3C"),
];

/// 从工具输出中识别框架/组件指纹（最多返回 4 个，按匹配顺序去重）。
pub fn detect_fingerprints(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut out: Vec<String> = Vec::new();
    for (pat, label) in FINGERPRINT_SIGNALS {
        if lower.contains(pat) && !out.iter().any(|x| x == label) {
            out.push((*label).to_string());
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

/// 工具输出命中指纹且尚未提示过 → 注入「联网搜洞」指令（同指纹只提示一次，且至少间隔 4 次工具调用）。
fn maybe_inject_fingerprint_hint(
    transcript: &mut Transcript,
    tool: &str,
    receipt: &Receipt,
    seen: &mut HashSet<String>,
    tool_seq: usize,
    opts: &RunOptions,
) {
    if !opts.engine_hints {
        return;
    }
    if matches!(
        tool,
        "web_search" | "search_vulns" | "get_poc" | "vision_analyze"
    ) {
        return;
    }
    let text = format!("{}\n{}", receipt.stdout, receipt.stderr);
    if text.len() < 12 {
        return;
    }
    let fps: Vec<String> = detect_fingerprints(&text)
        .into_iter()
        .filter(|f| !seen.contains(f))
        .collect();
    if fps.is_empty() {
        return;
    }
    // 同一 run 内同指纹只注入一次
    for f in &fps {
        seen.insert(f.clone());
    }
    let hint = format!(
        "【引擎注入·联网搜洞】工具输出出现框架/组件指纹：{}。EOL 平台 ≠ 无新洞：请立即调用 web_search（或 search_vulns / get_poc）检索上述组件及版本的最新披露、漏洞总量与 PoC 取用方式，再决定后续利用路径；不要仅凭历史经验下结论。",
        fps.join("、")
    );
    transcript.append_user(hint);
    if let Some(obs) = &opts.observer {
        obs(
            "engine_hint",
            serde_json::json!({
                "kind": "fingerprint_search",
                "turn": tool_seq,
                "fingerprints": fps,
                "tool": tool
            }),
        );
    }
}

fn preview_text(s: &str, max_chars: usize) -> String {
    let one: String = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect();
    if s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .count()
        > max_chars
    {
        format!("{one}…")
    } else {
        one
    }
}

fn format_receipt(r: &Receipt) -> String {
    format!(
        "exit_code={}\nstdout:\n{}\nstderr:\n{}",
        r.return_code, r.stdout, r.stderr
    )
}

/// 从模型回复中解析 `<CHISEL_PLAN>...</CHISEL_PLAN>` 决策库（HarnessMM 风格）。
pub fn parse_bank_from_content(content: &str) -> Option<DecisionBank> {
    let start = content.find("<CHISEL_PLAN>")? + "<CHISEL_PLAN>".len();
    let end_rel = content[start..].find("</CHISEL_PLAN>")?;
    let json_str = &content[start..start + end_rel];
    let v: serde_json::Value = serde_json::from_str(json_str.trim()).ok()?;
    let root_id = v
        .get("root_id")
        .and_then(|x| x.as_str())
        .unwrap_or("root")
        .to_string();
    let candidates: Vec<Candidate> = serde_json::from_value(v.get("candidates")?.clone()).ok()?;
    Some(DecisionBank::new(&root_id, candidates))
}

/// 去掉决策库声明块，只保留给上下文/用户看的正文。
pub fn strip_plan_block(content: &str) -> String {
    if let (Some(s), Some(e)) = (
        content.find("<CHISEL_PLAN>"),
        content.find("</CHISEL_PLAN>"),
    ) {
        let end = e + "</CHISEL_PLAN>".len();
        if s < end {
            let mut out = String::new();
            out.push_str(&content[..s]);
            out.push_str(&content[end..]);
            return out.trim().to_string();
        }
    }
    content.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::MockBashExecutor;
    use crate::provider::MockProvider;

    #[tokio::test]
    async fn harness_demo_runs_gdr_ccs_and_saves_tokens() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(
            42,
            "对授权目标 http://127.0.0.1:8080 进行越权测试并登记证据",
            &dir,
        );
        let provider = MockProvider::default_pentest_script();
        let executor = MockBashExecutor::new();
        let report = HarnessRuntime::run(&provider, &executor, &opts)
            .await
            .expect("run ok");
        assert_eq!(report.status, "completed");
        assert!(!report.final_text.is_empty());
        assert_eq!(report.ledger.slow_model_calls, 2, "root + final slow calls");
        assert_eq!(report.ledger.fast_substitutions, 3, "A/B/C substituted");
        assert_eq!(report.certificates.len(), 3);
        assert!(
            report
                .certificates
                .iter()
                .all(|c| c.valid_substitution && c.schema == "certified-native-substitution/v1")
        );
        assert!(report.ledger.saved_tokens > 0);
        assert!(
            report.ledger.saving_ratio() > 0.5,
            "ratio={}",
            report.ledger.saving_ratio()
        );
        let adm = report.bank_admission.as_ref().expect("admission recorded");
        assert!(adm.admitted, "{}", adm.reason);
        assert_eq!(adm.depth, 3);
        // 证书链：A 绕过 slow-turn-2，B 绕过 slow-turn-3，C 绕过 slow-turn-4
        let ids: Vec<String> = report
            .certificates
            .iter()
            .map(|c| c.bypassed_slow_callback_id.clone())
            .collect();
        assert_eq!(ids, vec!["slow-turn-2", "slow-turn-3", "slow-turn-4"]);
        // transcript 存在且包含 footer
        let saved = std::fs::read_to_string(&report.transcript_path).unwrap();
        assert!(saved.contains("turn "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
