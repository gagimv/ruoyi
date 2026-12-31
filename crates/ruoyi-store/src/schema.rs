//! PostgreSQL Schema（幂等 `CREATE TABLE IF NOT EXISTS`）。
//!
//! 分两部分：
//! 1. 若依系统表 `sys_*`（用户/角色/菜单/部门/岗位/字典/参数/公告/日志/任务/代码生成）
//! 2. ruoyi 业务表 `biz_*`（任务/目标/意图/资产/漏洞/证据/范围/拦截/Agent/会话/Harness/报告/消息/Token）
//!
//! 说明：布尔语义列统一使用 BIGINT 0/1（与领域层 JSON 布尔解码逻辑保持一致）；
//! 所有整数列统一 BIGINT，与 Rust i64 参数类型严格匹配；浮点列使用 DOUBLE PRECISION。

pub const SCHEMA_SQL: &str = r#"
-- ============ 若依系统表 ============
CREATE TABLE IF NOT EXISTS sys_dept (
  dept_id BIGSERIAL PRIMARY KEY,
  parent_id BIGINT NOT NULL DEFAULT 0,
  ancestors TEXT NOT NULL DEFAULT '',
  dept_name TEXT NOT NULL DEFAULT '',
  order_num BIGINT NOT NULL DEFAULT 0,
  leader TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '0',
  del_flag TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_user (
  user_id BIGSERIAL PRIMARY KEY,
  dept_id BIGINT,
  user_name TEXT NOT NULL UNIQUE,
  nick_name TEXT NOT NULL DEFAULT '',
  user_type TEXT NOT NULL DEFAULT '00',
  email TEXT NOT NULL DEFAULT '',
  phonenumber TEXT NOT NULL DEFAULT '',
  sex TEXT NOT NULL DEFAULT '0',
  avatar TEXT NOT NULL DEFAULT '',
  password TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '0',
  del_flag TEXT NOT NULL DEFAULT '0',
  login_ip TEXT NOT NULL DEFAULT '',
  login_date TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_role (
  role_id BIGSERIAL PRIMARY KEY,
  role_name TEXT NOT NULL DEFAULT '',
  role_key TEXT NOT NULL DEFAULT '',
  role_sort BIGINT NOT NULL DEFAULT 0,
  data_scope TEXT NOT NULL DEFAULT '1',
  status TEXT NOT NULL DEFAULT '0',
  del_flag TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_menu (
  menu_id BIGSERIAL PRIMARY KEY,
  menu_name TEXT NOT NULL DEFAULT '',
  parent_id BIGINT NOT NULL DEFAULT 0,
  order_num BIGINT NOT NULL DEFAULT 0,
  path TEXT NOT NULL DEFAULT '',
  component TEXT NOT NULL DEFAULT '',
  query TEXT NOT NULL DEFAULT '',
  is_frame TEXT NOT NULL DEFAULT '1',
  is_cache TEXT NOT NULL DEFAULT '0',
  menu_type TEXT NOT NULL DEFAULT 'C',
  visible TEXT NOT NULL DEFAULT '0',
  status TEXT NOT NULL DEFAULT '0',
  perms TEXT NOT NULL DEFAULT '',
  icon TEXT NOT NULL DEFAULT '#',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_post (
  post_id BIGSERIAL PRIMARY KEY,
  post_code TEXT NOT NULL DEFAULT '',
  post_name TEXT NOT NULL DEFAULT '',
  post_sort BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_dict_type (
  dict_id BIGSERIAL PRIMARY KEY,
  dict_name TEXT NOT NULL DEFAULT '',
  dict_type TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_dict_data (
  dict_code BIGSERIAL PRIMARY KEY,
  dict_sort BIGINT NOT NULL DEFAULT 0,
  dict_label TEXT NOT NULL DEFAULT '',
  dict_value TEXT NOT NULL DEFAULT '',
  dict_type TEXT NOT NULL DEFAULT '',
  css_class TEXT NOT NULL DEFAULT '',
  list_class TEXT NOT NULL DEFAULT 'primary',
  is_default TEXT NOT NULL DEFAULT 'N',
  status TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_config (
  config_id BIGSERIAL PRIMARY KEY,
  config_name TEXT NOT NULL DEFAULT '',
  config_key TEXT NOT NULL UNIQUE,
  config_value TEXT NOT NULL DEFAULT '',
  config_type TEXT NOT NULL DEFAULT 'N',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_notice (
  notice_id BIGSERIAL PRIMARY KEY,
  notice_title TEXT NOT NULL DEFAULT '',
  notice_type TEXT NOT NULL DEFAULT '1',
  notice_content TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_oper_log (
  oper_id BIGSERIAL PRIMARY KEY,
  title TEXT NOT NULL DEFAULT '',
  business_type BIGINT NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  request_method TEXT NOT NULL DEFAULT '',
  operator_type BIGINT NOT NULL DEFAULT 0,
  oper_name TEXT NOT NULL DEFAULT '',
  dept_name TEXT NOT NULL DEFAULT '',
  oper_url TEXT NOT NULL DEFAULT '',
  oper_ip TEXT NOT NULL DEFAULT '',
  oper_location TEXT NOT NULL DEFAULT '',
  oper_param TEXT NOT NULL DEFAULT '',
  json_result TEXT NOT NULL DEFAULT '',
  status BIGINT NOT NULL DEFAULT 0,
  error_msg TEXT NOT NULL DEFAULT '',
  oper_time TEXT NOT NULL DEFAULT '',
  cost_time BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sys_logininfor (
  info_id BIGSERIAL PRIMARY KEY,
  user_name TEXT NOT NULL DEFAULT '',
  ipaddr TEXT NOT NULL DEFAULT '',
  login_location TEXT NOT NULL DEFAULT '',
  browser TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '0',
  msg TEXT NOT NULL DEFAULT '',
  login_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_job (
  job_id BIGSERIAL PRIMARY KEY,
  job_name TEXT NOT NULL DEFAULT '',
  job_group TEXT NOT NULL DEFAULT 'DEFAULT',
  invoke_target TEXT NOT NULL DEFAULT '',
  cron_expression TEXT NOT NULL DEFAULT '',
  misfire_policy TEXT NOT NULL DEFAULT '1',
  concurrent TEXT NOT NULL DEFAULT '1',
  status TEXT NOT NULL DEFAULT '0',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_by TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_session (
  token_id TEXT PRIMARY KEY,
  user_id BIGINT NOT NULL DEFAULT 0,
  user_name TEXT NOT NULL DEFAULT '',
  nick_name TEXT NOT NULL DEFAULT '',
  dept_id BIGINT NOT NULL DEFAULT 0,
  dept_name TEXT NOT NULL DEFAULT '',
  ipaddr TEXT NOT NULL DEFAULT '',
  login_location TEXT NOT NULL DEFAULT '',
  browser TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  login_time TEXT NOT NULL DEFAULT '',
  expire_at BIGINT NOT NULL DEFAULT 0,
  token TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sys_user_role (
  user_id BIGINT NOT NULL,
  role_id BIGINT NOT NULL,
  PRIMARY KEY (user_id, role_id)
);
CREATE TABLE IF NOT EXISTS sys_user_post (
  user_id BIGINT NOT NULL,
  post_id BIGINT NOT NULL,
  PRIMARY KEY (user_id, post_id)
);
CREATE TABLE IF NOT EXISTS sys_role_menu (
  role_id BIGINT NOT NULL,
  menu_id BIGINT NOT NULL,
  PRIMARY KEY (role_id, menu_id)
);
CREATE TABLE IF NOT EXISTS sys_role_dept (
  role_id BIGINT NOT NULL,
  dept_id BIGINT NOT NULL,
  PRIMARY KEY (role_id, dept_id)
);

CREATE TABLE IF NOT EXISTS sys_gen_table (
  table_id BIGSERIAL PRIMARY KEY,
  table_name TEXT NOT NULL UNIQUE,
  table_comment TEXT NOT NULL DEFAULT '',
  class_name TEXT NOT NULL DEFAULT '',
  tpl_category TEXT NOT NULL DEFAULT 'crud',
  package_name TEXT NOT NULL DEFAULT 'com.ruoyi.business',
  module_name TEXT NOT NULL DEFAULT 'business',
  business_name TEXT NOT NULL DEFAULT '',
  function_name TEXT NOT NULL DEFAULT '',
  function_author TEXT NOT NULL DEFAULT 'ruoyi',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

-- ============ ruoyi 业务表 ============
CREATE TABLE IF NOT EXISTS biz_task (
  task_id BIGSERIAL PRIMARY KEY,
  task_name TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  goal TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  mode TEXT NOT NULL DEFAULT 'llm',
  category TEXT NOT NULL DEFAULT '默认',
  babel_tier TEXT NOT NULL DEFAULT 'BT-L2',
  tokens_used BIGINT NOT NULL DEFAULT 0,
  saved_tokens BIGINT NOT NULL DEFAULT 0,
  finding_count BIGINT NOT NULL DEFAULT 0,
  asset_count BIGINT NOT NULL DEFAULT 0,
  progress BIGINT NOT NULL DEFAULT 0,
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  llm_profile_id BIGINT NOT NULL DEFAULT 0,
  llm_profile_ids TEXT NOT NULL DEFAULT '',
  active_llm_profile_id BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS biz_goal (
  goal_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  acceptance TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  goal_met BIGINT NOT NULL DEFAULT 0,
  sort BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_intent (
  intent_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'open',
  stop_reason TEXT NOT NULL DEFAULT '',
  asset_ids TEXT NOT NULL DEFAULT '[]',
  parents TEXT NOT NULL DEFAULT '[]',
  yields TEXT NOT NULL DEFAULT '[]',
  tokens BIGINT NOT NULL DEFAULT 0,
  worker TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_asset (
  asset_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  port BIGINT NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL DEFAULT 'http',
  service TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'active',
  in_scope BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_finding (
  finding_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  asset_id BIGINT NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'draft',
  evidence_level TEXT NOT NULL DEFAULT 'L2',
  cvss DOUBLE PRECISION NOT NULL DEFAULT 0,
  cwe TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  evidence_ids TEXT NOT NULL DEFAULT '[]',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_evidence (
  evidence_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  finding_id BIGINT,
  kind TEXT NOT NULL DEFAULT 'http',
  title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_scope (
  scope_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  target TEXT NOT NULL DEFAULT '',
  scope_type TEXT NOT NULL DEFAULT 'domain',
  state TEXT NOT NULL DEFAULT 'pending',
  source TEXT NOT NULL DEFAULT 'manual',
  remark TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_scope_violation (
  violation_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_intercept_rule (
  rule_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT,
  rule_name TEXT NOT NULL DEFAULT '',
  rule_kind TEXT NOT NULL DEFAULT 'command',
  pattern TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'block',
  enabled BIGINT NOT NULL DEFAULT 1,
  builtin BIGINT NOT NULL DEFAULT 0,
  remark TEXT NOT NULL DEFAULT '',
  match_type TEXT NOT NULL DEFAULT 'glob',
  priority BIGINT NOT NULL DEFAULT 50,
  timeout_seconds BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_agent (
  agent_id BIGSERIAL PRIMARY KEY,
  agent_key TEXT NOT NULL UNIQUE,
  agent_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'worker',
  model TEXT NOT NULL DEFAULT 'llm-pool',
  babel_tier TEXT NOT NULL DEFAULT 'BT-L2',
  tools TEXT NOT NULL DEFAULT '[]',
  prompt TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_llm_profile (
  profile_id BIGSERIAL PRIMARY KEY,
  profile_name TEXT NOT NULL DEFAULT '',
  base_url TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  is_default BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT '0',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'openai',
  preset_id TEXT NOT NULL DEFAULT '',
  proxy TEXT NOT NULL DEFAULT '',
  max_tokens BIGINT NOT NULL DEFAULT 0,
  max_tokens_field TEXT NOT NULL DEFAULT '',
  thinking_type TEXT NOT NULL DEFAULT '',
  reasoning_effort TEXT NOT NULL DEFAULT '',
  session_header_key TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  strip_history_thinking BIGINT NOT NULL DEFAULT 0,
  api_key_hint TEXT NOT NULL DEFAULT '',
  vision_mode TEXT NOT NULL DEFAULT '',
  vision BIGINT NOT NULL DEFAULT 0,
  vision_source TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_conversation (
  conversation_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT,
  title TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_conversation_message (
  message_id BIGSERIAL PRIMARY KEY,
  conversation_id BIGINT NOT NULL DEFAULT 0,
  sender TEXT NOT NULL DEFAULT '',
  receiver TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'agent',
  tier TEXT NOT NULL DEFAULT 'BT-L2',
  envelope TEXT NOT NULL DEFAULT '{}',
  content TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_harness_run (
  run_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'completed',
  turns BIGINT NOT NULL DEFAULT 0,
  slow_model_calls BIGINT NOT NULL DEFAULT 0,
  fast_substitutions BIGINT NOT NULL DEFAULT 0,
  saved_tokens BIGINT NOT NULL DEFAULT 0,
  baseline_tokens BIGINT NOT NULL DEFAULT 0,
  actual_tokens BIGINT NOT NULL DEFAULT 0,
  saving_ratio DOUBLE PRECISION NOT NULL DEFAULT 0,
  model TEXT NOT NULL DEFAULT '',
  transcript_path TEXT NOT NULL DEFAULT '',
  report_json TEXT NOT NULL DEFAULT '{}',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_report (
  report_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  finding_count BIGINT NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT '无',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_babel_message (
  message_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  sender TEXT NOT NULL DEFAULT '',
  receiver TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT 'agent',
  tier TEXT NOT NULL DEFAULT 'BT-L2',
  envelope TEXT NOT NULL DEFAULT '{}',
  content TEXT NOT NULL DEFAULT '',
  audit_passed BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_token_usage (
  usage_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  agent TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_tokens BIGINT NOT NULL DEFAULT 0,
  completion_tokens BIGINT NOT NULL DEFAULT 0,
  total_tokens BIGINT NOT NULL DEFAULT 0,
  saved_tokens BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_biz_goal_task ON biz_goal(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_intent_task ON biz_intent(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_asset_task ON biz_asset(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_finding_task ON biz_finding(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_evidence_task ON biz_evidence(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_scope_task ON biz_scope(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_harness_task ON biz_harness_run(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_report_task ON biz_report(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_babel_task ON biz_babel_message(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_convmsg_conv ON biz_conversation_message(conversation_id);

-- ============ 扩展业务表（平台化能力） ============
CREATE TABLE IF NOT EXISTS biz_artifact (
  artifact_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  finding_id BIGINT,
  filename TEXT NOT NULL DEFAULT '',
  stored_path TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  size BIGINT NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'file',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_traffic (
  traffic_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  session TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'GET',
  url TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  status_code BIGINT NOT NULL DEFAULT 0,
  req_headers TEXT NOT NULL DEFAULT '{}',
  req_body TEXT NOT NULL DEFAULT '',
  resp_headers TEXT NOT NULL DEFAULT '{}',
  resp_body TEXT NOT NULL DEFAULT '',
  resp_sha256 TEXT NOT NULL DEFAULT '',
  elapsed_ms BIGINT NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'native_http',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_finding_traffic (
  binding_id BIGSERIAL PRIMARY KEY,
  finding_id BIGINT NOT NULL DEFAULT 0,
  task_id BIGINT NOT NULL DEFAULT 0,
  traffic_id BIGINT NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_http_session (
  task_id BIGINT NOT NULL,
  session_name TEXT NOT NULL,
  cookies TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (task_id, session_name)
);

CREATE TABLE IF NOT EXISTS biz_intercept_pending (
  pending_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'command',
  payload TEXT NOT NULL DEFAULT '',
  payload_hash TEXT NOT NULL DEFAULT '',
  rule_id BIGINT NOT NULL DEFAULT 0,
  rule_name TEXT NOT NULL DEFAULT '',
  layer TEXT NOT NULL DEFAULT 'rule',
  action TEXT NOT NULL DEFAULT 'ask',
  state TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  decide_remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  decided_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_credential (
  credential_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  secret TEXT NOT NULL DEFAULT '',
  login_url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unchecked',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_constraint (
  constraint_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'note',
  content TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_program_profile (
  profile_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  program_name TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  allowed_hosts TEXT NOT NULL DEFAULT '[]',
  denied_hosts TEXT NOT NULL DEFAULT '[]',
  max_concurrent BIGINT NOT NULL DEFAULT 2,
  window_start TEXT NOT NULL DEFAULT '',
  window_end TEXT NOT NULL DEFAULT '',
  dry_run BIGINT NOT NULL DEFAULT 0,
  remark TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_company (
  company_id BIGSERIAL PRIMARY KEY,
  company_name TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_company_scope (
  scope_id BIGSERIAL PRIMARY KEY,
  company_id BIGINT NOT NULL DEFAULT 0,
  target TEXT NOT NULL DEFAULT '',
  scope_type TEXT NOT NULL DEFAULT 'domain',
  state TEXT NOT NULL DEFAULT 'pending',
  source TEXT NOT NULL DEFAULT 'manual',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_task_template (
  template_id BIGSERIAL PRIMARY KEY,
  template_name TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  goal_template TEXT NOT NULL DEFAULT '',
  target_template TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'llm',
  babel_tier TEXT NOT NULL DEFAULT 'BT-L2',
  playbook TEXT NOT NULL DEFAULT '[]',
  builtin BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_activity (
  activity_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  seq BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '{}',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_finding_retest (
  retest_id BIGSERIAL PRIMARY KEY,
  finding_id BIGINT NOT NULL DEFAULT 0,
  task_id BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'retested',
  evidence_level TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_llm_call (
  call_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  agent TEXT NOT NULL DEFAULT '',
  profile_id BIGINT NOT NULL DEFAULT 0,
  profile_name TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'success',
  error TEXT NOT NULL DEFAULT '',
  prompt_tokens BIGINT NOT NULL DEFAULT 0,
  completion_tokens BIGINT NOT NULL DEFAULT 0,
  total_tokens BIGINT NOT NULL DEFAULT 0,
  latency_ms BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_skill (
  skill_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_mcp_server (
  server_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  transport TEXT NOT NULL DEFAULT 'stdio',
  command TEXT NOT NULL DEFAULT '',
  args TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  headers TEXT NOT NULL DEFAULT '{}',
  enabled BIGINT NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'configured',
  last_check TEXT NOT NULL DEFAULT '',
  tools TEXT NOT NULL DEFAULT '[]',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_custom_tool (
  tool_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'http',
  definition TEXT NOT NULL DEFAULT '{}',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_notify_channel (
  channel_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'webhook',
  config TEXT NOT NULL DEFAULT '{}',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_notify_delivery (
  delivery_id BIGSERIAL PRIMARY KEY,
  channel_id BIGINT NOT NULL DEFAULT 0,
  task_id BIGINT NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  error TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_vuln_intel (
  intel_id BIGSERIAL PRIMARY KEY,
  cve TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  source TEXT NOT NULL DEFAULT '',
  published TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  poc_available BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_knowledge (
  knowledge_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT,
  title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_biz_traffic_task ON biz_traffic(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_artifact_task ON biz_artifact(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_activity_task ON biz_activity(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_pending_task ON biz_intercept_pending(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_llm_call_task ON biz_llm_call(task_id);

CREATE TABLE IF NOT EXISTS biz_task_babel (
  task_id BIGINT PRIMARY KEY,
  src_sha TEXT NOT NULL DEFAULT '',
  babel_goal TEXT NOT NULL DEFAULT '',
  babel_desc TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL DEFAULT 'BT-L2',
  tokens_src BIGINT NOT NULL DEFAULT 0,
  tokens_dst BIGINT NOT NULL DEFAULT 0,
  banner_emitted BIGINT NOT NULL DEFAULT 0,
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_fp_rule (
  rule_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'default',
  payload TEXT NOT NULL DEFAULT '{}',
  enabled BIGINT NOT NULL DEFAULT 1,
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_biz_fp_rule_name_src ON biz_fp_rule(name, source);

CREATE TABLE IF NOT EXISTS biz_fp_result (
  result_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  target TEXT NOT NULL DEFAULT '',
  component TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'low',
  evidence TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT 'default',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_biz_fp_result_key ON biz_fp_result(task_id, target, component, version);
CREATE INDEX IF NOT EXISTS idx_biz_fp_result_task ON biz_fp_result(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_fp_result_comp ON biz_fp_result(component);
"#;

/// 幂等列迁移（针对已存在的旧库补充新列）。
pub const MIGRATIONS_SQL: &str = r#"
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS archived BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS archive_time TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS dept_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS timeout_seconds BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS started_at TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS finished_at TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS priority BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS quota_limit BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS quota_used BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS fail_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS cooldown_until BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS retry_max BIGINT NOT NULL DEFAULT 2;
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS mfa_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS mfa_enabled BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_intercept_rule ADD COLUMN IF NOT EXISTS match_type TEXT NOT NULL DEFAULT 'glob';
ALTER TABLE biz_intercept_rule ADD COLUMN IF NOT EXISTS priority BIGINT NOT NULL DEFAULT 50;
ALTER TABLE biz_intercept_rule ADD COLUMN IF NOT EXISTS timeout_seconds BIGINT NOT NULL DEFAULT 0;

-- ============ P2 基础设施表（代理/出口/回连/C2/Payload/OAST/TLS/宿主作业/自更新） ============
CREATE TABLE IF NOT EXISTS biz_proxy (
  proxy_id BIGSERIAL PRIMARY KEY,
  url TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'http',
  source TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'unchecked',
  latency_ms BIGINT NOT NULL DEFAULT 0,
  fail_count BIGINT NOT NULL DEFAULT 0,
  enabled BIGINT NOT NULL DEFAULT 1,
  last_check TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_egress_ssh (
  egress_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  port BIGINT NOT NULL DEFAULT 22,
  username TEXT NOT NULL DEFAULT '',
  auth_type TEXT NOT NULL DEFAULT 'password',
  secret TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'stopped',
  last_check TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_task_egress (
  task_id BIGINT PRIMARY KEY,
  role TEXT NOT NULL DEFAULT 'worker',
  capture TEXT NOT NULL DEFAULT '',
  proxy_pool TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  receipt TEXT NOT NULL DEFAULT '{}',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_listener_session (
  session_id BIGSERIAL PRIMARY KEY,
  listener TEXT NOT NULL DEFAULT '',
  remote_addr TEXT NOT NULL DEFAULT '',
  local_port BIGINT NOT NULL DEFAULT 0,
  preview TEXT NOT NULL DEFAULT '',
  bytes BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_c2_listener (
  listener_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '/c2/beacon',
  status TEXT NOT NULL DEFAULT 'active',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_c2_session (
  session_id BIGSERIAL PRIMARY KEY,
  listener_id BIGINT NOT NULL DEFAULT 0,
  implant_id TEXT NOT NULL DEFAULT '',
  remote_addr TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  last_seen TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_c2_task (
  task_id BIGSERIAL PRIMARY KEY,
  session_id BIGINT NOT NULL DEFAULT 0,
  command TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  output TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_payload_build (
  build_id BIGSERIAL PRIMARY KEY,
  template TEXT NOT NULL DEFAULT '',
  lhost TEXT NOT NULL DEFAULT '',
  lport BIGINT NOT NULL DEFAULT 0,
  token TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  scan_result TEXT NOT NULL DEFAULT '{}',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_oast_token (
  token TEXT PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  hits BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_oast_hit (
  hit_id BIGSERIAL PRIMARY KEY,
  token TEXT NOT NULL DEFAULT '',
  remote_addr TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'GET',
  path TEXT NOT NULL DEFAULT '',
  query TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_tls_cert (
  cert_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'selfsigned',
  domain TEXT NOT NULL DEFAULT '',
  cert_pem TEXT NOT NULL DEFAULT '',
  key_pem TEXT NOT NULL DEFAULT '',
  not_after TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_host_job (
  job_id BIGSERIAL PRIMARY KEY,
  tool TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'install',
  status TEXT NOT NULL DEFAULT 'queued',
  log TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_update_history (
  update_id BIGSERIAL PRIMARY KEY,
  version TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'downloaded',
  detail TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_biz_proxy_enabled ON biz_proxy(enabled);
CREATE INDEX IF NOT EXISTS idx_biz_c2_session_listener ON biz_c2_session(listener_id);
CREATE INDEX IF NOT EXISTS idx_biz_oast_hit_token ON biz_oast_hit(token);

-- ============ 成熟平台补齐（P0/P1/P2）：双图 / 事件驱动 / 证据 / 治理 / 运营 ============

-- 双图：探索图节点 / 边（锚点通过 anchor_asset_id 指向全局资产）
CREATE TABLE IF NOT EXISTS biz_graph_node (
  node_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'fact',
  node_key TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  props TEXT NOT NULL DEFAULT '{}',
  anchor_asset_id BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_graph_edge (
  edge_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  src_id BIGINT NOT NULL DEFAULT 0,
  dst_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'derived_from',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_graph_node_task ON biz_graph_node(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_graph_edge_task ON biz_graph_edge(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_biz_graph_node_key ON biz_graph_node(task_id, kind, node_key);

-- 事件驱动引擎：人工纠偏 hint / 主智能体消息
CREATE TABLE IF NOT EXISTS biz_task_hint (
  hint_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'hint',
  content TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  consumed BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_task_hint_task ON biz_task_hint(task_id);

-- 命令审计（tool_use / tool_result 成对）
CREATE TABLE IF NOT EXISTS biz_tool_audit (
  audit_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  agent TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL DEFAULT '',
  arguments TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ok',
  latency_ms BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_tool_audit_task ON biz_tool_audit(task_id);

-- 低可见横向移动事件（OPSEC 守卫识别到横向命令时写入：allowed / warned / blocked）
CREATE TABLE IF NOT EXISTS biz_lateral_event (
  event_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL DEFAULT '',
  noise TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'allowed',
  reason TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  create_ts BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_biz_lateral_event_task ON biz_lateral_event(task_id);
CREATE INDEX IF NOT EXISTS idx_biz_lateral_event_host ON biz_lateral_event(task_id, host, create_ts);

-- 后台作业 / 任务脚本运行记录
CREATE TABLE IF NOT EXISTS biz_task_job (
  job_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  command TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running',
  pid BIGINT NOT NULL DEFAULT 0,
  log_path TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

-- 资产隔离区（拦截/越界资产不挂任务）
CREATE TABLE IF NOT EXISTS biz_asset_quarantine (
  quarantine_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  asset TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

-- 漏洞情报同步水位
CREATE TABLE IF NOT EXISTS biz_vuln_sync_state (
  source TEXT PRIMARY KEY,
  last_sync TEXT NOT NULL DEFAULT '',
  last_url TEXT NOT NULL DEFAULT '',
  last_count BIGINT NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT ''
);

-- 任务关系 / 报告版本 / 模型定价 / 清理日志
CREATE TABLE IF NOT EXISTS biz_task_relation (
  relation_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  related_task_id BIGINT NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'related',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_report_version (
  version_id BIGSERIAL PRIMARY KEY,
  report_id BIGINT NOT NULL DEFAULT 0,
  task_id BIGINT NOT NULL DEFAULT 0,
  version BIGINT NOT NULL DEFAULT 1,
  title TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  risk_level TEXT NOT NULL DEFAULT '',
  finding_count BIGINT NOT NULL DEFAULT 0,
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_model_price (
  model TEXT PRIMARY KEY,
  input_per_m DOUBLE PRECISION NOT NULL DEFAULT 0,
  output_per_m DOUBLE PRECISION NOT NULL DEFAULT 0,
  cache_read_per_m DOUBLE PRECISION NOT NULL DEFAULT 0,
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_cleanup_log (
  cleanup_id BIGSERIAL PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'traffic',
  detail TEXT NOT NULL DEFAULT '',
  deleted BIGINT NOT NULL DEFAULT 0,
  dry_run BIGINT NOT NULL DEFAULT 0,
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

-- 台账与协同：WebShell 台账 / 侧问 / 通知限流字段
CREATE TABLE IF NOT EXISTS biz_webshell (
  webshell_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'unknown',
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_side_question (
  question_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  question TEXT NOT NULL DEFAULT '',
  answer TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

-- ---- 列迁移 ----
ALTER TABLE biz_traffic ADD COLUMN IF NOT EXISTS evidence_role TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding_traffic ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'supporting';
ALTER TABLE biz_finding_traffic ADD COLUMN IF NOT EXISTS snapshot_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding_traffic ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_program_profile ADD COLUMN IF NOT EXISTS rps DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_program_profile ADD COLUMN IF NOT EXISTS allow_race BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_program_profile ADD COLUMN IF NOT EXISTS bug_bounty TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_program_profile ADD COLUMN IF NOT EXISTS recheck_redirect BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS context_window BIGINT NOT NULL DEFAULT 0;
-- 厂商知识层字段（三步向导预置 / 差异化参数 / 视觉能力）
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS format TEXT NOT NULL DEFAULT 'openai';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS preset_id TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS proxy TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS max_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS max_tokens_field TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS thinking_type TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS reasoning_effort TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS session_header_key TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS strip_history_thinking BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS api_key_hint TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS vision_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS vision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_profile ADD COLUMN IF NOT EXISTS vision_source TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_call ADD COLUMN IF NOT EXISTS request_json TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_call ADD COLUMN IF NOT EXISTS response_json TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_llm_call ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_llm_call ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS last_ok TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS last_latency_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS tool_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS cooldown_until BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS version_start TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS version_end TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS cpe TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS cvss DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS matched_assets BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS token_budget BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS usd_budget DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS minute_budget BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS warn_ratio DOUBLE PRECISION NOT NULL DEFAULT 0.8;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS tags TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS max_rounds BIGINT NOT NULL DEFAULT 80;
ALTER TABLE biz_task ALTER COLUMN max_rounds SET DEFAULT 80;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS parent_task_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS engine_rounds BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS stop_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_report ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_report ADD COLUMN IF NOT EXISTS updated_time TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_conversation ADD COLUMN IF NOT EXISTS pinned BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS prompt_version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_c2_listener ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'direct';
ALTER TABLE biz_c2_listener ADD COLUMN IF NOT EXISTS callback_addr TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_notify_channel ADD COLUMN IF NOT EXISTS min_interval_s BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_notify_channel ADD COLUMN IF NOT EXISTS last_sent_at BIGINT NOT NULL DEFAULT 0;
-- P0 WebUI 工作台：任务 LLM 绑定/置顶、会话 agent/归档、MFA 恢复码
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS llm_profile_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS llm_profile_ids TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS active_llm_profile_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS pinned BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS mfa_recovery_codes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_conversation ADD COLUMN IF NOT EXISTS agent_key TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_conversation ADD COLUMN IF NOT EXISTS archived BIGINT NOT NULL DEFAULT 0;
-- P1/P2：Agent 配置/触发器/提示词版本/可见性、技能文件与使用统计、MCP 调用、漏洞情报扩展、WebShell 审计
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS max_turns BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS run_seconds BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS web_search BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS llm_profile_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS interactive_shell BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS enabled_tools TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS enabled_skills TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS enabled_mcp TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS prompt_variables TEXT NOT NULL DEFAULT '{}';
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS wrapup TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS biz_agent_trigger (
  trigger_id BIGSERIAL PRIMARY KEY,
  agent_key TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'manual',
  condition_expr TEXT NOT NULL DEFAULT '',
  action_template TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  priority BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_agent_prompt_version (
  version_id BIGSERIAL PRIMARY KEY,
  agent_key TEXT NOT NULL DEFAULT '',
  version BIGINT NOT NULL DEFAULT 1,
  prompt TEXT NOT NULL DEFAULT '',
  variables TEXT NOT NULL DEFAULT '{}',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_agent_llm_override (
  agent_key TEXT NOT NULL,
  profile_id BIGINT NOT NULL,
  effort TEXT NOT NULL DEFAULT '',
  prompt TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (agent_key, profile_id)
);
CREATE TABLE IF NOT EXISTS biz_skill_usage (
  usage_id BIGSERIAL PRIMARY KEY,
  agent_key TEXT NOT NULL DEFAULT '',
  skill_name TEXT NOT NULL DEFAULT '',
  task_id BIGINT NOT NULL DEFAULT 0,
  calls BIGINT NOT NULL DEFAULT 1,
  last_used TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_webshell_audit (
  audit_id BIGSERIAL PRIMARY KEY,
  webshell_id BIGINT NOT NULL DEFAULT 0,
  action TEXT NOT NULL DEFAULT 'audit',
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_nuclei_template (
  template_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_kb_retrieval_log (
  log_id BIGSERIAL PRIMARY KEY,
  query TEXT NOT NULL DEFAULT '',
  hits BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS epss DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS ghsa TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS poc_url TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS references_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS nuclei_template TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_mcp_server ADD COLUMN IF NOT EXISTS visibility_agents TEXT NOT NULL DEFAULT '[]';

-- P0/P1/P2 深化：触发器调度/通知重试/任务租约/API Token/配置审计
ALTER TABLE biz_agent_trigger ADD COLUMN IF NOT EXISTS last_fired_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_notify_delivery ADD COLUMN IF NOT EXISTS attempts BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_notify_delivery ADD COLUMN IF NOT EXISTS last_attempt_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS heartbeat_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS sys_api_token (
  token_id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL DEFAULT '',
  token_prefix TEXT NOT NULL DEFAULT '',
  expires_at BIGINT NOT NULL DEFAULT 0,
  last_used_at BIGINT NOT NULL DEFAULT 0,
  revoked BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_config_audit (
  audit_id BIGSERIAL PRIMARY KEY,
  config_key TEXT NOT NULL DEFAULT '',
  old_value TEXT NOT NULL DEFAULT '',
  new_value TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

-- P0 加固：调度选主 / 持久化日志 / 统一审计 / 登录锁定 / 意图检查点 / 漏洞复测 / 任务优先级
CREATE TABLE IF NOT EXISTS biz_scheduler_leader (
  name TEXT PRIMARY KEY,
  owner TEXT NOT NULL DEFAULT '',
  expires_at BIGINT NOT NULL DEFAULT 0,
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_app_log (
  log_id BIGSERIAL PRIMARY KEY,
  seq BIGINT NOT NULL DEFAULT 0,
  level TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_app_log_create_time ON biz_app_log (create_time);
CREATE TABLE IF NOT EXISTS biz_audit_log (
  audit_id BIGSERIAL PRIMARY KEY,
  actor TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_log_create_time ON biz_audit_log (create_time);
CREATE TABLE IF NOT EXISTS sys_login_lock (
  user_name TEXT PRIMARY KEY,
  fail_count BIGINT NOT NULL DEFAULT 0,
  locked_until BIGINT NOT NULL DEFAULT 0,
  last_fail_at BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS biz_intent_checkpoint (
  intent_id BIGINT PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  round BIGINT NOT NULL DEFAULT 0,
  turns BIGINT NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT '',
  transcript_path TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS priority BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS must_change_pwd BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_knowledge_fts ON biz_knowledge USING GIN (to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(content,'')));

-- 知识库扩展（对齐原版：分层/状态/质量分/采纳/分类/命令等）
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS commands TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS layer TEXT NOT NULL DEFAULT 'general';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'approved';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS confidence TEXT NOT NULL DEFAULT 'observed';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS quality_score DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS uses BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS verified_at TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS vuln_classes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS platforms TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS products TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS cve_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS license TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_knowledge ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT 'system';
ALTER TABLE biz_kb_retrieval_log ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_kb_retrieval_log ADD COLUMN IF NOT EXISTS task_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_kb_retrieval_log ADD COLUMN IF NOT EXISTS latency_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_sync_state ADD COLUMN IF NOT EXISTS cursor TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_sync_state ADD COLUMN IF NOT EXISTS total_synced BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_sync_state ADD COLUMN IF NOT EXISTS ok BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_vuln_intel_cve ON biz_vuln_intel (cve);
CREATE INDEX IF NOT EXISTS idx_vuln_intel_source ON biz_vuln_intel (source);
CREATE INDEX IF NOT EXISTS idx_knowledge_status ON biz_knowledge (status);
CREATE INDEX IF NOT EXISTS idx_knowledge_layer ON biz_knowledge (layer);
CREATE TABLE IF NOT EXISTS biz_asset_sync_source (
  source_id BIGSERIAL PRIMARY KEY,
  source TEXT NOT NULL DEFAULT 'scopesentry',
  mcp_url TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 0,
  last_test_at TEXT NOT NULL DEFAULT '',
  last_test_ok BIGINT NOT NULL DEFAULT 0,
  last_test_error TEXT NOT NULL DEFAULT '',
  last_sync_at TEXT NOT NULL DEFAULT '',
  last_sync_count BIGINT NOT NULL DEFAULT 0,
  last_sync_error TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_asset_intercept_rule (
  rule_id BIGSERIAL PRIMARY KEY,
  rule_type TEXT NOT NULL DEFAULT 'domain_fuzzy',
  pattern TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  builtin BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS biz_task_category (
  category_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  sort BIGINT NOT NULL DEFAULT 0,
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

-- ============ 模型网关（OFM 能力移植：聚合渠道 / 免费车道 / 组合降级链 / 本地网关 / 用量账本） ============
CREATE TABLE IF NOT EXISTS biz_gateway_provider (
  provider_id BIGSERIAL PRIMARY KEY,
  provider_key TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'apikey',
  base_url TEXT NOT NULL DEFAULT '',
  format TEXT NOT NULL DEFAULT 'openai-chat',
  api_key TEXT NOT NULL DEFAULT '',
  api_key_hint TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 0,
  models TEXT NOT NULL DEFAULT '[]',
  models_url TEXT NOT NULL DEFAULT '',
  headers TEXT NOT NULL DEFAULT '{}',
  remark TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unchecked',
  last_check TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_gateway_combo (
  combo_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  members TEXT NOT NULL DEFAULT '[]',
  strategy TEXT NOT NULL DEFAULT 'fallback',
  sticky_rounds BIGINT NOT NULL DEFAULT 3,
  enabled BIGINT NOT NULL DEFAULT 1,
  remark TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_gateway_key (
  key_id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  key_hash TEXT NOT NULL UNIQUE,
  key_hint TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  remark TEXT NOT NULL DEFAULT '',
  last_used TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_gateway_request (
  request_id BIGSERIAL PRIMARY KEY,
  model TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  combo TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  stream BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'success',
  error_category TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  prompt_tokens BIGINT NOT NULL DEFAULT 0,
  completion_tokens BIGINT NOT NULL DEFAULT 0,
  total_tokens BIGINT NOT NULL DEFAULT 0,
  latency_ms BIGINT NOT NULL DEFAULT 0,
  ttft_ms BIGINT NOT NULL DEFAULT 0,
  speed_tps DOUBLE PRECISION NOT NULL DEFAULT 0,
  compressed_blocks BIGINT NOT NULL DEFAULT 0,
  bytes_before BIGINT NOT NULL DEFAULT 0,
  bytes_after BIGINT NOT NULL DEFAULT 0,
  local_answer BIGINT NOT NULL DEFAULT 0,
  attempts BIGINT NOT NULL DEFAULT 1,
  create_ts BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_biz_gateway_request_ts ON biz_gateway_request(create_ts);
CREATE INDEX IF NOT EXISTS idx_biz_gateway_request_model ON biz_gateway_request(model);

CREATE TABLE IF NOT EXISTS biz_gateway_setting (
  setting_key TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL DEFAULT ''
);

-- 工具全局覆写（对齐原版 tools 表的 enabled / description / injectDefaults）：
-- enabled=0 时同时从 Schema 装配与运行期契约门禁中移除；defaults_json 注入 JSON Schema default 并在执行前补齐参数。
CREATE TABLE IF NOT EXISTS biz_tool_override (
  tool_name TEXT PRIMARY KEY,
  enabled BIGINT NOT NULL DEFAULT 1,
  description_override TEXT NOT NULL DEFAULT '',
  defaults_json TEXT NOT NULL DEFAULT '{}',
  update_time TEXT NOT NULL DEFAULT ''
);

-- Planner / 运营者显式指定的目标专家 Agent（空串表示交由 select_agent_for_intent 按内容路由）。
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS agent_key TEXT NOT NULL DEFAULT '';

-- 2026-12-26 第一批：steer 精准投递、prove_goal 证明留痕、任务绝对墙钟
ALTER TABLE biz_task_hint ADD COLUMN IF NOT EXISTS target_intent_id BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_biz_task_hint_intent ON biz_task_hint(task_id, kind, consumed, target_intent_id);
ALTER TABLE biz_goal ADD COLUMN IF NOT EXISTS proved_at TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_goal ADD COLUMN IF NOT EXISTS proof_evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS first_run_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS deadline_at BIGINT NOT NULL DEFAULT 0;

-- 2026-12-26 第二批：漏洞版本区间子表、EPSS percentile/date、CWE/商品冗余、LLM 链耗尽与版本 CAS、技能附件表
CREATE TABLE IF NOT EXISTS biz_vuln_range (
  id BIGSERIAL PRIMARY KEY,
  intel_id BIGINT NOT NULL DEFAULT 0,
  cve VARCHAR(32) NOT NULL DEFAULT '',
  vendor VARCHAR(200) NOT NULL DEFAULT '',
  product VARCHAR(200) NOT NULL DEFAULT '',
  cpe VARCHAR(500) NOT NULL DEFAULT '',
  ecosystem VARCHAR(50) NOT NULL DEFAULT '',
  package_name VARCHAR(200) NOT NULL DEFAULT '',
  version_start VARCHAR(100) NOT NULL DEFAULT '',
  version_end VARCHAR(100) NOT NULL DEFAULT '',
  start_inclusive BOOLEAN NOT NULL DEFAULT TRUE,
  end_inclusive BOOLEAN NOT NULL DEFAULT TRUE,
  range_expr TEXT NOT NULL DEFAULT '',
  source VARCHAR(30) NOT NULL DEFAULT '',
  create_time VARCHAR(40) NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_vuln_range_cve_product ON biz_vuln_range(cve, product);
CREATE INDEX IF NOT EXISTS idx_biz_vuln_range_product ON biz_vuln_range(product);
CREATE INDEX IF NOT EXISTS idx_biz_vuln_range_cve_source ON biz_vuln_range(cve, source);
CREATE INDEX IF NOT EXISTS idx_biz_vuln_range_intel ON biz_vuln_range(intel_id);
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS epss_date VARCHAR(32) NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS cwe VARCHAR(200) NOT NULL DEFAULT '';
ALTER TABLE biz_vuln_intel ADD COLUMN IF NOT EXISTS product VARCHAR(200) NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS llm_chain_exhausted TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS llm_chain_revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS blocked_reason TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS biz_skill_file (
  file_id BIGSERIAL PRIMARY KEY,
  skill_name VARCHAR(200) NOT NULL DEFAULT '',
  file_path VARCHAR(500) NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  size BIGINT NOT NULL DEFAULT 0,
  create_time VARCHAR(40) NOT NULL DEFAULT '',
  update_time VARCHAR(40) NOT NULL DEFAULT '',
  CONSTRAINT uq_biz_skill_file UNIQUE (skill_name, file_path)
);
CREATE INDEX IF NOT EXISTS idx_biz_skill_file_skill ON biz_skill_file(skill_name);

-- 第三批：跨唤醒 planner todo / 冷图摘要 / 审批续跑与 LLM 裁判 / transcript PG 备份接棒
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS planner_todo TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS planner_todo_updated_at VARCHAR(40) NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS last_wake_planner_at BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS biz_transcript_blob (
  task_id BIGINT NOT NULL DEFAULT 0,
  intent_id BIGINT NOT NULL DEFAULT 0,
  content TEXT NOT NULL DEFAULT '',
  bytes BIGINT NOT NULL DEFAULT 0,
  update_time VARCHAR(40) NOT NULL DEFAULT '',
  PRIMARY KEY (task_id, intent_id)
);
CREATE INDEX IF NOT EXISTS idx_biz_transcript_blob_task ON biz_transcript_blob(task_id);
ALTER TABLE biz_intercept_pending ADD COLUMN IF NOT EXISTS intent_id BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_biz_intercept_pending_intent ON biz_intercept_pending(task_id, intent_id);
ALTER TABLE biz_llm_call ADD COLUMN IF NOT EXISTS lane VARCHAR(32) NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_biz_llm_call_lane ON biz_llm_call(lane, create_time);

-- 跨任务隔离自愈：清理历史遗留的无主孤儿记录（父任务不存在，或早于当前 task_id 对应任务的创建时间）。
-- 幂等：每次 init_schema/migrate 执行，保证 ID 复用场景下旧任务残留不串入新任务。
DELETE FROM biz_intercept_pending p WHERE NOT EXISTS (
  SELECT 1 FROM biz_task t WHERE t.task_id = p.task_id AND t.create_time <= p.create_time
);
DELETE FROM biz_task_hint h WHERE NOT EXISTS (
  SELECT 1 FROM biz_task t WHERE t.task_id = h.task_id AND t.create_time <= h.create_time
);
DELETE FROM biz_intercept_rule r WHERE r.task_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM biz_task t WHERE t.task_id = r.task_id
);
DELETE FROM biz_intent_checkpoint ic WHERE NOT EXISTS (
  SELECT 1 FROM biz_task t WHERE t.task_id = ic.task_id
);
DELETE FROM biz_transcript_blob tb WHERE NOT EXISTS (
  SELECT 1 FROM biz_task t WHERE t.task_id = tb.task_id
);

-- Decepticon 移植批次 1：技能 frontmatter 元数据列与 CVSS 向量列（幂等追加，绝不修改既有列）
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS subdomain TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS when_to_use TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS mitre_attack TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS tags TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS source_path TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS capability_contract TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS safety_critical BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_skill ADD COLUMN IF NOT EXISTS content_sha256 TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_biz_skill_subdomain ON biz_skill(subdomain);
CREATE INDEX IF NOT EXISTS idx_biz_skill_source_path ON biz_skill(source_path);
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS cvss_vector TEXT NOT NULL DEFAULT '';

-- Decepticon 移植批次 2：独立验证闭环字段（verdict 与 result_kind / report_status 分离）与覆盖台账表
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS verification_status TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS verification_rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS verified_by TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS verified_by_intent_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS verdict_content_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS result_kind TEXT NOT NULL DEFAULT 'vulnerability';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS report_status TEXT NOT NULL DEFAULT 'draft';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS program_eligibility TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS novelty_status TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS confidence TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS confidence_rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_finding ADD COLUMN IF NOT EXISTS counterevidence TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_biz_finding_verification ON biz_finding(task_id, verification_status);
CREATE TABLE IF NOT EXISTS biz_coverage_cell (
  cell_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  cell_key TEXT NOT NULL DEFAULT '',
  surface TEXT NOT NULL DEFAULT '',
  risk_area TEXT NOT NULL DEFAULT '',
  vector TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'untested',
  outcome TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  evidence_ref TEXT NOT NULL DEFAULT '',
  waive_reason TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  UNIQUE(task_id, cell_key)
);
CREATE INDEX IF NOT EXISTS idx_biz_coverage_cell_task ON biz_coverage_cell(task_id);

-- Decepticon 移植批次 3：版本化 OPPLAN DAG（意图依赖/乐观锁/事实撤销）与 WORKFLOW 快照 pin
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS stable_key TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS plan_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS depends_on TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS any_of TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS required_fact_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS outcome_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_intent ADD COLUMN IF NOT EXISTS invalidated_reason TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_biz_intent_stable_key ON biz_intent(task_id, stable_key);
CREATE TABLE IF NOT EXISTS biz_plan_fact (
  fact_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  fact_key TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  verified BIGINT NOT NULL DEFAULT 1,
  evidence_ref TEXT NOT NULL DEFAULT '',
  revoked_reason TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  plan_revision BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  UNIQUE(task_id, fact_key)
);
CREATE INDEX IF NOT EXISTS idx_biz_plan_fact_task ON biz_plan_fact(task_id);
CREATE TABLE IF NOT EXISTS biz_workflow (
  workflow_id BIGSERIAL PRIMARY KEY,
  workflow_key TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '1',
  purpose TEXT NOT NULL DEFAULT 'execution',
  source TEXT NOT NULL DEFAULT 'builtin',
  sha256 TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  stages_json TEXT NOT NULL DEFAULT '[]',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT '',
  UNIQUE(workflow_key, version, purpose)
);
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS workflow_key TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS workflow_version TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS workflow_snapshot TEXT NOT NULL DEFAULT '';
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS plan_revision BIGINT NOT NULL DEFAULT 0;

-- ==================== HexBrain 情报库（报告/write-up、绕过段落与引用、PATT、CVE/KEV/EPSS、子域元数据、logo） ====================
CREATE TABLE IF NOT EXISTS biz_hb_report (
  id BIGINT PRIMARY KEY,
  title TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  program_name TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  weakness TEXT NOT NULL DEFAULT '',
  weakness_guess TEXT NOT NULL DEFAULT '',
  cve_ids TEXT NOT NULL DEFAULT '[]',
  bounty DOUBLE PRECISION NOT NULL DEFAULT 0,
  votes BIGINT NOT NULL DEFAULT 0,
  reporter TEXT NOT NULL DEFAULT '',
  substate TEXT NOT NULL DEFAULT '',
  asset_type TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL DEFAULT '',
  disclosed_at TEXT NOT NULL DEFAULT '',
  submitted_at TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '',
  detail_status BIGINT NOT NULL DEFAULT 0,
  detail_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hb_report_pname ON biz_hb_report(lower(program_name));
CREATE INDEX IF NOT EXISTS idx_biz_hb_report_handle ON biz_hb_report(lower(program));
CREATE INDEX IF NOT EXISTS idx_biz_hb_report_weak ON biz_hb_report(weakness);
CREATE INDEX IF NOT EXISTS idx_biz_hb_report_votes ON biz_hb_report(votes DESC, id DESC);

CREATE TABLE IF NOT EXISTS biz_hb_section (
  section_id BIGSERIAL PRIMARY KEY,
  report_id BIGINT NOT NULL,
  heading TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hb_section_report ON biz_hb_section(report_id);

CREATE TABLE IF NOT EXISTS biz_hb_report_tag (
  report_id BIGINT NOT NULL,
  tag TEXT NOT NULL,
  PRIMARY KEY (report_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_biz_hb_report_tag_tag ON biz_hb_report_tag(tag);

CREATE TABLE IF NOT EXISTS biz_hb_report_ref (
  report_id BIGINT NOT NULL,
  ref_id BIGINT NOT NULL,
  PRIMARY KEY (report_id, ref_id)
);

CREATE TABLE IF NOT EXISTS biz_hb_technique (
  technique_id BIGSERIAL PRIMARY KEY,
  source TEXT NOT NULL DEFAULT 'PayloadsAllTheThings',
  topic TEXT NOT NULL DEFAULT '',
  class_id TEXT,
  path TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hb_technique_topic ON biz_hb_technique(topic);
CREATE INDEX IF NOT EXISTS idx_biz_hb_technique_class ON biz_hb_technique(class_id);

CREATE TABLE IF NOT EXISTS biz_hb_cve (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  cvss DOUBLE PRECISION,
  cwe TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  verified BIGINT NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL DEFAULT '',
  refs TEXT NOT NULL DEFAULT '[]',
  template_path TEXT NOT NULL DEFAULT '',
  template TEXT,
  check_summary TEXT NOT NULL DEFAULT '',
  kev BIGINT NOT NULL DEFAULT 0,
  kev_added TEXT,
  kev_ransomware BIGINT NOT NULL DEFAULT 0,
  kev_action TEXT,
  epss DOUBLE PRECISION,
  epss_pct DOUBLE PRECISION,
  headline TEXT NOT NULL DEFAULT '',
  fixed TEXT NOT NULL DEFAULT '',
  published TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hb_cve_product ON biz_hb_cve(lower(product));
CREATE INDEX IF NOT EXISTS idx_biz_hb_cve_vendor ON biz_hb_cve(lower(vendor));
CREATE INDEX IF NOT EXISTS idx_biz_hb_cve_kev ON biz_hb_cve(kev, epss);

CREATE TABLE IF NOT EXISTS biz_hb_program (
  name TEXT PRIMARY KEY,
  handle TEXT NOT NULL DEFAULT '',
  logo_url TEXT NOT NULL DEFAULT '',
  logo_file TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_hb_program_asset (
  handle TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  total BIGINT NOT NULL DEFAULT 0,
  roots TEXT NOT NULL DEFAULT '[]',
  branches TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT 'chaos',
  source_updated TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  hosts_text TEXT NOT NULL DEFAULT ''
);
ALTER TABLE biz_hb_program_asset ADD COLUMN IF NOT EXISTS hosts_text TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS biz_hb_meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL DEFAULT ''
);

-- ==================== 专家 Agent 可见与调用适配 ====================
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS route_keywords TEXT NOT NULL DEFAULT '[]';
ALTER TABLE biz_agent ADD COLUMN IF NOT EXISTS invoke_expose BIGINT NOT NULL DEFAULT 1;
ALTER TABLE biz_task ADD COLUMN IF NOT EXISTS harness_version_id BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS biz_expert_invocation (
  invocation_id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL DEFAULT 0,
  agent_key TEXT NOT NULL DEFAULT '',
  caller TEXT NOT NULL DEFAULT '',
  depth BIGINT NOT NULL DEFAULT 0,
  instruction TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running',
  mode TEXT NOT NULL DEFAULT 'llm',
  result_summary TEXT NOT NULL DEFAULT '',
  turns BIGINT NOT NULL DEFAULT 0,
  tool_calls BIGINT NOT NULL DEFAULT 0,
  harness_version_id BIGINT NOT NULL DEFAULT 0,
  duration_ms BIGINT NOT NULL DEFAULT 0,
  create_time TEXT NOT NULL DEFAULT '',
  finish_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_expert_inv_task ON biz_expert_invocation(task_id, invocation_id DESC);
CREATE INDEX IF NOT EXISTS idx_biz_expert_inv_key ON biz_expert_invocation(agent_key, invocation_id DESC);

-- ==================== Agent RSI Harness 自进化（声明式基因组谱系、评测、历史、经验） ====================
CREATE TABLE IF NOT EXISTS biz_harness_version (
  version_id BIGSERIAL PRIMARY KEY,
  lineage_id TEXT NOT NULL DEFAULT 'default',
  parent_id BIGINT NOT NULL DEFAULT 0,
  generation BIGINT NOT NULL DEFAULT 0,
  label TEXT NOT NULL DEFAULT '',
  genome TEXT NOT NULL DEFAULT '{}',
  genome_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'candidate',
  origin TEXT NOT NULL DEFAULT 'manual',
  edits_json TEXT NOT NULL DEFAULT '[]',
  critic_json TEXT NOT NULL DEFAULT '{}',
  gates_json TEXT NOT NULL DEFAULT '{}',
  eval_json TEXT NOT NULL DEFAULT '{}',
  heldout_json TEXT NOT NULL DEFAULT '{}',
  notes TEXT NOT NULL DEFAULT '',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  activate_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hv_lineage ON biz_harness_version(lineage_id, version_id DESC);

CREATE TABLE IF NOT EXISTS biz_harness_lineage (
  lineage_id TEXT PRIMARY KEY,
  active_version_id BIGINT NOT NULL DEFAULT 0,
  s_best DOUBLE PRECISION NOT NULL DEFAULT 0,
  auto_promote BIGINT NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_harness_lesson (
  lesson_id BIGSERIAL PRIMARY KEY,
  lineage_id TEXT NOT NULL DEFAULT 'default',
  component TEXT NOT NULL DEFAULT '',
  lesson TEXT NOT NULL DEFAULT '',
  evidence_json TEXT NOT NULL DEFAULT '{}',
  support_count BIGINT NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hl_lineage ON biz_harness_lesson(lineage_id, status);

CREATE TABLE IF NOT EXISTS biz_rsi_eval_case (
  case_id BIGSERIAL PRIMARY KEY,
  case_key TEXT NOT NULL DEFAULT '',
  suite TEXT NOT NULL DEFAULT 'evolve',
  name TEXT NOT NULL DEFAULT '',
  agent_key TEXT NOT NULL DEFAULT 'worker',
  scenario TEXT NOT NULL DEFAULT 'generic',
  prompt TEXT NOT NULL DEFAULT '',
  expected_tools TEXT NOT NULL DEFAULT '[]',
  rubric TEXT NOT NULL DEFAULT '{}',
  weight DOUBLE PRECISION NOT NULL DEFAULT 1,
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_rsi_case_suite ON biz_rsi_eval_case(suite, enabled);

CREATE TABLE IF NOT EXISTS biz_rsi_eval_run (
  eval_id BIGSERIAL PRIMARY KEY,
  batch_id TEXT NOT NULL DEFAULT '',
  version_id BIGINT NOT NULL DEFAULT 0,
  lineage_id TEXT NOT NULL DEFAULT 'default',
  split TEXT NOT NULL DEFAULT 'evolve',
  mode TEXT NOT NULL DEFAULT 'sim',
  s_score DOUBLE PRECISION NOT NULL DEFAULT 0,
  c_cost DOUBLE PRECISION,
  n_expected BIGINT NOT NULL DEFAULT 0,
  missing BIGINT NOT NULL DEFAULT 0,
  detail_json TEXT NOT NULL DEFAULT '{}',
  guards_json TEXT NOT NULL DEFAULT '{}',
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_rsi_eval_ver ON biz_rsi_eval_run(version_id, split);

CREATE TABLE IF NOT EXISTS biz_rsi_history (
  history_id BIGSERIAL PRIMARY KEY,
  run_key TEXT NOT NULL DEFAULT '',
  lineage_id TEXT NOT NULL DEFAULT 'default',
  round BIGINT NOT NULL DEFAULT 0,
  variant TEXT NOT NULL DEFAULT '',
  version_id BIGINT NOT NULL DEFAULT 0,
  edit_id TEXT NOT NULL DEFAULT '',
  component TEXT NOT NULL DEFAULT '',
  hypothesis TEXT NOT NULL DEFAULT '',
  diff_json TEXT NOT NULL DEFAULT '{}',
  delta_s DOUBLE PRECISION,
  delta_c DOUBLE PRECISION,
  accepted BIGINT NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL DEFAULT '',
  s_score DOUBLE PRECISION,
  c_cost DOUBLE PRECISION,
  bundle BIGINT NOT NULL DEFAULT 1,
  detail TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_rsi_hist_run ON biz_rsi_history(run_key, round);

CREATE TABLE IF NOT EXISTS biz_rsi_run (
  run_key TEXT PRIMARY KEY,
  lineage_id TEXT NOT NULL DEFAULT 'default',
  total_rounds BIGINT NOT NULL DEFAULT 10,
  current_round BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'idle',
  mode TEXT NOT NULL DEFAULT 'sim',
  config_json TEXT NOT NULL DEFAULT '{}',
  trajectory_json TEXT NOT NULL DEFAULT '[]',
  s_star DOUBLE PRECISION NOT NULL DEFAULT 0,
  stop_requested BIGINT NOT NULL DEFAULT 0,
  baseline_eval_id BIGINT NOT NULL DEFAULT 0,
  create_by TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

-- AAD / AI 攻防检测与 IOC 全局资产库（均为全局资产，无 task_id，不参与 delete_tasks 级联）
CREATE TABLE IF NOT EXISTS biz_det_rule (
  rule_uid TEXT PRIMARY KEY,
  format TEXT NOT NULL DEFAULT 'sigma',
  framework TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL DEFAULT 'medium',
  confidence TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT '',
  logsource TEXT NOT NULL DEFAULT '{}',
  definition_json TEXT NOT NULL DEFAULT '{}',
  raw_text TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  techniques TEXT NOT NULL DEFAULT '[]',
  atlas_techniques TEXT NOT NULL DEFAULT '[]',
  sigma_id TEXT NOT NULL DEFAULT '',
  stem TEXT NOT NULL DEFAULT '',
  execution_support TEXT NOT NULL DEFAULT 'metadata_only',
  unsupported_reasons TEXT NOT NULL DEFAULT '[]',
  source_url TEXT NOT NULL DEFAULT '',
  content_sha256 TEXT NOT NULL DEFAULT '',
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_det_rule_fmt ON biz_det_rule(format, execution_support);
CREATE INDEX IF NOT EXISTS idx_biz_det_rule_fw ON biz_det_rule(framework);
CREATE INDEX IF NOT EXISTS idx_biz_det_rule_level ON biz_det_rule(level, enabled);

CREATE TABLE IF NOT EXISTS biz_det_ioc (
  ioc_uid TEXT PRIMARY KEY,
  type TEXT NOT NULL DEFAULT 'string',
  value TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'medium',
  framework TEXT NOT NULL DEFAULT '',
  context TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  reported TEXT NOT NULL DEFAULT '',
  review_by TEXT NOT NULL DEFAULT '',
  service_host BIGINT NOT NULL DEFAULT 0,
  enabled BIGINT NOT NULL DEFAULT 1,
  create_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_det_ioc_type_conf ON biz_det_ioc(type, confidence);
CREATE INDEX IF NOT EXISTS idx_biz_det_ioc_fw ON biz_det_ioc(framework);
CREATE INDEX IF NOT EXISTS idx_biz_det_ioc_value ON biz_det_ioc(value);

CREATE TABLE IF NOT EXISTS biz_det_meta (
  meta_key TEXT PRIMARY KEY,
  meta_val TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS biz_hf_object (
  rel_path TEXT PRIMARY KEY,
  size BIGINT NOT NULL DEFAULT 0,
  mtime_ms BIGINT NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  is_multipart BIGINT NOT NULL DEFAULT 0,
  part_count BIGINT NOT NULL DEFAULT 1,
  repo_paths TEXT NOT NULL DEFAULT '[]',
  manifest TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT NOT NULL DEFAULT '',
  synced_at TEXT NOT NULL DEFAULT '',
  update_time TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_biz_hf_object_status ON biz_hf_object(status);

"#;
