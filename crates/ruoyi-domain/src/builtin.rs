//! 内置种子数据（领域侧）：Playbook 任务模板、技能包、漏洞情报样例。

use crate::models_ext::{Skill, TaskTemplate, VulnIntel};

/// 5 个内置 Playbook（建任务套用，阶段即初始意图）。
pub fn builtin_templates() -> Vec<TaskTemplate> {
    let mk = |name: &str, category: &str, desc: &str, goal: &str, steps: &[&str]| TaskTemplate {
        template_name: name.into(),
        category: category.into(),
        description: desc.into(),
        goal_template: goal.into(),
        target_template: "http://127.0.0.1:8080".into(),
        mode: "mock".into(),
        babel_tier: "BT-L2".into(),
        playbook: steps.iter().map(|s| s.to_string()).collect(),
        builtin: true,
        ..Default::default()
    };
    vec![
        mk(
            "Web 全流程渗透",
            "Web 渗透",
            "资产发现 → 未授权面 → 业务链路 → 验证留证 → 报告",
            "对授权 Web 目标完成全流程渗透测试并输出可复现证据与中文报告",
            &[
                "资产发现与暴露面梳理",
                "未授权访问与接口探测",
                "业务链路越权/注入验证",
                "证据登记与定级",
                "生成中文报告",
            ],
        ),
        mk(
            "内网域渗透",
            "内网渗透",
            "立足点稳定化 → 提权 → 凭据 → 横向 → 域专项 → 数据证明",
            "在已授权内网环境中完成域渗透评估并留存证据",
            &[
                "立足点信息收集",
                "本机提权面排查",
                "凭据与配置发现",
                "横向移动路径验证",
                "域控与专项验证",
                "数据影响证明",
            ],
        ),
        mk(
            "APP 逆向 + API 渗透",
            "移动端",
            "静态提取 → 动态补全 → API 越权/注入 → 客户端漏洞 → 报告",
            "对授权 APK 及后端 API 完成逆向分析与接口安全测试",
            &[
                "APK 静态信息与接口提取",
                "动态补全与抓包分析",
                "API 越权/注入验证",
                "客户端安全缺陷验证",
                "生成中文报告",
            ],
        ),
        mk(
            "纯侦察·资产盘点",
            "资产测绘",
            "归属核实 → 资产发现 → 暴露面标注 → 入库（不利用）",
            "仅做授权范围内的资产盘点与暴露面标注，不做漏洞利用",
            &[
                "范围核实与归属确认",
                "资产发现与指纹识别",
                "暴露面标注与入库",
                "输出资产盘点报告",
            ],
        ),
        mk(
            "微信小程序渗透",
            "小程序",
            "安全解包 → 接口/密钥/云环境 → A/B 越权 → 云开发/支付/开放能力 → 报告",
            "对授权微信小程序完成解包、接口与云环境安全评估",
            &[
                "wxapkg 安全解包与代码审计",
                "接口、密钥与云环境识别",
                "A/B 越权与业务逻辑验证",
                "云开发/支付/开放能力验证",
                "生成中文报告",
            ],
        ),
    ]
}

/// 内置技能包（按意图场景路由，遵循 agentskills.io 的“目录索引 + 按需加载”理念的精简版）。
pub fn builtin_skills() -> Vec<Skill> {
    let mk = |name: &str, category: &str, desc: &str, content: &str| Skill {
        name: name.into(),
        category: category.into(),
        description: desc.into(),
        content: content.into(),
        enabled: true,
        ..Default::default()
    };
    vec![
        mk(
            "vuln-hunting",
            "综合方法论",
            "未知面挖掘：从攻击面到可验证漏洞的系统化方法",
            "1. 先画攻击面：域名/端口/接口/参数/角色/数据对象；\n2. 优先未授权面与越权面（IDOR、未授权接口、默认口令）；\n3. 每条假设必须构造可复现请求与影响证明；\n4. 证据分级：L1 有响应、L2 影响逻辑、L3 真实影响、L4 关键影响；\n5. critical/high 必须达到 L3。",
        ),
        mk(
            "web-attack-methods",
            "Web 与 API",
            "Web 漏洞验证方法论：越权、注入、上传、SSRF、XSS",
            "越权：切换 userId/orderId 等资源标识，验证返回是否属于他人；\n注入：布尔/时间盲注对比，禁止破坏性写操作；\n上传：后缀/内容类型/MIME 绕过与回显验证；\nSSRF：内网地址探测与回连验证；\nXSS：存储型优先，记录触发路径与影响面。",
        ),
        mk(
            "api-security-testing",
            "Web 与 API",
            "API 安全测试：认证、授权、对象级权限、批量赋值、速率限制",
            "1. 枚举接口契约（OpenAPI/JS/抓包）；\n2. 认证绕过：JWT 算法、过期校验、默认密钥；\n3. 对象级权限：替换资源 ID 验证水平越权；\n4. 功能级权限：低权限账号调用管理接口；\n5. 批量赋值与敏感字段回显。",
        ),
        mk(
            "api-recon",
            "Web 与 API",
            "接口侦察：从 JS/sourcemap/契约文件还原隐藏接口",
            "1. 收集 JS 与 sourcemap；\n2. 提取路径、参数、鉴权头与错误码；\n3. 对照网关路由与前端路由去重；\n4. 输出接口清单（方法/路径/参数/鉴权/状态）。",
        ),
        mk(
            "source-code-hunting",
            "代码与组件",
            "源码审计：从危险汇聚点回溯输入源",
            "1. 定位危险汇聚点：命令执行、SQL 拼接、反序列化、文件读写、模板渲染；\n2. 回溯输入源与鉴权中间件；\n3. 构造最小可复现输入；\n4. 记录文件/行号/调用链。",
        ),
        mk(
            "redteam-ops",
            "红队与后渗透",
            "六阶段红队作业法：侦察→初始访问→立足→提权→横向→目标证明",
            "阶段 1 侦察：资产与身份面；阶段 2 初始访问：边界入口；阶段 3 立足：稳定回连与权限；阶段 4 提权：本机配置与内核；阶段 5 横向：凭据复用与信任关系；阶段 6 目标证明：仅取可验证的最小数据样本。",
        ),
        mk(
            "mini-program",
            "移动端与硬件",
            "微信小程序渗透：wxapkg 解包、接口/密钥提取、A/B 越权",
            "1. 获取 wxapkg 并安全解包；\n2. 搜索 appid/secret/接口域名/云环境 ID；\n3. 对比 A/B 账号的接口响应定位越权；\n4. 云开发与支付回调安全验证。",
        ),
        mk(
            "cloud-attack-methods",
            "云与身份",
            "云与 K8s 攻击面：元数据、对象存储、IAM、容器逃逸面",
            "1. 云元数据服务（169.254.169.254）可达性；\n2. 对象存储桶权限与列举；\n3. IAM 最小权限与角色链；\n4. K8s：匿名 API、ServiceAccount、特权容器。",
        ),
        mk(
            "active-directory-attack",
            "云与身份",
            "AD 域渗透：枚举、Kerberos、ACL、委派",
            "1. 域信息枚举与用户/主机发现；\n2. Kerberoast/AS-REP roasting；\n3. ACL 与委派路径分析；\n4. 凭据复用与横向验证（仅授权范围）。",
        ),
        mk(
            "pentest-verification",
            "综合方法论",
            "证据与危害验证：L1–L4 证据阶梯与上报门槛",
            "L1 接口有响应；L2 输入影响后端逻辑；L3 真实影响达成（数据外带/越权读取/命令回显/登录绕过）；L4 关键影响。被挡住时先判断是安全机制还是外部运维约束；观察 ≠ 推断，证据只写亲眼看到的请求/响应原文。",
        ),
        mk(
            "pentest-output-standards",
            "综合方法论",
            "报告规范：目标达成、漏洞详情、证据、修复建议",
            "报告必须包含：测试概述、目标达成情况、漏洞统计、漏洞详情（严重等级/证据等级/CVSS/CWE/影响证明/证据/修复建议）、修复路线图、未验证范围与声明。",
        ),
        mk(
            "threat-modeling",
            "综合方法论",
            "威胁建模：资产-入口-信任边界-威胁清单",
            "1. 列出资产与数据敏感级；\n2. 标注入侵入口与信任边界；\n3. 按 STRIDE 列出威胁假设；\n4. 映射为可验证的测试意图。",
        ),
        mk(
            "attack-surface-recon",
            "综合方法论",
            "攻击面侦察：子域/端口/指纹/接口/凭据泄露的系统化清点",
            "1. 根域与子域枚举（被动+主动）；2. 端口与服务指纹；3. Web 技术栈与组件版本；4. JS/API/文档泄露；5. 每项资产入库并标注来源与置信度。",
        ),
        mk(
            "src-acceptance",
            "综合方法论",
            "SRC 验收标准：影响证明、最小验证、合规边界",
            "1. 明确影响面（数据/权限/资金/可用性）；2. 最小化验证不批量拉数据；3. 证据含请求响应原文与时间；4. 复现步骤与修复建议；5. 不触碰非授权资产。",
        ),
        mk(
            "component-vuln-intel",
            "代码与组件",
            "组件漏洞情报：版本区间、CVE/KEV/PoC 与资产指纹联动",
            "1. 提取组件与版本（响应头/JS/报错/包文件）；2. 用 search_vulns 判定版本区间；3. 优先 KEV/公开 PoC；4. 构造只读影响证明；5. 登记资产与漏洞。",
        ),
        mk(
            "smart-contract-audit",
            "代码与组件",
            "智能合约审计：重入、权限、预言机、签名与升级代理",
            "1. 梳理合约入口与权限模型；2. 检查重入/整数/预言机/签名重放；3. 代理升级与初始化保护；4. 只读链上验证影响；5. 记录交易/调用证据。",
        ),
        mk(
            "cloud-k8s-hunting",
            "云与身份",
            "K8s 与容器：API 匿名访问、ServiceAccount、特权容器与逃逸面",
            "1. 6443/10250 等控制面暴露；2. 匿名 API 与 RBAC；3. ServiceAccount token 与挂载；4. 特权容器/hostPath/hostNetwork；5. 只读验证不破坏集群。",
        ),
        mk(
            "ai-llm-app-attack",
            "AI 应用",
            "AI/LLM 应用：提示注入、系统提示泄露、RAG 投毒、工具滥用",
            "1. 系统提示与知识边界探测；2. 直接/间接提示注入（含工具输出注入）；3. 工具调用越权与 SSRF；4. RAG 数据越权；5. 用平台 OAST/回连留证。",
        ),
        mk(
            "apk-reverse",
            "移动端与硬件",
            "APK 逆向：jadx/apktool 静态提取 → 接口/签名/密钥 → 后端 API 测试",
            "1. 计算 APK SHA-256 留存证据；2. jadx/apktool 反编译；3. 提取接口域名、签名算法、硬编码密钥；4. 有设备再做 Frida Hook；5. 回到后端 API 验证越权/注入。",
        ),
        mk(
            "binary-mobile-reversing",
            "移动端与硬件",
            "二进制/移动端逆向：静态分析、协议还原与最小动态验证",
            "1. 文件类型与保护信息；2. strings/readelf/反编译定位协议与校验；3. 识别加密与签名；4. 明确静态为主或动态验证；5. 记录样本哈希与调用链证据。",
        ),
        mk(
            "wireless-hardware-attack",
            "移动端与硬件",
            "无线与硬件：WiFi/BLE、固件提取、硬件接口与物理边界",
            "1. 无线侦察（信道/SSID/客户端）；2. 固件提取与文件系统分析；3. UART/JTAG/SPI 接口识别；4. 默认口令与调试接口；5. 仅在授权物理边界内验证。",
        ),
        mk(
            "blackgray-hunting",
            "黑灰产与业务",
            "黑灰产与境外盘口：引流链路、支付通道与资产测绘",
            "1. 线索归集（域名/群组/落地页）；2. 同一团伙资产聚类；3. 支付与结算通道分析；4. 只做只读观察与证据留存；5. 输出风险清单与处置建议。",
        ),
        mk(
            "business-fraud-testing",
            "黑灰产与业务",
            "业务欺诈：优惠券/积分/风控绕过与批量套利面",
            "1. 梳理营销与权益规则；2. 并发/重放/多账号绕过；3. 设备指纹与风控触发条件；4. 最小化验证不真实套利；5. 记录请求与业务影响。",
        ),
        mk(
            "payment-security",
            "黑灰产与业务",
            "支付安全：算价、回调验签、退款幂等与订单状态机",
            "1. 客户端算价 vs 服务端算价；2. 回调签名与重放；3. 退款累计与并发幂等；4. 订单状态机越权；5. 仅测试商户/沙箱/最小金额。",
        ),
        mk(
            "cn-oa-hunting",
            "国产化组件",
            "国产 OA：泛微/致远/蓝凌/通达等指纹与常见未授权面",
            "1. 指纹识别与版本；2. 未授权接口与默认口令；3. 文件上传/读取与 SQL 注入面；4. 已知 CVE 版本区间匹配；5. 只读验证并留存证据。",
        ),
        mk(
            "java-middleware-hunting",
            "国产化组件",
            "Java 中间件：Actuator、Spring、Dubbo、Fastjson、Log4j、Tomcat",
            "1. 识别框架与版本；2. Actuator/Heapdump/Env 暴露；3. 反序列化与 JNDI 面；4. 路径穿越与管理后台；5. 只读验证与回连取证。",
        ),
        mk(
            "redteam-opsec",
            "红队与后渗透",
            "红队 OPSEC：流量节奏、工具指纹、日志痕迹与最小暴露",
            "1. 控制请求速率与噪声；2. 工具 UA/证书/默认配置指纹；3. 避免破坏性动作；4. 凭据与回连信息脱敏存储；5. 全流程留痕可复盘。",
        ),
        mk(
            "network-service-enumeration",
            "红队与后渗透",
            "网络服务枚举：端口-协议-版本-弱口令-配置面",
            "1. 存活与端口扫描；2. 协议识别与 banner；3. 匿名/默认口令；4. 常见配置错误；5. 形成服务资产清单并入库。",
        ),
        mk(
            "src-hunting",
            "SRC 知识库",
            "SRC 漏洞挖掘：高频漏洞模型与验收流程索引",
            "按需检索：未授权访问、IDOR、注入、上传、SSRF、逻辑缺陷、支付、信息泄露；每条结论必须有可复现请求响应与影响说明。",
        ),
        mk(
            "playwright-cli",
            "工具桥接",
            "浏览器自动化：登录态复用、DOM/JS 提取与动态渲染页面分析",
            "1. 使用无头浏览器加载 SPA；2. 提取接口与本地存储；3. 复用登录态做 A/B 对照；4. 截图留证；5. 遵守范围与速率约束。",
        ),
        mk(
            "scopesentry",
            "工具桥接",
            "外部资产平台同步：按项目/任务拉取子域、服务与 App 入库",
            "1. 配置 ScopeSentry 数据源；2. 按项目/任务拉取资产；3. 去重并标注来源；4. 写入资产图并保留原始数据；5. 与任务范围交叉校验。",
        ),
        mk(
            "zero-day-research",
            "工具桥接",
            "0day 研究：补丁对比、模糊测试与最小复现",
            "1. 定位版本与补丁差异；2. 污点分析/危险汇聚点；3. 构造最小触发输入；4. 验证影响边界；5. 完整记录复现步骤与环境。",
        ),
        mk(
            "rea-binary-reversing",
            "逆向与验证",
            "二进制逆向：入口、校验、协议与密钥提取",
            "1. 文件格式与保护；2. 入口与关键函数；3. 网络协议与加密算法；4. 动态调试验证；5. 输出可复现分析结论。",
        ),
        mk(
            "rea-app-behavior-analysis",
            "逆向与验证",
            "应用行为分析：页面流转、请求时序与状态依赖",
            "1. 记录关键页面与操作；2. 关联请求时序；3. 识别状态机与前置条件；4. 构造最小可复现路径；5. 沉淀为测试用例。",
        ),
        mk(
            "rea-vuln-verification",
            "逆向与验证",
            "漏洞验证复现：从线索到最小影响证明",
            "1. 明确验证假设；2. 构造最小请求/输入；3. 对照 baseline 与 proof；4. 固定证据（请求响应/截图/哈希）；5. 达不到门槛时如实降级。",
        ),
    ]
}

/// 内置漏洞情报样例（NVD/KEV 风格；离线可用，可通过 `/business/vulnintel/sync` 导入/覆盖）。
pub fn builtin_intel() -> Vec<VulnIntel> {
    let mk = |cve: &str,
              title: &str,
              sev: &str,
              source: &str,
              published: &str,
              summary: &str,
              poc: bool| VulnIntel {
        cve: cve.into(),
        title: title.into(),
        severity: sev.into(),
        source: source.into(),
        published: published.into(),
        summary: summary.into(),
        poc_available: poc,
        ..Default::default()
    };
    vec![
        mk(
            "CVE-2021-44228",
            "Apache Log4j2 JNDI 远程代码执行（Log4Shell）",
            "critical",
            "NVD/KEV",
            "2021-12-10",
            "Log4j2 在处理日志消息时未限制 JNDI 查找，可通过 ${jndi:ldap://...} 触发远程类加载导致 RCE。",
            true,
        ),
        mk(
            "CVE-2022-22965",
            "Spring Framework 数据绑定远程代码执行（Spring4Shell）",
            "critical",
            "NVD/KEV",
            "2022-03-31",
            "在 JDK9+ 且以 WAR 部署于 Tomcat 的 Spring MVC 应用中，可通过数据绑定修改 class.module.classLoader 属性写入 webshell。",
            true,
        ),
        mk(
            "CVE-2017-5638",
            "Apache Struts2 Jakarta Multipart 解析器 OGNL 注入",
            "critical",
            "NVD/KEV",
            "2017-03-06",
            "Content-Type 头中的 OGNL 表达式被解析执行，可导致远程命令执行。",
            true,
        ),
        mk(
            "CVE-2016-4437",
            "Apache Shiro rememberMe 反序列化（Shiro-550）",
            "critical",
            "NVD/KEV",
            "2016-06-07",
            "Shiro 默认 AES 密钥硬编码，攻击者可构造恶意 rememberMe Cookie 触发反序列化 RCE。",
            true,
        ),
        mk(
            "CVE-2022-26134",
            "Atlassian Confluence OGNL 注入",
            "critical",
            "NVD/KEV",
            "2022-06-02",
            "未认证用户可通过 URI 中的 OGNL 表达式在 Confluence 中执行任意代码。",
            true,
        ),
        mk(
            "CVE-2023-34362",
            "MOVEit Transfer SQL 注入",
            "critical",
            "NVD/KEV",
            "2023-06-02",
            "MOVEit Transfer Web 应用存在 SQL 注入，可被利用写入 webshell 并窃取数据。",
            true,
        ),
        mk(
            "CVE-2023-4966",
            "Citrix NetScaler 会话令牌泄露（Citrix Bleed）",
            "high",
            "NVD/KEV",
            "2023-10-10",
            "NetScaler ADC/Gateway 在处理特定请求时泄露内存中的会话令牌，可绕过认证。",
            true,
        ),
        mk(
            "CVE-2024-3400",
            "PAN-OS GlobalProtect 命令注入",
            "critical",
            "NVD/KEV",
            "2024-04-12",
            "GlobalProtect 特性存在命令注入，未认证攻击者可执行任意命令。",
            true,
        ),
        mk(
            "CVE-2024-23897",
            "Jenkins CLI 任意文件读取",
            "high",
            "NVD/KEV",
            "2024-01-24",
            "Jenkins CLI 参数解析存在任意文件读取，可读取凭据与密钥。",
            true,
        ),
        mk(
            "CVE-2023-44487",
            "HTTP/2 Rapid Reset 拒绝服务",
            "high",
            "NVD/KEV",
            "2023-10-10",
            "通过快速创建并重置 HTTP/2 流导致服务端资源耗尽。",
            true,
        ),
        mk(
            "CVE-2023-22515",
            "Atlassian Confluence 权限提升",
            "critical",
            "NVD/KEV",
            "2023-10-04",
            "Confluence Data Center/Server 存在权限提升，可创建未授权管理员账号。",
            true,
        ),
        mk(
            "CVE-2022-1388",
            "F5 BIG-IP iControl REST 认证绕过",
            "critical",
            "NVD/KEV",
            "2022-05-04",
            "iControl REST 接口存在认证绕过，可执行任意系统命令。",
            true,
        ),
    ]
}

/// 内置知识包（151 条真实安全知识，分层：证据/弱点/通用/基础设施）。
/// 数据来自原版知识库导出，随二进制内嵌（`assets/knowledge_pack.json`）。
pub fn builtin_knowledge() -> Vec<serde_json::Value> {
    const RAW: &str = include_str!("../assets/knowledge_pack.json");
    serde_json::from_str::<Vec<serde_json::Value>>(RAW).unwrap_or_default()
}
