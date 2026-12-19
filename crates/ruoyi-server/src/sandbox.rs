//! Docker/Kali 沙箱执行底座：Agent 的 bash 命令在独立容器内执行，与管理面/宿主机隔离。
//!
//! 设计：
//! - 每个任务一个持久容器 `ruoyi-sbx-{taskId}`，工作目录挂载为 `/workspace`，容器内可保留
//!   下载的工具、临时文件与后台进程（`sleep infinity` 常驻）；
//! - 网络使用独立 `sandbox-net`（默认 `ruoyi-sandbox-net`），不加入管理面网络；
//! - 容器能力只保留 `NET_RAW`/`NET_ADMIN`（nmap SYN 扫描等需要），不挂载 docker socket；
//! - 未启用沙箱或未安装 docker 时给出明确错误，不静默回退到宿主机执行。

use crate::state::AppState;
use ruoyi_harness::Receipt;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

pub const WORKDIR_IN_CONTAINER: &str = "/workspace";

pub fn container_name(task_id: i64) -> String {
    format!("ruoyi-sbx-{task_id}")
}

/// 构造 `docker run` 参数（纯函数，便于单测）。
pub fn docker_run_args(
    image: &str,
    network: &str,
    extra_args: &str,
    name: &str,
    host_workdir: &Path,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        network.into(),
        "--cap-add".into(),
        "NET_RAW".into(),
        "--cap-add".into(),
        "NET_ADMIN".into(),
        "-v".into(),
        format!("{}:{WORKDIR_IN_CONTAINER}", host_workdir.display()),
        "-w".into(),
        WORKDIR_IN_CONTAINER.into(),
        "-e".into(),
        "HOME=/root".into(),
    ];
    for a in extra_args.split_whitespace() {
        args.push(a.to_string());
    }
    args.push(image.into());
    args.push("sleep".into());
    args.push("infinity".into());
    args
}

/// 构造 `docker exec` 参数（纯函数，便于单测）。
pub fn docker_exec_args(name: &str, command: &str) -> Vec<String> {
    vec![
        "exec".into(),
        "-i".into(),
        name.into(),
        "bash".into(),
        "-lc".into(),
        command.into(),
    ]
}

async fn inspect_running(name: &str) -> bool {
    let out = tokio::process::Command::new("docker")
        .args(["inspect", "-f", "{{.State.Running}}", name])
        .stdin(Stdio::null())
        .output()
        .await;
    match out {
        Ok(o) => o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true",
        Err(_) => false,
    }
}

async fn remove_container(name: &str) {
    let _ = tokio::process::Command::new("docker")
        .args(["rm", "-f", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// 确保隔离网络存在（不存在时自动创建，便于单机/CI 直接启用沙箱）。
async fn ensure_network(network: &str) -> Result<(), String> {
    let inspect = tokio::process::Command::new("docker")
        .args(["network", "inspect", network])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if matches!(inspect, Ok(s) if s.success()) {
        return Ok(());
    }
    let out = tokio::process::Command::new("docker")
        .args(["network", "create", network])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("[sandbox] 无法调用 docker 创建隔离网络：{e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.contains("already exists") {
            return Err(format!("[sandbox] 创建隔离网络 {network} 失败：{err}"));
        }
    }
    Ok(())
}

fn host_data_dir(state: &AppState) -> std::path::PathBuf {
    // ruoyi 自身在容器内运行时，docker daemon 看到的是宿主机路径，需用 RUOYI_SANDBOX_HOST_DATA_DIR 映射
    if state.config.sandbox_host_data_dir.trim().is_empty() {
        state.config.data_dir.clone()
    } else {
        std::path::PathBuf::from(state.config.sandbox_host_data_dir.trim())
    }
}

async fn ensure_inner(
    image: &str,
    network: &str,
    extra_args: &str,
    host_data: &Path,
    task_id: i64,
) -> Result<String, String> {
    let name = container_name(task_id);
    if inspect_running(&name).await {
        return Ok(name);
    }
    ensure_network(network).await?;
    let workdir = host_data.join("tasks").join(task_id.to_string());
    if let Err(e) = std::fs::create_dir_all(&workdir) {
        return Err(format!("[sandbox] 创建任务工作目录失败：{e}"));
    }
    // 残留容器（已退出/配置变更）先清理
    remove_container(&name).await;
    let args = docker_run_args(image, network, extra_args, &name, &workdir);
    let out = tokio::process::Command::new("docker")
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| {
            format!(
                "[sandbox] 无法启动 docker（请确认已安装 Docker 且当前用户可访问 docker socket）：{e}"
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "[sandbox] 创建沙箱容器失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(name)
}

/// 确保任务沙箱容器存在且运行中；首次调用时创建（工作目录挂载进容器）。
pub async fn ensure(state: &AppState, task_id: i64) -> Result<String, String> {
    let host_data = host_data_dir(state);
    ensure_inner(
        &state.config.sandbox_image,
        &state.config.sandbox_network,
        &state.config.sandbox_extra_args,
        &host_data,
        task_id,
    )
    .await
}

async fn exec_inner(
    image: &str,
    network: &str,
    extra_args: &str,
    host_data: &Path,
    task_id: i64,
    call_id: &str,
    command: &str,
    timeout_s: u64,
) -> Receipt {
    let started = Instant::now();
    let args_json = json!({ "command": command, "sandbox": container_name(task_id) });
    let name = match ensure_inner(image, network, extra_args, host_data, task_id).await {
        Ok(n) => n,
        Err(msg) => {
            return Receipt::new(
                call_id,
                "bash",
                &args_json,
                127,
                "",
                &msg,
                started.elapsed().as_millis() as u64,
            );
        }
    };
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(docker_exec_args(&name, command));
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let timeout = Duration::from_secs(timeout_s.clamp(1, 3600));
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => {
            let code = out.status.code().unwrap_or(137);
            Receipt::new(
                call_id,
                "bash",
                &args_json,
                code,
                String::from_utf8_lossy(&out.stdout).trim_end(),
                String::from_utf8_lossy(&out.stderr).trim_end(),
                started.elapsed().as_millis() as u64,
            )
        }
        Ok(Err(e)) => Receipt::new(
            call_id,
            "bash",
            &args_json,
            127,
            "",
            &format!("[sandbox] docker exec 失败：{e}"),
            started.elapsed().as_millis() as u64,
        ),
        Err(_) => Receipt::new(
            call_id,
            "bash",
            &args_json,
            124,
            "",
            &format!("[sandbox] timeout after {timeout_s}s"),
            started.elapsed().as_millis() as u64,
        ),
    }
}

/// 在任务沙箱内执行 bash 命令；超时杀进程。返回与宿主机执行器一致的 Receipt。
pub async fn exec(
    state: &AppState,
    task_id: i64,
    call_id: &str,
    command: &str,
    timeout_s: u64,
) -> Receipt {
    let host_data = host_data_dir(state);
    exec_inner(
        &state.config.sandbox_image,
        &state.config.sandbox_network,
        &state.config.sandbox_extra_args,
        &host_data,
        task_id,
        call_id,
        command,
        timeout_s,
    )
    .await
}

/// 供 Harness 使用的沙箱执行器（实现 `ToolExecutor`，仅暴露 bash）。
pub struct SandboxToolExecutor {
    pub state: AppState,
    pub task_id: i64,
}

#[async_trait::async_trait]
impl ruoyi_harness::ToolExecutor for SandboxToolExecutor {
    async fn execute(&self, call_id: &str, tool: &str, arguments: &Value) -> Receipt {
        if tool != "bash" {
            return Receipt::new(
                call_id,
                tool,
                &arguments.clone(),
                127,
                "",
                &format!("unsupported tool '{tool}': sandbox exposes only bash"),
                0,
            );
        }
        let command = arguments
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let timeout_s = arguments
            .get("timeout_s")
            .and_then(|v| v.as_u64())
            .unwrap_or(30);
        exec(&self.state, self.task_id, call_id, command, timeout_s).await
    }
}

/// 任务结束时销毁沙箱容器（失败忽略）。
pub async fn cleanup(state: &AppState, task_id: i64) {
    if !state.config.sandbox_enabled {
        return;
    }
    remove_container(&container_name(task_id)).await;
}

/// 沙箱运行态（供接口/前端展示）。
pub async fn status(state: &AppState) -> Value {
    let docker_ok = tokio::process::Command::new("docker")
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);
    let mut containers: Vec<String> = Vec::new();
    if docker_ok {
        if let Ok(out) = tokio::process::Command::new("docker")
            .args([
                "ps",
                "--filter",
                "name=ruoyi-sbx-",
                "--format",
                "{{.Names}}",
            ])
            .stdin(Stdio::null())
            .output()
            .await
        {
            containers = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .take(50)
                .collect();
        }
    }
    json!({
        "enabled": state.config.sandbox_enabled,
        "dockerAvailable": docker_ok,
        "image": state.config.sandbox_image,
        "network": state.config.sandbox_network,
        "workdir": WORKDIR_IN_CONTAINER,
        "containers": containers,
        "runningCount": containers.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_args_include_isolation_and_mount() {
        let args = docker_run_args(
            "ruoyi-sandbox:kali",
            "ruoyi-sandbox-net",
            "--memory 2g",
            "ruoyi-sbx-7",
            Path::new("/data/tasks/7"),
        );
        assert_eq!(args[0], "run");
        assert!(args.contains(&"ruoyi-sbx-7".to_string()));
        assert!(args.contains(&"ruoyi-sandbox-net".to_string()));
        assert!(args.contains(&"/data/tasks/7:/workspace".to_string()));
        assert!(args.contains(&"--memory".to_string()));
        assert!(args.contains(&"NET_RAW".to_string()));
        assert_eq!(args[args.len() - 3], "ruoyi-sandbox:kali");
        assert_eq!(
            &args[args.len() - 2..],
            &["sleep".to_string(), "infinity".to_string()]
        );
    }

    #[test]
    fn exec_args_pass_command_as_single_argv() {
        let args = docker_exec_args("ruoyi-sbx-7", "nmap -Pn 127.0.0.1; echo hi");
        assert_eq!(args[..4], ["exec", "-i", "ruoyi-sbx-7", "bash"]);
        assert_eq!(args[4], "-lc");
        assert_eq!(args[5], "nmap -Pn 127.0.0.1; echo hi");
        assert_eq!(args.len(), 6);
    }

    /// 真实 Docker 冒烟测试：默认 ignored，CI 中设置 RUOYI_TEST_DOCKER=1 运行
    /// （见 .github/workflows/sandbox-smoke.yml；默认使用轻量 debian:bookworm-slim 镜像）。
    #[tokio::test]
    #[ignore = "需要 Docker：CI 通过 RUOYI_TEST_DOCKER=1 运行"]
    async fn docker_sandbox_roundtrip() {
        if std::env::var("RUOYI_TEST_DOCKER").ok().as_deref() != Some("1") {
            eprintln!("skip docker_sandbox_roundtrip: RUOYI_TEST_DOCKER != 1");
            return;
        }
        let image = std::env::var("RUOYI_TEST_SANDBOX_IMAGE")
            .unwrap_or_else(|_| "debian:bookworm-slim".to_string());
        let network = format!("ruoyi-sbx-ci-{}", std::process::id());
        let host_dir =
            std::env::temp_dir().join(format!("ruoyi-sbx-ci-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&host_dir).unwrap();
        let task_id = 900_000 + (std::process::id() as i64 % 1000);
        let name = container_name(task_id);
        let cleanup_all = || async {
            remove_container(&name).await;
            let _ = tokio::process::Command::new("docker")
                .args(["network", "rm", &network])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            let _ = std::fs::remove_dir_all(&host_dir);
        };

        // 1) 容器创建 + 隔离网络 + 工作目录挂载 + 命令执行
        let r1 = exec_inner(
            &image,
            &network,
            "",
            &host_dir,
            task_id,
            "ci-1",
            "echo sandbox-ok && pwd",
            30,
        )
        .await;
        assert_eq!(r1.return_code, 0, "exec stderr: {}", r1.stderr);
        assert!(r1.stdout.contains("sandbox-ok"), "stdout: {}", r1.stdout);
        assert!(
            r1.stdout.contains(WORKDIR_IN_CONTAINER),
            "stdout: {}",
            r1.stdout
        );

        // 2) 容器内写入 /workspace 文件，宿主机挂载目录可见（持久化与证据回传）
        let r2 = exec_inner(
            &image,
            &network,
            "",
            &host_dir,
            task_id,
            "ci-2",
            "echo persisted > /workspace/persist.txt && cat /workspace/persist.txt",
            30,
        )
        .await;
        assert_eq!(r2.return_code, 0, "exec stderr: {}", r2.stderr);
        let host_file = host_dir
            .join("tasks")
            .join(task_id.to_string())
            .join("persist.txt");
        assert_eq!(
            std::fs::read_to_string(&host_file)
                .unwrap_or_default()
                .trim(),
            "persisted",
            "host mount file missing: {}",
            host_file.display()
        );

        // 3) 超时强杀（退出码 124）
        let r3 = exec_inner(
            &image, &network, "", &host_dir, task_id, "ci-3", "sleep 10", 1,
        )
        .await;
        assert_eq!(r3.return_code, 124, "timeout should return 124");

        // 4) 重复 ensure 复用同一容器（幂等）
        let again = ensure_inner(&image, &network, "", &host_dir, task_id)
            .await
            .expect("ensure idempotent");
        assert_eq!(again, name);

        cleanup_all().await;
    }
}
