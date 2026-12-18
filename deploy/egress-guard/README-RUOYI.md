# ruoyi 出站白名单 egress-guard（可选部署模板）

本目录移植自 Pojun `egress-guard`：基于 DNS 驱动的出站白名单（dnsmasq + ipset + iptables DOCKER-USER），
在 Linux + Docker 环境下为 ruoyi 容器提供网络层出站白名单（防敏感信息外传 / 防工具外联失控）。

- ruoyi 应用层已有代理池 fail-closed 与出口回执（`/business/egress/status`），本组件是**可选的网络层硬闸**；
- 默认 `EGRESS_MODE=monitor`（只记录不拦截），校准后改为 `enforce`；
- 仅 Linux + Docker 生效；Windows / macOS Docker Desktop 不支持 host 网络 + NET_ADMIN 管理宿主机防火墙。

## 用法

```bash
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml up -d --build
```

- 受保护网络 `ruoyi-guard`（172.31.250.0/24），`ruoyi` 容器 DNS 指向 `172.31.250.1`；
- `lists/base-domains.txt` 维护常用工具站与平台依赖（LLM、更新源、情报源、通知渠道等）；
- `lists/scope-domains.txt` / `scope-cidrs.txt` 可由任务范围（`biz_scope`）同步生成；
- 重载白名单：`docker compose restart egress-guard` 或发送 SIGUSR1。
