# KazeBox Northflank Public Node

专为 **Northflank** 容器平台优化的 KazeBox 公共离线下载节点镜像，自动发布于 GitHub Container Registry (`ghcr.io`)。

## 镜像地址

```text
ghcr.io/obace/kazebox-northflank-node:latest
```

支持 `linux/amd64` 与 `linux/arm64` 双架构。

## 特性

- 内置 `Node.js 22` + `aria2c` + `tini`（优雅信号转发、防僵尸进程）。
- 内置轻量级 HTTP 健康探针（默认监听 `0.0.0.0:8080`，提供 `/healthz` 与 `/readyz`），可直接配合 Northflank Service 端口与健康检查使用，也可作为无端口后台 Worker 运行。
- 启动时自动清理容器重启残留的临时缓存目录 `/data/tmp`。
- 启动时自动从 `API_URL/agent.mjs` 同步最新 Agent 代码（不可达时自动回落至镜像内置版本，可通过 `AUTO_UPDATE_AGENT=0` 关闭）。
- 默认禁用节点本地盘模式（`DRIVE_ENABLED=0`），适合作为公共离线队列下载节点运行。

## Northflank 部署步骤

1. 在 KazeBox 管理后台 **「管理中心 → 公共下载机 → + 添加公共机」** 中选择 **Northflank 容器部署**，生成专属 `NODE_ID` 与 `NODE_TOKEN`。
2. 在 Northflank 创建 **Service → Combined / Deployment（External Image）**：
   - **External Image**: `ghcr.io/obace/kazebox-northflank-node:latest`
   - **Port（可选，若启用端口与健康检查）**: `8080` (`HTTP`)，Health Check Path 填 `/healthz`
   - **Environment Variables**：
     - `API_URL`: 你的 KazeBox 主站地址（例如 `https://ppttt.eu.org`）
     - `NODE_ID`: 管理后台生成的节点 ID
     - `NODE_TOKEN`: 管理后台生成的节点密钥
     - `WORK_DIR`: `/data`（可选，默认 `/data`）
     - `PORT`: `8080`（可选，默认 `8080`）
3. 部署启动后，节点会自动通过 WebSocket 上线并出现在后台公共下载机探针面板中。
