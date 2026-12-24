# 全新机器部署指南（macOS / Apple Silicon）

> 目标：一台什么都没装过的新 Mac（Apple Silicon），从零把 Reprobe 全栈
> 部署起来并跑通一次弱口令复测。
> 本指南与 `docs/local-deploy-practice.md` 的关系：那本手册假设"本机已有
> 历史部署状态"（DB 里有 token、容器已建好）；本指南假设**一切都是新的**，
> 包含所有一次性初始化步骤。装完后日常练习只看那本手册。
>
> 标注 ⚠️ 的步骤是"本机已有、新机器必须自己造"的一次性步骤。

## 0. 前置清单

| 项 | 版本要求 | 说明 |
|---|---|---|
| Docker Desktop | 最新 | Apple Silicon 版；本指南的所有容器都是 arm64 |
| Go | 1.26.x | 编译 reprobe CLI 和 agent-compose CLI |
| Node.js | ≥ 24 | OctoBus 服务包 staging（tsc）与 daemon 运行 |
| protoc | 任意新版本 | ⚠️ OctoBus `service import` 硬依赖（缺它 deploy.sh 直接 exit 3） |
| buf | **精确 1.76.0**（锁定 SHA e911a56b…） | ⚠️ 验收 contract 检查锁定精确版本+SHA，brew 最新版不过 |
| gitleaks | **精确 8.24.2**（锁定 SHA c75ea6f5…） | ⚠️ 同上，验收 git-secrets 检查锁定 |
| 网络 | 能访问 Docker Hub 或镜像源、npm registry | 拉 python/node/alpine/ubuntu 基础镜像 + npm 装 daemon |

本机参考：docker hub 直连不通时用镜像前缀 `docker.1ms.run/`，npm 走
`HTTP_PROXY=http://host.docker.internal:7897`（Clash）。新机器按自己的
网络环境调整，下文镜像名里的 `docker.1ms.run/` 前缀都可替换。

## 0.5 安装锁定版本的验收工具（buf / gitleaks）

`verify-all.sh` 的 toolchain 检查锁定**精确版本 + 二进制 SHA**（brew 最新版不匹配），
按官方 Release 下载（无直连走代理）：

```bash
curl -sL -x http://127.0.0.1:7897 -o /tmp/buf   https://github.com/bufbuild/buf/releases/download/v1.76.0/buf-Darwin-arm64
curl -sL -x http://127.0.0.1:7897 -o /tmp/gitleaks.tar.gz   https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_darwin_arm64.tar.gz
chmod +x /tmp/buf && tar xzf /tmp/gitleaks.tar.gz -C /tmp gitleaks
shasum -a 256 /tmp/buf /tmp/gitleaks
#  buf      必须等于 e911a56bc976944429e4435e754a7bcd2431354e797be622eeed891611f2664c
#  gitleaks 必须等于 c75ea6f594e0a857efa1220fa08088b55e1465a32ab00cfc7aa2ec64cec031fe
install -m 755 /tmp/buf /tmp/gitleaks /opt/homebrew/bin/
buf --version && gitleaks version   # 1.76.0 / 8.24.2
```

验证：`bash scripts/verify-all.sh` → 预期 11/11 pass、exit=2（本地全绿、
云端验收门开放——这是文档定义的正确退出码）。

## 1. 获取代码

```bash
git clone <reprobe 仓库地址> && cd reprobe          # 仓库内是 Go module + lab + deploy/
# 本机的 worktree 路径是 .worktrees/reprobe-implementation，新机器直接 clone 即可
```

仓库里 **gitignored 的敏感文件不会跟着走**，新机器要自己生成（见第 5、7 步）。

## 2. 部署 agent-compose 平台

### 2a. ⚠️ 新建平台部署目录与 compose 文件

```bash
mkdir -p ~/agent-compose && cd ~/agent-compose
cat > docker-compose.yml <<'EOF'
services:
  agent-compose:
    image: ${AGENT_COMPOSE_IMAGE:-chaitin/agent-compose:latest}
    container_name: agent-compose
    restart: always
    environment:
      AGENT_COMPOSE_RUNTIME_BASE_URL: ${AGENT_COMPOSE_RUNTIME_BASE_URL:-http://agent-compose:7410}
      SANDBOX_INIT_SOCKET_DIR: ${SANDBOX_INIT_SOCKET_DIR:-/data/run/agent-compose}
      # ⚠️ 这行必须有：daemon 从自身环境读 DEFAULT_IMAGE，读不到会回退
      # debian:bookworm-slim 并尝试从 docker hub 拉取（国内直连必挂）
      DEFAULT_IMAGE: ${DEFAULT_IMAGE:-chaitin/agent-compose-guest:v2612.4.0}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc/localtime:/etc/localtime:ro
      - ${AGENT_COMPOSE_DATA_DIR:-./data}:/data
      - ./.env:/data/work/.env:ro
      # ⚠️ 项目源码只读挂载：调度器运行时在 daemon 容器内，需要 stat 项目
      # 源路径；不挂则每次 tick 报 "inspect project source path: no such file"
      - ${AGENT_COMPOSE_PROJECT_MOUNT:-<项目所在目录的绝对路径>}:<项目所在目录的绝对路径>:ro
    working_dir: /data/work
    ports:
      - 127.0.0.1:7410:7410

  # 只负责预拉 guest 镜像（3GB+，先拉好再部署项目）
  fetch-guest-image:
    image: ${DEFAULT_IMAGE:-chaitin/agent-compose-guest:latest}
    command: ["true"]
    restart: "no"

  agent-compose-ui:
    image: ${AGENT_COMPOSE_FRONTEND_IMAGE:-chaitin/agent-compose-ui:latest}
    container_name: agent-compose-ui
    profiles: [with-ui]
    restart: always
    depends_on: [agent-compose]
    env_file: [./.env]
    volumes:
      - ${AGENT_COMPOSE_UI_DATA_DIR:-./data/agent-compose-ui}:/data
      - ${AGENT_COMPOSE_DATA_DIR:-./data}/sandboxes:/data/sandboxes:ro
    environment:
      JUPYTER_PROXY_BASE: ${JUPYTER_PROXY_BASE:-/jupyter}
      NGINX_JUPYTER_PROXY_BASE: ${JUPYTER_PROXY_BASE:-/jupyter}
    ports:
      - "${AGENT_COMPOSE_HTTP_PORT:-80}:8000/tcp"
EOF
```

### 2b. ⚠️ 新建 .env（值全部自己生成）

```bash
cat > .env <<'EOF'
AGENT_COMPOSE_IMAGE=chaitin/agent-compose:v2612.4.0
DEFAULT_IMAGE=chaitin/agent-compose-guest:v2612.4.0
AGENT_COMPOSE_FRONTEND_IMAGE=chaitin/agent-compose-ui:v2612.1.0
AGENT_COMPOSE_DATA_DIR=./data
AGENT_COMPOSE_UI_DATA_DIR=./data/agent-compose-ui
AGENT_COMPOSE_HTTP_PORT=8080
AUTH_USERNAME=<自己定>
AUTH_PASSWORD=<自己定，长度足够>
AUTH_SECRET=<openssl rand -hex 32>   # 这就是 CLI 认证的 bearer token
EOF
```

### 2c. 启动平台（含 3GB guest 镜像预拉，耐心等）

```bash
docker compose up -d --wait                 # 纯终端模式（本项目不用 Web UI）
docker exec agent-compose env | grep DEFAULT_IMAGE   # 确认非空
# 需要管理台时再启 UI（可选）：docker compose --profile with-ui up -d
```

## 3. ⚠️ 构建宿主 agent-compose CLI

平台容器里有 CLI，但 `up` 需要**宿主侧文件路径**（workspace 挂载走宿主
docker.sock），所以必须编译一份宿主 CLI：

```bash
git clone https://github.com/chaitin/agent-compose ~/agent-compose-src
cd ~/agent-compose-src && go build -o /tmp/agent-compose-cli ./cmd/agent-compose
```

## 4. 部署 docker lab 测试环境

### 4a. ⚠️ 准备 MediaMTX 镜像（离线确定性构建）

lab 的 mediamtx 镜像不是直接拉的，是从锁定归档构建（防止上游漂移）：

```bash
# 1) 下载 mediamtx v1.22.1 linux_arm64 归档（GitHub releases 或镜像）
#    放到 <repo>/.reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz
# 2) 校验锁定哈希（rebuild 脚本内置，错一个字节都会拒绝构建）：
shasum -a 256 .reprobe/mediamtx_v1.22.1_linux_arm64.tar.gz
#    期望 8e87db9faa4f875a1edbae708cfc817ded30ea24a0a249a7f30ae46015d53bf7
# 3) 拉基础镜像并构建（构建时 --network=none，无网络依赖）：
docker pull arm64v8/ubuntu:22.04
bash deploy/lab/rebuild-mediamtx.sh
docker images | grep reprobe-lab   # 期望 reprobe-lab/mediamtx:1.22.1-pinned
```

> 注意：归档是 **arm64** 专用（sha256 锁定的是 linux_arm64 包）。x86 机器
> 需要 x86 归档并更新 rebuild 脚本里的 ARCHIVE_SHA256——这是刻意的不兼容，
> 别在 x86 上硬跑。

### 4b. 起 lab + 行为矩阵验证

```bash
docker compose -f deploy/lab/compose.yaml up -d --wait     # 5 个容器（内部网络，无宿主端口）
bash deploy/lab/verify-rtsp.sh                             # 期望 summary: pass=6 fail=0
```

## 5. 部署 OctoBus（全新数据，全链路初始化）

### 5a. ⚠️ 创建 bootstrap 容器（挂到 lab 内网）

> 这一形态（`sleep infinity` + exec 起 daemon）只用于**初始化安装**，
> 全部注册完成后必须换血为最终形态（§5e），否则宿主机重启后不
> 自愈（2026-12-24 两轮 reboot 实测：第一轮暴露此缺陷）。

```bash
mkdir -p /tmp/octobus-linux/package ~/.reprobe/octobus-linux-data
docker run -d --name reprobe-octobus \
  -p 127.0.0.1:9000:9000 \
  -v /tmp/octobus-linux/package:/opt/octobus \
  -v ~/.reprobe/octobus-linux-data:/data \
  -v <repo 绝对路径>:/work \
  docker.1ms.run/library/node:24-slim sleep infinity
# 挂进 lab 内网（必须先做第 4 步，网络才存在）：
docker network connect reprobe-lab_lab reprobe-octobus
# ⚠️ 容器内必须装 protoc：daemon 的 service import 在**服务端**编译
# descriptor（不是宿主侧！），node:slim 镜像里没有
docker exec -e HTTP_PROXY=http://host.docker.internal:7897 -e HTTPS_PROXY=http://host.docker.internal:7897 \
  reprobe-octobus sh -c 'apt-get update -qq && apt-get install -y -qq protobuf-compiler'
docker exec reprobe-octobus protoc --version   # 确认非空
# 容器内装 daemon（⚠️ macOS 每次重启可能清 /tmp，清了就重跑这两行）：
docker exec reprobe-octobus sh -c 'cd /opt/octobus && npm init -y && \
  npm install @chaitin-ai/octobus@0.11.0 @chaitin-ai/octobus-linux-arm64@0.11.0 --no-audit --no-fund'
```

### 5b. ⚠️ 首次启动 daemon（播种 admin token）

**全新数据目录的第一次启动必须带 bootstrap token**，否则 DB 里没有
admin token，deploy.sh 的管理命令全部无凭据：

```bash
docker exec -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN=<你的 admin token，如 lab-admin-token> -d reprobe-octobus \
  node /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
sleep 6
# ⚠️ 必须 0.0.0.0：Docker 端口转发走桥接 IP，绑 127.0.0.1 会让宿主机请求 EOF
```

### 5c. ⚠️ 生成 config.json / secret.json（gitignored，新机器没有）

```bash
cd <repo>/deploy/octobus
cp config.example.json config.json       # example 内容就是 lab 的真实 allowlist，直接用
cp secret.example.json secret.json       # example 是占位符，必须改：
#   camera-admin-001:   username=admin  password=admin123  (与 lab 的 MEDIAMTX_WEAK_* 一致)
#   camera-blackhole-001: username=admin password=admin123
#   fingerprint_hmac_key: openssl rand -hex 32            （绝不能留 PLACEHOLDER）
```

### 5d. 跑完整部署链路（六步幂等）

```bash
cd <repo>
export OCTOBUS_ADMIN_TOKEN=<5b 里播种的那个值>
export OCTOBUS_REPROBE_TOKEN=<你的 capset token，如 lab-capset-token>
bash deploy/octobus/deploy.sh
# 预期结尾：deploy.sh: OK — service=rtsp-evidence instance=rtsp-evidence capset=reprobe method=...
```

deploy.sh 在全新机器上的行为：detect daemon 已在跑（5b）→ staging（tsc
编译，protoc 现在可用）→ import（daemon 用 protoc 编译 descriptor 并钉
sha256）→ 建实例 → 建 capset（恰好 1 方法）→ 注入 capset token → verify。
**从此这台机器的 token 就是你自己定的值**，不是 lab-* 预设值。

### 5e. ⚠️ 换血：bootstrap 容器 → 重启自愈形态

5a–5d 完成后，service/instance/capset/token 都已落库（在挂载卷里），
bootstrap 容器的使命结束。换成最终形态：

```bash
# 1. 销毁 bootstrap 容器（数据全在 ~/.reprobe/octobus-linux-data 卷里，无损）
docker rm -f reprobe-octobus

# 2. create（不启动！）→ connect → start，顺序不能反：
#    先挂网再启动，否则 daemon 启动时实例尚未挂网，node DNS 解析器
#    会持有过期状态，能力调用报 403 ADDRESS_DENIED（reboot 实测次生坑）
docker create --name reprobe-octobus \
  --restart=always \
  -p 127.0.0.1:9000:9000 \
  -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN=<5b 播种的 admin token> \
  -v /tmp/octobus-linux/package:/opt/octobus \
  -v ~/.reprobe/octobus-linux-data:/data \
  -v <repo 绝对路径>:/work \
  docker.1ms.run/library/node:24-slim \
  node /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
docker network connect reprobe-lab_lab reprobe-octobus
docker start reprobe-octobus
sleep 6
node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus --addr 127.0.0.1:9000 status
# 预期 services=1 status=ok；实例由 daemon 启动恢复机制自动拉起（无需手动 start）
```

**形态对比**：

| | bootstrap（初始化用） | 最终（常驻用） |
| --- | --- | --- |
| 容器 CMD | `sleep infinity` | daemon `serve`（主进程） |
| daemon 启动 | `docker exec -d` | 随容器自动 |
| 重启策略 | 无 | `--restart=always` |
| 宿主机重启后 | 不回来 | 自动恢复（含实例） |

bootstrap 容器里 apt 装的 protoc 在换血后会丢——没关系，service
import 只在 5d 需要 protoc（服务端编译 descriptor），此后不再需要。

### 5f. 验证

```bash
node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus --addr 127.0.0.1:9000 catalog reprobe --connect
# 期望恰好 1 个 connect_rpc 方法、grpc=0 mcp=0
```

## 6. 编译 reprobe CLI + 环境变量

```bash
cd <repo>
# ⚠️ 双平台编译：沙箱（调度器/agent）是 Linux guest，yml 固定 argv 契约
# 用的是 bin/reprobe —— 必须 linux 版；宿主机手动跑用 .darwin 版
GOOS=linux GOARCH=arm64 go build -o bin/reprobe ./cmd/reprobe
GOOS=darwin GOARCH=arm64 go build -o bin/reprobe.darwin ./cmd/reprobe

# 环境变量三件套（写进 shell profile 或 .env 文件，别进 git）
export REPROBE_ARTIFACT_KEY=$(openssl rand -hex 32)      # ⚠️ 自己生成！本机那个是演示值
export REPROBE_OCTOBUS_URL=http://127.0.0.1:9000/capsets/reprobe/connect/rtsp-evidence
export REPROBE_OCTOBUS_TOKEN=<5d 里你定的 capset token>
# 注意：ARTIFACT_KEY 一经使用不可轮换（旧 run 会全部验不过），生成后要长期保管
```

## 7. 加载 reprobe 项目到平台

```bash
export RETEST_AGENT_MODEL='deepseek-v4-pro[1m]'    # 模型名，平台按需注册
# ⚠️ 加载项目时的 OCTOBUS_URL 必须是沙箱视角的地址：
#    host.docker.internal（沙箱里 127.0.0.1 是自己的 loopback，连不到网关）
export REPROBE_OCTOBUS_URL=http://host.docker.internal:9000/capsets/reprobe/connect/rtsp-evidence
set -a; source ~/agent-compose/.env; set +a
/tmp/agent-compose-cli auth login --host http://127.0.0.1:7410 --token "$AUTH_SECRET"
/tmp/agent-compose-cli --host http://127.0.0.1:7410 -f <repo>/agent-compose.yml up
# 宿主机手动跑 CLI 时再用 127.0.0.1:9000（两个上下文两个地址）
# 预期三行 created：project reprobe / agent retest / scheduler retest
```

## 8. 配置 LLM provider（可选，仅"平台真实调模型"需要）

手动 CLI 链路完全不需要模型。只有想让调度器真实拉起 Agent Run 时才配：

```bash
/tmp/agent-compose-cli --host http://127.0.0.1:7410 llm provider create deepseek \
  --name deepseek --protocol anthropic_messages \
  --base-url https://api.deepseek.com/anthropic \
  --api-key <你的 DeepSeek API key>
# 或 UI：http://localhost:8080 → LLM 配置页，三项同填
```

## 9. 手动完成一次真实运行

任务文件与命令序列见 `docs/local-deploy-practice.md` 第 6 步（把
task_id 改成 009/010/…，credential_ref 用 `camera-admin-001`）。

## 10. 全新机器验收清单

- [ ] `docker compose ls` 有 agent-compose 与 reprobe-lab 两个项目
- [ ] `verify-rtsp.sh` 6/6 PASS
- [ ] `catalog reprobe --connect` 恰好 1 方法、grpc/mcp 为空
- [ ] `deploy.sh` 重跑一遍全程无错误（幂等 no-op）
- [ ] `dispatch next --json` 返回 `noop`（空队列，证明 key/CLI 就绪）
- [ ] 任务 009 全链路：verdict=confirmed + verify-run ok + gateway 审计 1 条
