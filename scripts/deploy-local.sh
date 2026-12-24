#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# deploy-local.sh — 本地学习环境一键部署（Reprobe 全栈）
#
# 部署五层：agent-compose 平台 → 加载 reprobe 项目 → docker lab → OctoBus
#          → reprobe CLI。全部幂等，可重复执行。
#
# ⚠️ 顺序不可调换：reprobe-octobus 容器挂在 lab 内部网络上，
#    必须先起 lab（创建网络），再起 octobus 容器。
#
# 手动实践版请逐条抄命令（见 docs/local-deploy-practice.md），本脚本是
# "自动化备份"，两相对照。全新机器部署（含所有一次性初始化）见
# docs/deploy-fresh-machine.md。
#
# 已知坑（本机踩过）：
#   1. agent-compose daemon 报 disk I/O error (522) → 重启 daemon 容器
#   2. 平台默认镜像 debian:bookworm-slim 拉不下来 → 平台 compose 需把
#      DEFAULT_IMAGE 传入 daemon 容器（本脚本会检查）
#   3. OctoBus daemon 绑 127.0.0.1 时宿主机端口映射 EOF → 必须 0.0.0.0
#   4. macOS 会清 /tmp → /tmp/octobus-linux/package 每次重装
#   5. macOS 自带 bash 3.2：source <(grep ...) 不生效 → 用命令替换
#   6. lab down 会删 lab 网络 → octobus 容器起不来 → 按序先 lab 后 octobus
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLATFORM_DIR="${PLATFORM_DIR:-$HOME/002_天防安全/优秀的项目-学习/agent-compose}"
OCTOBUS_CONTAINER="reprobe-octobus"

# 实验室凭据（测试假值，仅本地）
export REPROBE_ARTIFACT_KEY="${REPROBE_ARTIFACT_KEY:-0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20}"
export REPROBE_OCTOBUS_URL="${REPROBE_OCTOBUS_URL:-http://127.0.0.1:9000/capsets/reprobe/connect/rtsp-evidence}"
export REPROBE_OCTOBUS_TOKEN="${REPROBE_OCTOBUS_TOKEN:-lab-capset-token}"
# deploy.sh 读 OCTOBUS_REPROBE_TOKEN（与 REPROBE_OCTOBUS_TOKEN 同一个值，两侧变量名不同）
export OCTOBUS_REPROBE_TOKEN="${OCTOBUS_REPROBE_TOKEN:-lab-capset-token}"
export OCTOBUS_ADMIN_TOKEN="${OCTOBUS_ADMIN_TOKEN:-lab-admin-token}"
export RETEST_AGENT_MODEL="${RETEST_AGENT_MODEL:-deepseek-v4-pro[1m]}"
export OCTOBUS_ADDR="${OCTOBUS_ADDR:-127.0.0.1:9000}"

step() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

# ---------------------------------------------------------------------------
# 0. 前置条件
# ---------------------------------------------------------------------------
step "0. 前置条件检查"
for tool in docker go node protoc; do
  command -v "$tool" >/dev/null || { echo "缺少 $tool"; exit 1; }
done
echo "docker $(docker --version | cut -d' ' -f3) / go $(go version | cut -d' ' -f3) / node $(node --version) / protoc $(protoc --version | cut -d' ' -f2)"

# ---------------------------------------------------------------------------
# 1. agent-compose 平台 + 加载 reprobe 项目
# ---------------------------------------------------------------------------
step "1. agent-compose 平台（终端模式，不启 UI）"
if ! docker ps --format '{{.Names}}' | grep -qx agent-compose; then
  (cd "$PLATFORM_DIR" && docker compose up -d --wait)
  sleep 5
fi
# 本项目采用纯终端工作流：不启动 agent-compose-ui（可选的 with-ui
# profile）。需要管理台时手动：docker compose --profile with-ui up -d
# 平台 compose 必须把 DEFAULT_IMAGE 传进 daemon（否则回退 debian 拉不动）
if ! grep -q "DEFAULT_IMAGE" "$PLATFORM_DIR/docker-compose.yml"; then
  echo "平台 compose 缺 DEFAULT_IMAGE 环境变量，请先补上（见 docs/deploy-fresh-machine.md 第 2a 步）"
  exit 1
fi

# 宿主 CLI（/tmp 清掉就重编译）
CLI="${AGENT_COMPOSE_CLI:-/tmp/agent-compose-cli}"
if [[ ! -x "$CLI" ]]; then
  step "1a. 编译 agent-compose CLI（约 1-3 分钟）"
  (cd "$HOME/.reprobe/agent-compose-src" && go build -o "$CLI" ./cmd/agent-compose)
fi

step "1b. 平台认证 + 加载 reprobe 项目"
# 坑 #5：macOS 自带 bash 3.2 对 source <(grep ...) 不生效，用命令替换
AUTH_SECRET="$(grep -E '^AUTH_SECRET=' "$PLATFORM_DIR/.env" | head -1 | cut -d= -f2-)" \
  || { echo "AUTH_SECRET 不存在于 $PLATFORM_DIR/.env"; exit 1; }
export AUTH_SECRET
"$CLI" auth login --host http://127.0.0.1:7410 --token "$AUTH_SECRET" >/dev/null
"$CLI" --host http://127.0.0.1:7410 -f "$REPO_ROOT/agent-compose.yml" up
"$CLI" --host http://127.0.0.1:7410 project ls

# ---------------------------------------------------------------------------
# 2. docker lab（必须先于 OctoBus：lab 网络是 octobus 容器的挂载前提）
# ---------------------------------------------------------------------------
step "2. docker lab 测试环境"
(cd "$REPO_ROOT" && docker compose -f deploy/lab/compose.yaml up -d --wait)
step "2b. lab 行为矩阵验证（应 6/6 PASS）"
(cd "$REPO_ROOT" && bash deploy/lab/verify-rtsp.sh)

# ---------------------------------------------------------------------------
# 3. OctoBus（容器 + daemon + deploy.sh 完整链路）
# ---------------------------------------------------------------------------
step "3. OctoBus 容器与 daemon"
# 坑 #6：lab down 会删 lab 网络；必须先起 lab 再 start 容器（本脚本按序保证）
# 坑 #7：lab down/up 后网络 ID 变化，容器上挂着的旧网络 ID 失效，
#        Docker 拒绝启动 → 重建容器（状态全在挂载卷里，重建无损）
if ! docker start "$OCTOBUS_CONTAINER" 2>/dev/null; then
  echo "octobus 容器启动失败（lab 网络重建导致网络 ID 失效）→ 重建容器"
  docker rm "$OCTOBUS_CONTAINER"
  docker run -d --name "$OCTOBUS_CONTAINER" \
    -p 127.0.0.1:9000:9000 \
    -e HTTP_PROXY=http://host.docker.internal:7897 \
    -e HTTPS_PROXY=http://host.docker.internal:7897 \
    -e http_proxy=http://host.docker.internal:7897 \
    -e https_proxy=http://host.docker.internal:7897 \
    -v /tmp/octobus-linux/package:/opt/octobus \
    -v "$HOME/.reprobe/octobus-linux-data:/data" \
    -v "$REPO_ROOT:/work" \
    docker.1ms.run/library/node:24-slim sleep infinity
  docker network connect reprobe-lab_lab "$OCTOBUS_CONTAINER"
fi
# 坑 #8：daemon 的 service import 在服务端用 protoc 编译 descriptor——
#        容器里必须装 protoc（重建出来的容器没有）
if ! docker exec "$OCTOBUS_CONTAINER" sh -c 'command -v protoc >/dev/null' 2>/dev/null; then
  echo "容器内安装 protoc（deploy.sh import 编译 descriptor 需要）"
  docker exec -e HTTP_PROXY=http://host.docker.internal:7897 -e HTTPS_PROXY=http://host.docker.internal:7897 \
    "$OCTOBUS_CONTAINER" sh -c \
    'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq protobuf-compiler >/dev/null 2>&1'
fi
# 坑 #4：/tmp 可能被 macOS 清理：daemon 包目录消失就重装
if [[ ! -d /tmp/octobus-linux/package/node_modules/@chaitin-ai/octobus-linux-arm64 ]]; then
  mkdir -p /tmp/octobus-linux/package
  docker exec "$OCTOBUS_CONTAINER" sh -c \
    'cd /opt/octobus && npm init -y >/dev/null 2>&1 && npm install @chaitin-ai/octobus@0.11.0 @chaitin-ai/octobus-linux-arm64@0.11.0 --no-audit --no-fund >/dev/null'
fi
# 坑 #11（重启自愈）：最终形态是 daemon 主进程 + --restart=always；
#        exec 起 daemon 只在 bootstrap 形态（sleep infinity）下需要
if docker inspect -f '{{join .Config.Cmd " "}}' "$OCTOBUS_CONTAINER" 2>/dev/null | grep -q 'sleep infinity'; then
  # 坑 #5'：杀掉残留 daemon 再起（launcher 的子进程才占端口）
  docker exec "$OCTOBUS_CONTAINER" sh -c \
    'for p in $(ls /proc 2>/dev/null | grep -E "^[0-9]+$"); do tr "\0" " " < /proc/$p/cmdline 2>/dev/null | grep -q "octobus serve" && kill $p 2>/dev/null; done' || true
  sleep 2
  # 坑 #3：必须 0.0.0.0（端口映射走桥接 IP，绑 loopback 会 EOF）
  # 首次播种必须带 bootstrap token（全新数据目录没有 admin token）
  docker exec -d -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN="${OCTOBUS_ADMIN_TOKEN:-lab-admin-token}" "$OCTOBUS_CONTAINER" node \
    /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
  sleep 6
fi

step "3b. deploy.sh 完整部署链路（staging→import→instance→capset→token→verify）"
(cd "$REPO_ROOT" && bash deploy/octobus/deploy.sh)

step "3b-2. 换血：bootstrap 容器 → daemon 主进程 + restart=always"
# 坑 #11（重启自愈实测）：sleep infinity + exec 形态在宿主机重启后不
#       自愈（两轮 reboot 实测第一轮暴露）；daemon 作容器主进程 +
#       --restart=always 后，容器重启=daemon 自动重启、宿主机重启=容器自动回来
# 坑 #12（ADDRESS_DENIED）：必须 create → connect → start 顺序，先挂网
#       再启动；否则实例启动时尚未挂网，node DNS 解析器持有过期状态，
#       能力调用报 403 ADDRESS_DENIED（reboot 实测次生坑）
if ! docker inspect -f '{{join .Config.Cmd " "}}' "$OCTOBUS_CONTAINER" 2>/dev/null | grep -q 'octobus.js serve'; then
  echo "容器仍是 bootstrap 形态 → 换血（数据全在挂载卷，无损；protoc 丢失无碍——import 已完成）"
  docker rm -f "$OCTOBUS_CONTAINER" >/dev/null
  docker create --name "$OCTOBUS_CONTAINER" \
    --restart=always \
    -p 127.0.0.1:9000:9000 \
    -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN="${OCTOBUS_ADMIN_TOKEN:-lab-admin-token}" \
    -v /tmp/octobus-linux/package:/opt/octobus \
    -v "$HOME/.reprobe/octobus-linux-data:/data" \
    -v "$REPO_ROOT:/work" \
    docker.1ms.run/library/node:24-slim \
    node /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
  docker network connect reprobe-lab_lab "$OCTOBUS_CONTAINER"
  docker start "$OCTOBUS_CONTAINER"
  sleep 6
fi

step "3c. 验证 catalog 白名单"
node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus --addr "$OCTOBUS_ADDR" catalog reprobe --connect

# ---------------------------------------------------------------------------
# 4. reprobe CLI（双平台编译：坑 #9）
# ---------------------------------------------------------------------------
# bin/reprobe        → linux/arm64：调度器与 agent 的沙箱是 Linux guest，
#                      yml 的固定 argv 契约指的就是这个文件
# bin/reprobe.darwin → 宿主机手动跑 CLI 用（macOS 不能执行 ELF）
step "4. 编译 reprobe CLI（linux 沙箱版 + darwin 宿主版）"
(cd "$REPO_ROOT" && GOOS=linux GOARCH=arm64 go build -o bin/reprobe ./cmd/reprobe && \
  GOOS=darwin GOARCH=arm64 go build -o bin/reprobe.darwin ./cmd/reprobe)

# ---------------------------------------------------------------------------
# 5. 提示：手动链路（本脚本不代跑——这步留给你）
# ---------------------------------------------------------------------------
step "5. 手动全链路（参考命令）"
cat <<'EOF'
  ./bin/reprobe task enqueue --file <任务.json>
  ./bin/reprobe dispatch next --json          # run_agent
  ./bin/reprobe retest --task-handle <handle>
  ./bin/reprobe dispatch next --json          # resume_advisory（拿 run_id）
  echo '<advisory JSON>' | ./bin/reprobe advisory submit --run <run_id>
  ./bin/reprobe dispatch next --json          # finalize_without_model
  ./bin/reprobe finalize --run <run_id>
  ./bin/reprobe verify-run --run <run_id>     # 预期 {"status":"ok"}
  ./bin/reprobe dispatch next --json          # archive_done
EOF
