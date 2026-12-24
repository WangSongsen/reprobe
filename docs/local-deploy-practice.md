# 本地部署手动实践手册

> 目标：不靠脚本，把五层部署（平台 → 项目 → OctoBus → CLI → lab）自己敲一遍，
> 再手动跑通一次弱口令全链路。
> 所有命令幂等，练完可反复重跑。自动化对照版见 `scripts/deploy-local.sh`。
> 环境变量统一放最前面 export（三件套 + admin token + 模型名）。
>
> **本手册假设本机已有历史部署状态**（token 在 DB、容器已建）。在全新
> 机器上部署（包括所有 ⚠️ 一次性初始化步骤）请看
> `docs/deploy-fresh-machine.md`。

## 已知坑（先读，再动手）

1. **平台 522 报错**：`up` 报 `disk I/O error (522)`（SQLite IOERR_SHORT_READ）→ `docker restart agent-compose` 后重试。
2. **debian:bookworm-slim 拉不动**：平台 compose 没把 `DEFAULT_IMAGE` 传进 daemon 容器（已修，`优秀的项目-学习/agent-compose/docker-compose.yml` 里有 `DEFAULT_IMAGE: ${DEFAULT_IMAGE:-chaitin/agent-compose-guest:v2612.4.0}`）。以后自己搭新平台记得这行。
3. **OctoBus 端口映射 EOF**：daemon 绑 `127.0.0.1` 时，Docker 端口转发走桥接 IP 绕过了容器 loopback → 宿主机连上就空响应。**必须 `--addr 0.0.0.0:9000`**。
4. **macOS 清 /tmp**：`/tmp/octobus-linux/package`（容器 /opt/octobus 的挂载源）会被清掉，每次重启容器后检查并重装 npm 包。
5. **daemon 是 launcher 的子进程**：杀 `node .../octobus.js serve` 杀不掉真身（子进程 `octobus-linux-arm64/bin/octobus serve` 还占着 9000），要按 /proc 找到真正 PID 再 kill。
6. **重启不自愈**（坑 #11）：`sleep infinity` + exec 起 daemon 的 bootstrap 形态在宿主机重启后不会自己回来（2026-12-24 两轮 reboot 实测第一轮暴露，能力调用全挂）→ 必须换血为 daemon 主进程 + `--restart=always`（见第 4 步 3e）。
7. **ADDRESS_DENIED**（坑 #12）：换血时若先启动容器再挂网，实例启动时未挂网，node DNS 解析器持有过期状态，能力调用报 403 `ADDRESS_DENIED`（"no addresses resolved for target"）→ 必须 create → connect → start 顺序。
8. **macOS 自带 bash 3.2 的 source 坑**：`source <(grep ...)` 在 bash 3.2 下不生效（变量静默为空，配合 `set -u` 直接崩），必须用命令替换写法：`export AUTH_SECRET="$(grep -E '^AUTH_SECRET=' .env | head -1 | cut -d= -f2-)"`。

## 第 0 步：前置条件

```bash
docker --version && go version && node --version && protoc --version
# protoc 必须存在（OctoBus deploy.sh 的 service import 用它编译 descriptor）
```

## 第 1 步：部署 agent-compose 平台

```bash
cd "$HOME/002_天防安全/优秀的项目-学习/agent-compose"
docker compose up -d --wait          # 平台 + UI + guest 镜像预取
docker ps | grep agent-compose       # 预期两个容器 Up
```

## 第 2 步：加载 reprobe 项目进平台

```bash
# 2a. 编译宿主 CLI（/tmp 里已有一份 /tmp/agent-compose-cli；想练编译就 rm 掉再跑）
cd "$HOME/.reprobe/agent-compose-src" && go build -o /tmp/agent-compose-cli ./cmd/agent-compose

# 2b. 认证（AUTH_SECRET 就是 bearer token）
# 坑 #6：macOS 自带 bash 3.2 对 source <(grep ...) 不生效（变量静默为空），
# 用命令替换写法：
export AUTH_SECRET="$(grep -E '^AUTH_SECRET=' "$HOME/002_天防安全/优秀的项目-学习/agent-compose/.env" | head -1 | cut -d= -f2-)"
/tmp/agent-compose-cli auth login --host http://127.0.0.1:7410 --token "$AUTH_SECRET"

# 2c. 加载项目（yml 里的 ${...} 从当前 shell 环境插值）
export REPROBE_ARTIFACT_KEY=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
export REPROBE_OCTOBUS_URL=http://127.0.0.1:9000/capsets/reprobe/connect/rtsp-evidence
export REPROBE_OCTOBUS_TOKEN=lab-capset-token
export RETEST_AGENT_MODEL='deepseek-v4-pro[1m]'
cd <worktree 路径>
/tmp/agent-compose-cli --host http://127.0.0.1:7410 -f agent-compose.yml up
# 预期输出三行 created：project reprobe / agent retest / scheduler retest

/tmp/agent-compose-cli --host http://127.0.0.1:7410 project ls
# 预期一行：reprobe 项目，AGENTS=1 SCHEDULERS=1
```

## 第 3 步：部署 docker lab 并验证

```bash
docker compose -f deploy/lab/compose.yaml up -d --wait     # 5 个容器
bash deploy/lab/verify-rtsp.sh                              # 预期 summary: pass=6 fail=0
```

## 第 4 步：部署 OctoBus

```bash
# 3a. 起容器 + 重装 daemon（/tmp 被清过就要重装）
# 注意顺序：lab 必须先起（第 3 步）——octobus 容器挂在 lab 内部网络上，lab down 会删网络导致容器起不来（坑 #6）
docker start reprobe-octobus
mkdir -p /tmp/octobus-linux/package
docker exec reprobe-octobus sh -c 'cd /opt/octobus && npm init -y >/dev/null 2>&1 && \
  npm install @chaitin-ai/octobus@0.11.0 @chaitin-ai/octobus-linux-arm64@0.11.0 --no-audit --no-fund'

# 3b. 起 daemon（0.0.0.0！坑 #3；首次播种必须带 bootstrap token）
docker exec -d -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN=lab-admin-token reprobe-octobus node \
  /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
sleep 6
docker exec reprobe-octobus sh -c 'awk "NR>1 && \$4==\"0A\" && \$2==\"00000000:2328\" {print \"listening 0.0.0.0:9000\"}" /proc/net/tcp'

# 3c. 完整部署链路（六步：staging→import→instance→capset→token→verify）
export OCTOBUS_ADMIN_TOKEN=lab-admin-token
export OCTOBUS_REPROBE_TOKEN=lab-capset-token
bash deploy/octobus/deploy.sh
# 预期结尾：deploy.sh: OK — service=rtsp-evidence instance=rtsp-evidence capset=reprobe method=...

# 3d. 验证 catalog 白名单（恰好 1 个 Connect 方法，grpc/mcp 为空）
node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus --addr 127.0.0.1:9000 catalog reprobe --connect

# 3e. 换血：bootstrap 容器 → 重启自愈形态（坑 #11/#12，见 scripts/deploy-local.sh 3b-2）
#     sleep infinity + exec 形态在宿主机重启后不自愈（两轮 reboot 实测第一轮暴露）；
#     daemon 主进程 + --restart=always + 先挂网再启动（create→connect→start），
#     否则实例启动时未挂网，node DNS 过期状态 → 能力调用 403 ADDRESS_DENIED
docker rm -f reprobe-octobus
docker create --name reprobe-octobus \
  --restart=always \
  -p 127.0.0.1:9000:9000 \
  -e OCTOBUS_BOOTSTRAP_ADMIN_TOKEN=lab-admin-token \
  -v /tmp/octobus-linux/package:/opt/octobus \
  -v "$HOME/.reprobe/octobus-linux-data:/data" \
  -v "$PWD:/work" \
  docker.1ms.run/library/node:24-slim \
  node /opt/octobus/node_modules/@chaitin-ai/octobus/bin/octobus.js serve --data-dir /data --addr 0.0.0.0:9000
docker network connect reprobe-lab_lab reprobe-octobus
docker start reprobe-octobus
sleep 6
node_modules/@chaitin-ai/octobus-darwin-arm64/bin/octobus --addr 127.0.0.1:9000 status
# 预期 services=1 status=ok（实例由 daemon 自动拉起）
```

## 第 5 步：编译 reprobe CLI

```bash
# 双平台编译（坑 #9）：bin/reprobe 是 linux 版（沙箱/调度器契约用），
# 宿主机手动跑 CLI 必须用 .darwin 版
GOOS=linux GOARCH=arm64 go build -o bin/reprobe ./cmd/reprobe
GOOS=darwin GOARCH=arm64 go build -o bin/reprobe.darwin ./cmd/reprobe
./bin/reprobe.darwin dispatch next --json                   # 空队列应返回 noop（顺便验证 key 格式）
```

## 第 6 步：手动完成一次真实运行

```bash
# 任务文件（新 task_id，如 lab-weak-confirm-009；改 source_finding_id）
cat > /tmp/reprobe-lab-weak-009.json <<'EOF'
{
  "schema_version": "reprobe.task.v1",
  "task_id": "lab-weak-confirm-009",
  "created_at": "2026-12-23T03:00:00Z",
  "target": { "host": "rtsp-weak.lab.internal", "port": 8554, "path": "/stream", "transport": "tcp" },
  "finding": { "kind": "rtsp_weak_credential", "source_finding_id": "lab-finding-weak-009",
               "credential_ref": "camera-admin-001", "observed_at": "2026-12-01T08:00:00Z" },
  "authorization": { "scope_id": "docker-lab" }
}
EOF

./bin/reprobe.darwin task enqueue --file /tmp/reprobe-lab-weak-009.json   # {"task_id":...}
./bin/reprobe.darwin dispatch next --json                                  # {"action":"run_agent",...}
./bin/reprobe.darwin retest --task-handle lab-weak-confirm-009             # {"status":"probed",...}
./bin/reprobe.darwin dispatch next --json                                  # resume_advisory（记下 run_id）
echo '{"schema_version":"reprobe.advisory.v1","evidence_refs":["ev-anonymous","ev-historical","ev-negative"],"summary":"弱口令已确认，建议轮换口令。"}' \
  | ./bin/reprobe.darwin advisory submit --run <run_id>                    # {"status":"staged"}
./bin/reprobe.darwin dispatch next --json                                  # finalize_without_model
./bin/reprobe.darwin finalize --run <run_id>                               # {"status":"finalized"}
./bin/reprobe.darwin verify-run --run <run_id>                             # {"status":"ok"}
./bin/reprobe.darwin dispatch next --json                                  # archive_done
cat artifacts/runs/<run_id>/core/result.json | python3 -m json.tool
# 预期 verdict=confirmed, reason=HISTORICAL_ACCEPTED_CONTROL_REJECTED, rule=RTSP-AUTH-002
```

## 回滚 / 重练

```bash
docker stop reprobe-octobus                                        # 停容器（换血后 daemon 即主进程，停容器=停 daemon）
docker compose -f deploy/lab/compose.yaml down                     # 拆 lab
(cd "$HOME/002_天防安全/优秀的项目-学习/agent-compose" && docker compose down)  # 停平台
# 数据都在（平台 data.db、octobus-linux-data、artifacts/），重练从第 1 步开始
```
