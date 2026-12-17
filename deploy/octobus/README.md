# deploy/octobus — OctoBus 部署（rtsp-evidence capability）

设计契约：`docs/superpowers/specs/2026-12-15-rtsp-weak-credential-retest-design.md`
§5.2 / §10 / §11.4。本目录把仓库内已有实现
（`octobus/rtsp-evidence/` 完整 RPC 绑定、`gen/ts/`、`proto/`）组装成可
import 的 OctoBus service package，并幂等部署 daemon、instance、capset 与
token。

## 文件

| 文件 | 用途 |
| --- | --- |
| `deploy.sh` | 幂等部署脚本（staging → import → instance → capset → token → verify） |
| `service.json` | OctoBus service manifest（`chaitin.octobus.service.v1`） |
| `package.json` | staged 包 manifest（唯一 bin 入口 `rtsp-evidence`） |
| `config.schema.json` | instance config schema：精确 allowlist、special_hosts、预算 |
| `secret.schema.json` | instance secret schema：credential map（scope/目标绑定）+ HMAC 指纹键 |
| `config.example.json` / `secret.example.json` | 占位模板；**真实值不入库**（`config.json`/`secret.json` 已 gitignore） |
| `bin/rtsp-evidence.js` | 运行时入口：把 `createRtspEvidenceService` 的依赖注入真实实现后交给 `runServiceMain` |

## 部署步骤

```bash
# 前置：protoc 必须可用（见下方"阻塞点"）；daemon 二进制来自
# node_modules/@chaitin-ai/octobus-darwin-arm64（版本已锁定，无需下载）。

export OCTOBUS_ADMIN_TOKEN='<daemon 管理令牌>'
export OCTOBUS_REPROBE_TOKEN='<capset 调用令牌>'   # 或 deploy.sh --token-file

cp config.example.json config.json     # 填入真实 allowlist（切勿提交）
cp secret.example.json secret.json     # 填入真实凭据（切勿提交）

deploy/octobus/deploy.sh               # 可重复执行；第二次为幂等 no-op
```

脚本行为（每步幂等）：

1. **staging**：从仓库源码离线组装 package——`tsc` 编译
   `gen/ts/` + `octobus/rtsp-evidence/src/` 到镜像布局（保持
   `src → ../../../gen/ts` 相对引用成立），vendor 根 node_modules 的
   运行时依赖闭包（`@chaitin-ai/octobus-sdk`、`@bufbuild/protobuf` 等），
   全程不跑 npm、不联网；
2. **import**：`octobus service import rtsp-evidence <stage> --build never
   --offline`（import 即 import-or-update）；
3. **instance**：恰好一个 `long-running` 实例（§5.2：v1 固定单
   instance/单进程，进程内 probe 门禁只有单进程下才有全局并发 1 语义）；
   已存在时更新 config/secret；
4. **capset**：`reprobe` capset 只选
   `reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential` 一个方法，
   **反选其余一切方法**（重部署不漂移扩大暴露面）；
5. **token**：capset token 经临时文件（`$TMPDIR`，用完即删）注入，
   永不写入仓库；已存在时提示轮换方式；
6. **verify**：`octobus catalog reprobe --connect` 必须暴露唯一方法。

**daemon 数据目录**：默认 `~/.reprobe/octobus-data`（非易失位置；macOS
重启会清空 `$TMPDIR`，而 access.log 等审计依据必须可持久留存），可用
`OCTOBUS_DATA_DIR` 覆盖。staging 目录仍在 `$TMPDIR`——它每次运行都从仓库
源码重建，无需持久。

重启恢复：daemon 自带 reconcile（默认 5m）自动拉起缺失的 long-running
实例；`deploy.sh --restart-instance` 可立即重启。崩溃后不会出现第二份
进程（instance 唯一性由 capset/instance 记录保证，测试断言见
`tests/e2e/octobus_integration_test.go`）。

## 并发拒绝验收

在专用本地测试实例上，用同一操作系统用户执行下列命令，让服务和测试共享 `/tmp`。已有实例需重新加载本次 staging 的入口。

```bash
REPROBE_E2E_GATE=1 deploy/octobus/deploy.sh --restart-instance
REPROBE_E2E_GATE=1 go test ./tests/e2e -run '^TestOctobusConcurrentProbeResourceExhausted$' -count=1 -v
```

服务进入第一条请求的 probe 后通过该 run 专属的 Unix socket 通知测试，直到第二条请求完成才继续。连接断开或等待超过 8 秒即中止该次请求。常规部署仅打包默认 probe 适配器。测试后用常规环境执行 `deploy/octobus/deploy.sh --restart-instance` 即可切回。

## 阻塞点（当前环境）

**daemon import 硬依赖外部 `protoc` 可执行文件，本机缺失且无外网。**

证据（本地实证，daemon 0.11.0）：

```
$ octobus service import probe-hello /tmp/octobus-probe-pkg --build never --dry-run
probe-hello: Preparing service package
probe-hello: Building service package
probe-hello: Validating service manifest
probe-hello: Compiling service descriptor
compile proto descriptor: exec: "protoc": executable file not found in $PATH
```

不可替代性：

- `service.json` schema 只接受 `proto.roots`/`proto.files`，没有预置
  descriptor 输入字段；daemon 的 `descriptor.protoset` 是 import 后的
  **存储产物**（运行时经 `OCTOBUS_DESCRIPTOR_PATH` 下发给 service 进程），
  不是 import 输入；
- SDK 的 `OCTOBUS_DESCRIPTOR_PATH` 是 runtime-only（daemon → service），
  不走 import 侧；
- 仓库 node_modules 只有 `protoc-gen-es` 插件（需要 protoc 驱动），
  `buf` 同样缺失；daemon 内嵌的 Go proto 工具链（protovalidate、
  CodeGeneratorResponse）不参与 import 编译路径。

**解除条件**：安装 protoc（或恢复网络后获取），重跑
`deploy/octobus/deploy.sh`，再运行
`go test ./tests/e2e -run TestOctobus -count=1`。

## 测试

`tests/e2e/octobus_integration_test.go` 覆盖：catalog 白名单正反、
无/错 token 拒绝（网关层，服务零调用）、未绑定目标 PermissionDenied、
并发第二个 probe ResourceExhausted（零前置操作）、
`reprobe/<run_id>` User-Agent → access.log 审计关联、重启恢复、
deploy.sh 幂等。当前环境下除
`TestOctobusDeployScriptPreflightBlocks`（验证脚本对 protoc 阻塞快速失败、
零副作用）外全部显式 skip，原因即上述阻塞点。

## H2 deferred（如实记录）

- **daemon 镜像 digest 锁定**（设计 §10.1：lab 环境固定镜像 digest、
  按目标 `amd64/arm64` 查证）——属 H2 docker lab 工作，不在本任务范围。
- 网络级零包证明（连接计数 blackhole listener 验证拒绝路径目标零请求）
  ——随 lab 环境落地。

## 安全态势（§10.1 本地集成档）

- 只绑定 loopback（daemon 默认 `127.0.0.1:9000`）；
- 独立 capset token，最小方法暴露（恰好一个方法）；
- config 精确 allowlist + secret 凭据与 scope/目标强绑定，凭据不可重放
  到 allowlist 内其它设备；
- 临时凭据不入库；agent sandbox 不读 OctoBus 数据目录，审计只经
  `octobus logs` 命令。
