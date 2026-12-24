# Reprobe 本地联调与接入指南

[English guide](local-evidence-review.md) · [OctoBus package reference](../deploy/octobus-review/README.md)

agent-compose 负责定时触发和记录结果，OctoBus 负责鉴权和转发，Reprobe 的 Go 程序负责校验证据和按规则判定。当前 `evidence-review` 服务使用版本固定的合成证据包 `bundle-01`。校验成功后，agent-compose 可将允许的结果字段交给模型生成建议，报告同时记录规则判定和建议文本。

## 1. 在本机复跑联调

在 Reprobe 实现分支的仓库根目录执行。准备 Go `1.26.12`、Node `24.14.0` 和 `protoc`，确保 Go 依赖已缓存，根目录的 npm 依赖已按锁文件安装。脚本默认读取 `.reprobe/agent-compose-v2612.4.0.tgz` 并校验 SHA-256。归档放在其他位置时，通过 `AGENT_COMPOSE_ARCHIVE` 指定同一归档。OctoBus `v0.11.0` 安装在仓库外时，通过 `REPROBE_REVIEW_OCTOBUS_BIN` 指定其可执行文件。

```sh
bash tests/review/local-chain.sh
```

脚本在临时进程里运行 agent-compose 的调度器、事件存储和模型适配器，通过原生单次定时器在 1 秒后触发。正常和证据篡改用例各启动一个临时 OctoBus 实例。空队列用例跳过网关，HTTP 500 用例用本机回环接口模拟故障。整套测试可在本机完成，模型请求由本机 Chat Completions 模拟服务接收。

### 验收结果怎么看

| 用例 | 网关结果 | 模型调用次数 | 调度器记录 |
| --- | --- | ---: | --- |
| 原始合成证据包 | HTTP 200 | 1 | `reviewed`，记录规则判定 `confirmed` 和建议文本 |
| 篡改证据文件 | HTTP 400，`failed_precondition` / `FIXTURE_INTEGRITY` | 0 | `rejected`，记录拒绝原因 |
| 空队列 | 无网关调用 | 0 | `empty` |
| HTTP 500，响应正文形似成功结果 | HTTP 500 | 0 | `rejected`，原因是 `GATEWAY_HTTP_ERROR` |

脚本退出码为 `0` 表示全部用例通过。输出中的 `modelCalls` 是模拟模型接口收到的实际请求数。发生网关调用时，可在调度器关联的命令记录中核对 `X-Correlation-ID`、请求 ID 和 HTTP 状态。正常用例还会核对触发记录、网关请求、模型输入与报告使用同一个评审 `runId`，以及模型输入仅包含允许的字段。`evidenceRunId` 标识源证据的运行，调度器也会给本次定时调用分配自己的历史记录 ID。

这套测试通过进程内测试 guest 验证了定时触发、OctoBus 调用、证据判定和报告输出。接入现有服务后，仍需实测实际 guest 的网络连通性、已导入的 agent-compose 项目以及所选模型。

## 2. 将 Reprobe 导入已有的 OctoBus

### 离线生成服务包

在与 OctoBus 守护进程相同的操作系统和 CPU 架构上打包。目标目录必须尚未创建，上级目录需已存在。打包步骤读取已安装的 npm 依赖和 Go 缓存，不连接 OctoBus。

```sh
deploy/octobus-review/stage.sh /absolute/path/to/new/evidence-review-stage
```

生成的目录包含服务清单、锁定版本的 Node 依赖、protobuf 定义、Go 可执行文件以及合成证据与规则。已有打包产物时，可在确认系统和架构匹配后直接使用。

### 注册服务、实例和能力集

以下命令用于首次导入，三个对象均使用 `evidence-review` 作为 ID。使用 OctoBus `v0.11.0` CLI，确认守护进程的 `PATH` 里有 `node` 和 `protoc`。如果守护进程启用了 `--runtime-hardening=node`，启动 Go 子进程会被拦截，可用第 1 节的临时实例完成本地验证。

- `OCTOBUS_ADDR` 设为目标守护进程的地址，例如 `127.0.0.1:9000`。
- `OCTOBUS_ADMIN_TOKEN` 放在执行导入的本机终端环境中。管理命令返回 `401` 时，先核对地址和令牌是否对应。
- `REVIEW_TOKEN_FILE` 指向仅操作者可读的文件，内容是为此能力集准备的调用令牌。agent-compose 运行时使用这个调用令牌。

把导入命令中的示例路径替换为实际服务包目录，然后执行：

```sh
octo() { octobus --addr "${OCTOBUS_ADDR:?}" "$@"; }
octo service import evidence-review /absolute/path/to/new/evidence-review-stage --build never --offline
octo instance create evidence-review --service evidence-review --runtime-mode on-demand
octo capset create evidence-review --name 'Evidence review'
octo capset add-token evidence-review reviewer --token-file "${REVIEW_TOKEN_FILE:?}"
octo capset add-instance evidence-review evidence-review --no-all-methods
octo capset select-method evidence-review evidence-review reprobereview.v1.EvidenceReviewService/Review
octo catalog evidence-review --connect --json
```

能力集只暴露 `reprobereview.v1.EvidenceReviewService/Review`。请求参数 `runId` 允许 1 至 64 个小写 ASCII 字母、数字或连字符，首字符必须是字母或数字。当前 `evidenceId` 只接受 `bundle-01`。请求格式错误返回 `invalid_argument`，证据完整性校验失败返回 `failed_precondition`。

## 3. 配置已有的 agent-compose 项目

1. 在项目中配置固定的 Connect 调用入口、任务队列和模型。网关地址以实际发送请求的 guest 可达为准。从容器发起调用时，应在该 guest 内验证连通性。Docker Desktop 容器访问宿主机时可检查 `host.docker.internal`。
2. 将能力集令牌配置为调用入口的 Bearer 凭据。网关地址、令牌和可执行文件路径由调用入口配置管理，任务和模型提示词只使用业务所需字段。
3. 调用下方接口，正文只发送 `runId` 和 `evidenceId`，并将 `X-Correlation-ID` 设为同一个 `runId`。通过 HTTP 200 和评审 ID 校验后，再生成建议。

```text
/capsets/evidence-review/connect/evidence-review/reprobereview.v1.EvidenceReviewService/Review
```

```json
{"runId":"review-01","evidenceId":"bundle-01"}
```

[调度器测试脚本](../tests/review/scheduler.js)展示了各分支的判断和报告写入方式。脚本中的 `TICK` 数据和 `reprobe-review-fixture` 命令由测试框架提供，实际项目需要配置自己的入口和队列。OctoBus 包可以先独立导入，再配置 agent-compose。

## 4. 单独验证 OctoBus 服务包

只想验证服务包、鉴权和证据校验时，可执行：

```sh
deploy/octobus-review/test.sh
```

该脚本在临时回环端口上启动 OctoBus，验证离线导入、能力目录只暴露一个方法、鉴权、正常结果、非法请求，以及分别篡改证据和规则后的拒绝行为。测试结束会停止自己启动的守护进程并清理临时数据。

自定义联调命令可用 `deploy/octobus-review/with-daemon.sh <command> [args...]` 运行。脚本向子命令提供 `REPROBE_REVIEW_ADDR` 和 `REPROBE_REVIEW_TOKEN_FILE`，分别表示临时地址和私有令牌文件。可在命令前传入 `--tamper=evidence` 或 `--tamper=rules` 来验证完整性拒绝分支。
