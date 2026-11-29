# 部署文档

## 环境要求

- Docker 24+
- Docker Compose v2+
- Linux（推荐 Ubuntu 22.04+ / CentOS 8+）
- 4 核 CPU、8GB 内存、本地 SSD（最低要求）

## 部署方式

V2.0 使用 Docker Compose 部署，不使用 Kubernetes。

## 快速部署

### 1. 准备环境变量

```bash
cp .env.example .env
# 编辑 .env，修改数据库密码、Valkey 密码、会话密钥等
```

### 2. 启动基础服务

```bash
docker compose up -d postgres valkey
```

### 3. 初始化数据库

数据库迁移由管理后端内置执行（`server/cmd/api` 的 `migrate` 子命令，迁移目录 `server/migrations/`），离线包安装与容器启动链路自动完成，无需手工初始化。

### 4. 启动管理服务

生产部署使用完整离线包一键安装（见下文「离线交付包」节与 [docs/OFFLINE_DEPLOYMENT_GUIDE.md](OFFLINE_DEPLOYMENT_GUIDE.md)）；实验/开发场景编排见 `deployment/` 目录各 `docker-compose.*.yml`。

### 5. 启动防护网关

网关随同一 compose 栈或离线包一并启动；裸机 systemd 形态见 [docs/BARE_METAL_GATEWAY_DESIGN.md](BARE_METAL_GATEWAY_DESIGN.md) 与 `ops/baremetal/`。

## 多架构部署（x86/C86/兆芯/ARM）

系统提供 linux/amd64 与 linux/arm64 两套离线交付包，按目标主机架构选择：

| 目标架构 | 使用产物 | 说明 |
|----------|----------|------|
| x86_64（Intel/AMD） | jiuzhang-wdsp-offline-{version}-amd64.tar.gz | 标准路径 |
| 海光 C86 | jiuzhang-wdsp-offline-{version}-amd64.tar.gz | C86 为 x86-64 兼容，直接使用 amd64 产物，不单独出包 |
| 兆芯 KX/KH（含 KH-40000） | jiuzhang-wdsp-offline-{version}-amd64.tar.gz | 兆芯为 x86-64 兼容，直接使用 amd64 产物，不单独出包 |
| ARM64（鲲鹏/飞腾等） | jiuzhang-wdsp-offline-{version}-arm64.tar.gz | 镜像与自研二进制均为 arm64 构建 |

- **架构自动校验**：离线包内 manifest.json 记录 arch 字段，安装脚本执行时先与主机架构（`uname -m`）比对，不一致则中止安装并提示应使用的包，避免误装异架构镜像。
- **第三方镜像 digest**：compose 文件中 postgres/valkey 的 digest 为 amd64 子摘要；arm64 部署需替换为对应 arm64 子摘要（获取方式见 docs/DEPENDENCIES.md「多架构镜像锁定」）。
- **海光 C86 实测注意**：C86 虽兼容 x86-64，但指令集实现存在差异，TLS 加解密（AES-NI 等加密指令路径）与 WAF 正则检测性能可能与 Intel/AMD 平台不同。上线前建议在 C86 环境单独做一次性能基线测试（HTTPS 吞吐、TLS 握手速率、CRS 全规则检测时延），确认满足容量规划后再投产。
- **兆芯 KH-40000 实测注意**：KH-40000（陆家嘴架构）无 AVX2 指令，本项目交付物已锁定 `GOAMD64=v1` 基线编译，功能兼容性不受影响；但其单核主频与向量指令吞吐低于主流 Intel/AMD 服务器 CPU，TLS 加解密与 CRS 全规则正则检测性能可能有明显差距。上线前建议在 KH-40000 实机做性能基线测试（HTTPS 吞吐、TLS 握手速率、CRS 全规则检测时延），确认满足容量规划后再投产。
- **裸机网关性能调优**：裸机（systemd 形态）网关主机安装后可执行 `bash ops/install/tune-gateway-baremetal.sh --target 6|8|10 --apply`（安装时加 `--tune N` 可一并完成），按 6/8/10 Gbps HTTP 吞吐目标档应用 sysctl、网卡 ring/offload/队列、IRQ 绑核与 CPU governor 调优；目标档定义、硬件前提与验收方法见 [docs/BARE_METAL_PERFORMANCE_TUNING.md](BARE_METAL_PERFORMANCE_TUNING.md)。

## 离线交付包签名与验签（Ed25519）

离线交付包采用「发布私钥签名 + 安装端内置可信公钥」的真实性验签体系（OpenSSL 3.x
Ed25519，无新增依赖）。旁车 `.sha256` 哈希校验只防偶发损坏，真实性由签名锚定：

- **发布侧签名**：`ops/offline-package/build.sh` / `build-all.sh` 在设置环境变量
  `WDSP_SIGNING_KEY`（Ed25519 私钥路径）后，对整包 `jiuzhang-{product}-offline-{version}-{arch}.tar.gz`
  与包内裸机网关包 `gateway-linux-<arch>.tar.gz` 各产出旁车 `.sig`（base64 编码签名），
  并在 manifest.json 记录 `signed: true` 与 `delivery_mode: production`。正式构建未配置
  私钥时直接失败；仅显式传入 `--development` 才允许生成 `delivery_mode: development`
  的本地自验包。
- **安装侧验签**：`ops/install/install.sh` 与 `ops/install/install-gateway-baremetal.sh`
  内置同一把可信公钥（与仓库 `ops/offline-package/release-signing.pub` 同源），
  在解压/执行任何包内容之前对整包验签；验签失败或未签名**默认中止安装**
  （fail-closed）。安装器同时要求 manifest 明确 `delivery_mode`；验签通过后旁车
  `.sha256` 与 manifest.files 校验保留为纵深。
- **开发例外**：`--allow-unsigned` 默认关闭，且只接受
  `manifest.delivery_mode=development` 的包；使用时输出醒目安全警告，生产包即使
  传入该参数也会拒绝。正式环境不得使用该开关。
- **公钥覆盖**：生产安装永远使用脚本内置发布根。测试场景可将
  `WDSP_PACKAGE_PUBLIC_KEY` 指向 PEM 公钥，但必须同时显式使用开发模式（安装器的
  `--allow-unsigned` 会开启该模式）；该环境变量不得用于生产密钥轮换或正式交付。

### 密钥生成与保管

```bash
# 生成发布签名密钥对（OpenSSL 3.x）
openssl genpkey -algorithm ED25519 -out offline-package-signing.key
openssl pkey -in offline-package-signing.key -pubout -out release-signing.pub
# 公钥指纹（DER 的 SHA-256，用于公示与轮换核对）
openssl pkey -pubin -in release-signing.pub -outform DER | sha256sum
```

保管纪律：

1. 私钥**绝不入库、不进入离线包**，仅由发布负责人离线保管（建议硬件密钥介质或加密保险库）；
   构建机上仅以 `WDSP_SIGNING_KEY` 指向的路径临时引用，构建后清除副本。
2. 公钥随仓库分发（`ops/offline-package/release-signing.pub`）并内嵌于两个安装脚本；
   当前公钥指纹（SHA-256）为
   `0db8c1fc0fe556fd1236a2da0bcedf2d56a82fca322e63ee6da42ba77a69567d`。
3. 验签命令示例（手工复核包的真实性）：
   `base64 -d < jiuzhang-wdsp-offline-X.Y.Z-amd64.tar.gz.sig > /tmp/pkg.sig &&
    openssl pkeyutl -verify -pubin -inkey release-signing.pub -rawin \
      -in jiuzhang-wdsp-offline-X.Y.Z-amd64.tar.gz -sigfile /tmp/pkg.sig`
4. **密钥轮换**：生成新密钥对 → 更新 `release-signing.pub` 与两个安装脚本内嵌 PEM
   及本节指纹 → 用新私钥签名后续版本。轮换必须由发布流程完成并同步更新安装端，
   不得通过 `WDSP_PACKAGE_PUBLIC_KEY` 绕过生产信任根。

## 端口规划

| 服务 | 端口 | 说明 |
|------|------|------|
| 管理后端 | 8080 | 管理 API |
| 管理前端 | 5173 | 开发环境，生产环境由 Nginx/Caddy 托管 |
| 管理控制台（离线包） | 8080（HTTP）/ 8443（HTTPS，可用 `WEB_HTTPS_PORT` 改宿主机侧端口） | web 容器双栈托管；HTTPS 证书由安装期 `ops/install/console-cert.sh` 生成（自签、100 年有效期，SAN 覆盖宿主机全部 IPv4 与 hostname），落 `runtime/certificates/console.{crt,key}`，只读挂载进容器；证书缺失时自动退化为仅 HTTP。用户可替换为内网 CA 签发的同名文件后 `docker compose up -d web` 生效 |
| PostgreSQL | 5432 | 仅绑定 127.0.0.1 |
| Valkey | 6379 | 仅绑定 127.0.0.1 |
| Caddy Admin | Unix Socket | /var/run/caddy/admin.sock |
| 容器运维 sidecar | Unix Socket | containeropsd 仅监听共享卷内 `/run/containerops/containerops.sock`（API 侧经卷挂载为 `/app/runtime/containerops/containerops.sock`），不暴露 TCP；docker.sock 仅该组件挂载 |
| 业务代理 | 默认 80/443，站点端口按发布结果精确放行 | 安装时放行 80/443 与 `--site-ports` 显式初始端口；后续 Web 发布通过带 HMAC 的 hostctl 通道自动提交实际监听 TCP 端口的 runtime+permanent 放行，无需再手工执行 firewall-cmd，也不会自动删除历史规则 |

### 网关低端口与 82 端口

- gateway 容器仅以 `user: "0:0"` 进入 `/usr/local/bin/wdsp-gateway-bind`，入口完成降权后执行 Caddy；
  Compose 保持 `cap_drop: [ALL]`、`no-new-privileges:true`，只补入
  `NET_BIND_SERVICE, SETUID, SETGID, SETPCAP`。不得通过修改宿主机
  `net.ipv4.ip_unprivileged_port_start` 规避低端口权限。
- `deployment/docker-compose.stage5.yml` 的演示 HTTP 站点由 Caddy 直接监听容器 82 端口，
  默认映射为 `82:82`；`GATEWAY_SITE_HTTP_PORT` 只覆盖宿主机侧端口。完整离线包的生产 gateway
  使用 host 网络，82 由站点发布配置直接监听；发布时由 hostctl 自动提交 `82/tcp` 的 runtime+permanent 精确放行。
- 升级或回滚重建 gateway 时必须同次重建 `network_mode: service:gateway` 的 netmgrd，避免其继续附着
  已删除容器的网络命名空间。`ops/upgrade/apply.sh`、`rollback.sh` 与 Web 升级执行器均遵守该约束。

### 完整离线升级（Compose、宿主单元或基础设施变更）

本类变更不能使用只替换应用镜像的增量包，须使用统一的全量编排升级介质 `jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz`（内嵌单行 Base64 `manifest.sig` 与紧凑 `files_manifest_sha256`，并附外部 `.sha256`、`.sig` 及 `.sh` 独立启动脚本）。单节点支持 **Web 系统升级页面** 与 **CLI** 两种入口；HA 集群全量升级当前仅通过 CLI 执行。

#### 方式一：Web 管理端全量编排升级（单节点，需 v2 执行器）

1. **前置条件（一次性引导）**：宿主机已部署 `protocol_version >= 2` 升级执行器（新安装或完成过一次 CLI `update-full` 后自动具备）；宿主机 `jiuzhang-upgrade-capabilities.timer` 每 2 分钟无锁刷新 `upgrade-executor/capabilities.json`（仅暴露协议版本、能力列表与磁盘剩余空间，不暴露宿主机绝对路径）。
2. **分片上传与人工确认**：在「系统升级」页面上传 `jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz`（支持分片断点续传与单遍流式验签）；`update-full` 强制禁止“上传后立即执行”，须通过预检并在维护窗口确认后手动触发。
3. **备份复用与独立核验**：管理 API 创建并验证 FULL 加密备份后，将 `existing_backup_id` 写入任务单；宿主机执行器先以 `O_NOFOLLOW` 将升级包拷贝到 root 专用 `0700` 工作目录再流式验签（杜绝 TOCTOU），通过 1:1 文件双射校验后解包到 `releases/<version>-<ts>/`，再由新 release 的 `apply.sh --full --existing-backup-id <id> --skip-executor-reinstall` 独立查询 PostgreSQL `backup_jobs` 与磁盘文件 SHA-256 复核备份真实性。
4. **安全切换与执行器无死锁自更新**：
   - `gateway-rules/current` 软链切换与 `sidecars` 权限收敛严格延后到 `.upgrade-state.env` 落盘且 WAL 事务日志进入 `SWITCHING` 之后执行；
   - 全组件重建并通过服务探针 + 10 秒稳定性观察、`check.sh --strict-clickhouse-network` 与 `install-hostctl.sh --strict` 后，执行器写入提交屏障（`COMMITTING`），依次幂等完成 `current` 软链切换、归档旧 `compose-overrides.d`、调用 `install-executor.sh --no-start-service` 原子替换新 inode 并 `daemon-reload`（**绝不 `start/restart jiuzhang-upgrade-executor.service`**），最后先落盘终态 `results/<job_id>.json` 再清理事务日志。
   - 若执行器自更新或新二进制 `--write-capabilities` 冒烟失败，系统会恢复旧执行器文件并记录非致命告警 `EXECUTOR_SELF_UPDATE_WARNING`，**绝不回滚已健康的业务容器**；管理员可按指引在宿主机补执行一次 `install-executor.sh`。
5. **崩溃/断电自愈（WAL 2PC）**：宿主机启用 `jiuzhang-upgrade-recovery.service`（`After=docker.service`，调用 `jiuzhang-upgrade-executor --recover`），开机自动按 `HOST_STATE_DIR/state/active-tx.json` 收敛：
   - `PREPARING`：还原预变更快照、清理半成品 release 槽位，写入 `FAILED/EXECUTOR_INTERRUPTED`（`rollback_status: "NOT_NEEDED"`）；
   - `SWITCHING`：调用 `rollback.sh --yes --skip-executor-reinstall` 自动回滚镜像、数据库新增迁移、卷权限与 `hostctl`，写入 `SUCCEEDED`（或回滚失败时归档 `failed-tx-<id>.json` 防止重启死循环）；
   - `COMMITTING`：只向前幂等补齐 `current` 切换、执行器自更新与结果文件落盘，避免对已健康新版本误回滚。

#### 方式二：CLI 命令行离线升级（一次性引导、HA 节点或离线运维）

交付目录包含 `jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz`、`.sha256`、`.sig` 以及同名 `.sh` 独立启动脚本。
启动脚本内嵌固定发布公钥，先验签和安全解压原始归档，再执行升级；无需先解开未验签归档寻找脚本。
以实际目录替换下列占位符，不需要手工填写镜像名或 `--new-compose-file`：

```bash
sudo bash jiuzhang-wdsp-update-full-X.Y.Z-amd64.sh \
  --package "$PWD/jiuzhang-wdsp-update-full-X.Y.Z-amd64.tar.gz" \
  --current-release /path/to/jiuzhang-wdsp-offline-旧版本-amd64
```

- 必须是 Linux root、Docker Compose 与 systemd 环境；API 地址从旧 Compose 实际发布端口读取，也可用
  `--api-url` 显式覆盖。管理员密码和图形验证码按需交互输入，不要把密码写进命令行。
- 先检查真实组件健康并创建、验证 FULL 加密备份；备份失败不加载或切换镜像。健康检查读取 Caddy Admin
  的真实 listeners，不再默认探测开发端口 18080。
- 一次重建 `api/web/gateway/netmgrd/logrotator/containerops`（以及 Compose 声明的 `mirrorcap`/`tproxyd`/`havipd`），逐个核对镜像 ID、Running/Healthy、实际探针与 10 秒稳定性；
  sidecar 先清理自身旧容器再重建，不删除命名卷。已显式启用 PCAP / HA-sync 时才把 `pcapd` / `hasyncd` 纳入同次升级。
- 新 release 复用原 `.env` 和 `runtime`，保留原证书、授权、数据库、命名卷及全部旧镜像 ID。
  完整升级持有既有宿主执行器互斥锁，不能与 Web 升级并发切换镜像；回滚同时恢复旧 release 的执行器配置（由宿主执行器内部触发回滚时传入 `--skip-executor-reinstall` 防 systemd 死锁）。
  `current` 只在容器、数据库迁移、hostctl 和升级执行器检查全部通过后原子切换。
- 启动或健康检查失败自动恢复原镜像，并按升级前记录逐步回退本轮新增迁移；不会猜测迁移版本。
  自动回滚不默认恢复 FULL 备份。确需覆盖升级期间业务数据时，须另用
  `rollback.sh --restore-backup` 明确确认，不能把数据恢复静默混入普通回滚。
- `--allow-unsigned` 只用于隔离验证且只接受 `delivery_mode=development`、未签名包；不能用于正式包。
- 本机脚本、容器或 mock 验收不能替代目标 openEuler/兆芯主机的安装、old→new→old→new、真实 firewalld
  与服务器外部客户端访问。未执行这些项目时必须记录 `NOT_RUN`，不能以构建或签名通过代替。

## 数据目录

```text
runtime/
├── configs/       # 配置文件
├── certificates/  # 证书文件
├── logs/          # 日志文件
├── reports/       # 报表文件
└── backups/       # 备份文件
```

## 安全要求

1. PostgreSQL 和 Valkey 仅绑定 127.0.0.1；
2. Caddy Admin API 仅通过 Unix Socket 访问；
3. 管理端默认只监听内网；
4. 生产环境必须使用 HTTPS；
5. 定期备份 `runtime/` 目录和数据库；
6. `/var/run/docker.sock` 仅允许 containerops sidecar 挂载，严禁挂进 api/web/gateway 等任何其他容器。

## 容器运维通道（containerops sidecar）

管理面的容器级运维能力（组件状态/日志查看、白名单内服务重启、锁定镜像更新）经独立
sidecar 提供，**API 容器不直接持有 docker.sock**：

- **拓扑**：API → 共享 Unix Socket 卷（stage5 为 `stage5-containerops`，离线生产包为
  `containerops-data`，API 侧挂载点 `/app/runtime/containerops`）→ containerops sidecar →
  `/var/run/docker.sock`。sidecar 为全栈唯一挂载 docker.sock 的组件，以
  `network_mode: none` 运行、不暴露任何 TCP 端口；详见
  [docs/CONTAINER_OPS_DESIGN.md](CONTAINER_OPS_DESIGN.md)。
- **白名单**：sidecar 只运维 `CONTAINEROPS_PROJECT` 指定的 compose 项目内、且命中
  `CONTAINEROPS_ALLOWED_SERVICES` 的服务（双重校验，fail-closed）；sidecar 自身
  永远不可经通道操作。
- **docker 组 gid**：sidecar 镜像以非 root（uid 1000）运行，访问 docker.sock 的属组
  gid 由 compose `group_add: ${CONTAINEROPS_DOCKER_GID}` 注入；安装期执行
  `bash ops/install/prepare-containerops.sh -e .env` 自动探测写入（缺省 0 适配
  Docker Desktop/root-owned 场景）。
- **镜像更新纪律**：update 只接受显式锁定镜像引用，拒绝 `latest` 与任意 tag；
  数据类容器仅允许同大版本补丁更新；API 自身不允许经本通道 stop/update
  （其版本升级走宿主机升级执行器）。
- **不可用口径**：裸机 systemd 形态无 docker.sock，容器运维不可用，管理面接口返回
  503 降级并隐藏入口，不伪造容器状态。

## 授权导入与管理

系统采用厂家离线签发的授权文件（`.lic`）门控，机制详见
[docs/LICENSE_DESIGN.md](LICENSE_DESIGN.md)。**无有效授权时全系统锁定**（仅登录与授权管理可用），
网关进入数据透传（不检测不防护）。操作流程：

1. **安装期自动采集指纹**：`ops/install/install.sh` 在启动服务前自动执行
   `ops/lib/fingerprint.sh`，将宿主机指纹写入 `<安装根>/runtime/license/host_fingerprint`
   并只读挂载进 api 容器；采集失败仅告警不中断，可事后执行
   `bash ops/lib/fingerprint.sh` 核对（`--json` 查看采集明细）后手动补齐该文件。
2. **查看本机指纹**：登录管理界面 →「授权管理」页查看并复制本机指纹
   （或调用 `GET /api/v1/license/status`）。
3. **报厂家签发**：将指纹串（含 `sha256:` 前缀）与客户信息提供给厂家，
   厂家授权中心离线签发 `.lic` 文件回传。
4. **导入授权**：「授权管理」页上传 `.lic` 完成导入。导入即时生效：
   字段校验失败返回 400、验签失败 422、指纹不匹配 409；
   导入新授权自动取代旧授权（旧记录置 SUPERSEDED，历史可查）。
5. **到期/失配行为与恢复**：
   - 授权到期（服务端每 60 秒复核，按日判定含当天）或宿主机指纹失配（换机/换网卡/重装系统）
     → 系统回到锁定态，网关自动切换为透传（guard 事件/全量访问日志停止、真实 IP 头消失，
     Caddy access.log 照常）；管理面提示授权无效并产生 `LICENSE_INVALID` 告警（CRITICAL），
     到期前 7 天另有 `LICENSE_EXPIRING_SOON`（HIGH）预警；
   - 恢复方式：续期或换机重签后导入新 `.lic`，授权恢复有效即自动重新发布正常防护配置，
     无需重启服务。
   - 注意：离线场景产品侧无法感知厂家吊销，已签发授权在到期前持续有效（见设计文档声明）。

## 运维控制台（设备本地/SSH 受限后台）

硬件服务器交付形态提供定制运维后台：专用账号登录后进入**白名单命令界面**，只能执行预设运维命令，
不暴露系统 shell。

**安装**（需 root，推荐 Ubuntu 22.04+，RHEL 系经 nmcli 支持）：

```bash
sudo ops/console/install-console.sh
# 输出一次初始口令（仅打印一次，请立即记录）
```

安装后：`jiuzhang-ops` 用户的登录 shell 即控制台（SSH/TTY 登录 → 输入控制台账号口令 → 进入 REPL）。

**命令集**：

| 命令 | 说明 |
|------|------|
| `show sysinfo` | CPU / 内存 / 磁盘信息 |
| `show network` | 网口、地址、路由、DNS |
| `set mgmt-ip <网口> <IP/前缀> [网关]` | 设置管理地址 |
| `set route add <目的/前缀> via <网关> [dev <网口>]` / `set route del <目的/前缀>` | 静态路由增删 |
| `set dns <IP1> [IP2]` | 设置 DNS |
| `ping <主机>` | 连通性诊断 |
| `passwd` | 重置控制台密码 |
| `help` / `exit` | 帮助 / 退出 |

**安全设计**：客户只持有专用账户 `jiuzhang-ops`（SSH/TTY 登录），**root 口令无需交付**；
SSH 侧对该账户强制 `ForceCommand` 进控制台并禁用转发/sftp（任何会话通道都落进白名单 REPL）；
账号口令 bcrypt 存于 `/etc/jiuzhang/console.yaml`（0600，无默认口令）；连续 5 次认证失败退出；
所有命令参数白名单校验（IP/CIDR/网口名/主机名严格解析），输入绝不交 shell 执行；
网络变更经 sudoers 精确放行的唯一 root 入口 `ops/console/netapply.sh`（netplan 落地、先备份原配置）；
登录与每条命令写审计（优先 syslog tag `jiuzhang-console`，客户无权清除；兜底 `/var/log/jiuzhang-console.log`）。

## 系统控制（重启/关机/恢复出厂）

管理控制台「系统运维 → 系统控制」支持重启、关机、恢复出厂三个动作。API 容器为
`read_only` + `cap_drop ALL`，不能执行主机命令，因此采用**标志文件执行通道**：
API 校验通过后仅往 `runtime/hostctl/` 写入 `<action>-<unixts>-<requestid>.json`
标志文件（含操作人、requestID、延迟秒数），实际执行由宿主机完成。

**执行依赖**：宿主机 systemd path 单元 `jiuzhang-hostctl.path` 监视
`<安装根>/runtime/hostctl/*.json`，命中即触发 `jiuzhang-hostctl.service`
（`Type=oneshot`，调用 `ops/system/hostctl-exec.sh`）。单元由 `ops/install/install.sh`
自动安装（systemd 可用且 root 时；单元模板在 `deployment/systemd/`，安装时渲染安装根路径）。
执行脚本先将标志文件改名为 `.done` 防重复触发，再写 syslog（tag `jiuzhang-hostctl`）、
按 `delaySeconds`（默认 3s，上限 60s）延迟后执行。

**无 systemd 环境**（容器、macOS 开发机等）：可手工执行处理标志文件：

```bash
# 试跑（只打印将执行的动作，不真正执行）
ops/system/hostctl-exec.sh --dry-run
# 实际执行
sudo ops/system/hostctl-exec.sh
```

**恢复出厂 = 清空全部数据**：删除 compose 命名卷（postgres-data/valkey-data/runtime 等）、
清空 `<安装根>/runtime/` 数据子目录（含**授权 license**），随后 `compose up -d` 并等待
API 健康；执行后系统回到首次安装完成前的状态，需重新初始化三权账号。
实现为 `ops/system/factory-reset.sh`，执行前请确认已备份。

## 备份与恢复

备份与恢复脚本及流程见 `ops/backup/create.sh`、`ops/restore/restore.sh`；恢复演练编排见 `deployment/docker-compose.restore-test.yml`。

## 升级

升级交付物口径与前台升级流程见 [docs/UPGRADE_PACKAGE_POLICY.md](UPGRADE_PACKAGE_POLICY.md)；宿主机升级执行器的安装、就绪标准与中断/超时语义见 [docs/HOST_UPGRADE_EXECUTOR.md](HOST_UPGRADE_EXECUTOR.md)。

## 附录：双节点高可用（HA）部署与验证

双节点 Active-Active 方案设计见 [docs/HA_TWO_NODE_DESIGN.md](HA_TWO_NODE_DESIGN.md)
（拓扑/数据同步矩阵/脑裂处理/风险边界）。其最小落地形态已提供可运行的 lab 编排：

- 编排：`deployment/ha-lab/docker-compose.ha-lab.yml`（Caddy 前置 LB `least_conn`+被动健康检查、
  双网关节点 gw-a/gw-b、共享 PostgreSQL/Valkey、单管理面、testorigin 源站；
  端口与卷约定见文件头注释，生产主从/哨兵形态见设计文档 §3）；
- 验证：`test/ha/ha-lab-verify.sh`（方案 §6 的 S1-S5 场景自动化：配置一致性、
  跨节点共享计数、故障摘除与恢复、发布中故障、管理面中断）。

```bash
# 启动（仓库根目录）
docker compose -f deployment/ha-lab/docker-compose.ha-lab.yml up -d --build
# 全量验证（约 15-20 分钟；可 --scenario S2 单跑）
bash test/ha/ha-lab-verify.sh
# 清理
docker compose -f deployment/ha-lab/docker-compose.ha-lab.yml down -v
```

生产部署差异（lab 简化项与发布通道缺口）如实记录在编排文件头注释与设计文档 §5 实测注记，
其中关键一项：节点唯一 `gateway_node`/心跳周期当前由 lab 的 nodepatch 工具在每次发布后
逐节点补丁（发布扇出为同构配置，按节点注入属后续工程）。

### 次要节点 Caddy Admin API 暴露面与加固

发布扇出（`PATCH /api-security/nodes/{id}` 登记 `admin_addr` 后）经次要节点 Caddy Admin API
`/load` 下发配置，部署时须遵守：

- **风险认知**：Caddy Admin API **无鉴权**；`admin_addr` 为 `http://` 时发布载荷明文过网，
  载荷含身份盐、文件签名/扫描验证密钥、站点证书私钥等密钥材料，同网段监听者可窃取密钥
  并获得配置面写入能力。
- **已有校验**：登记仅接受 unix socket 或内网地址（主机名全量解析、任一公网/保留地址即拒绝），
  拨号时 DNS 重解析复检防重绑定（`server/internal/gatewayconfig/caddyclient.go`）。
- **生产纪律**：主节点本机 Admin API 保持 Unix Socket、不暴露 TCP（项目红线；次要节点 http(s)
  管理地址为发布扇出的受控例外）；生产应使用 `https://`（内部 PKI 证书）；次要节点 Admin 端口
  绑定管理网卡、不随业务网卡暴露；防火墙白名单仅放行管理面主机到该端口，默认全拒；
  ha-lab 形态（admin_addr 登记为共享卷 unix socket 路径、业务端口一律绑 127.0.0.1）仅限单机实验，
  跨机生产部署才涉及 http(s) 管理地址、必须按本条纪律收敛暴露面。
  风险分析与设计依据见 [docs/HA_TWO_NODE_DESIGN.md](HA_TWO_NODE_DESIGN.md) §8.1。


## 请求 PCAP 取证（可选，默认关闭）

该能力用于按真实请求关联和派生原始 PCAP，不是 WDSP 内部数据流监控，也不复用网络诊断的
临时抓包任务。普通访问日志、敏感字段和审计流向图无需启用 PCAP；只有需要原始包证据时才
显式启用。TLS、HTTP/2/QUIC或无法唯一关联的流量必须如实降级，不从时间窗猜测请求归属。

### 系统管理员启停

在“系统管理 → 系统控制 → PCAP 取证采集”中，只有 `SYSTEM_ADMIN` 且具备
`request_pcap.capture_control` 权限的账号可以启停。首次开启必须明确网卡、逗号分隔端口、
SSD 热目录和 SAS 温目录，不能默认全接口或全端口采集。页面显示宿主返回的
`DISABLED / PENDING / ENABLED / FAILED` 状态，指令受理不等于已开启，失败不能显示为开启。

- 开启：管理面保存非秘密采集范围，写入独立 v3 HMAC 指令；hostctl 验签后准备受限目录，
  更新独立控制配置，不修改原 `.env`，再等待 API 与签名公钥授权就绪后启动 `pcapd`。
- 应用新存储挂载时 API 会短暂重建，页面需等待健康检查恢复，不要连续点击开关。
- 关闭：先停止 `pcapd`，再更新管理面配置。关闭状态本身持久化，防止重启后意外恢复采集；
  不删除历史证据，历史证据仍按保留期、完整性、独立权限和单次下载授权处理。
- 安全管理员/审计管理员的证据读取、核验和下载权限不包含启停权限；管理员操作记录高风险审计。


### 容器部署

安装时同时指定网卡、明确端口、SSD热目录和SAS温目录：

```bash
sudo bash ops/install/install.sh \
  --enable-pcap \
  --pcap-iface eth0 \
  --pcap-ports 80,443 \
  --pcap-hot-dir /srv/jiuzhang-ssd/pcap \
  --pcap-warm-dir /srv/jiuzhang-sas/pcap
```

- 只捕获明确列出的端口，不接受端口区间，不默认开启混杂模式，不新增TCP管理端口。
- 安装器创建受限热/温目录，生成 `COMPOSE_PROFILES=request-pcap` 和对应挂载配置。
  未传 `--enable-pcap` 时默认Compose不含pcapd服务，也不生成证据私钥。
- API私有密钥目录为 `runtime/pcap-private`；节点只读挂载 `runtime/pcap-public`。
  节点不持有证据私钥或管理面主密钥。私钥文件由现有主密钥加密，不能通过备份明文导出。
- 默认证据保留24小时、热层15分钟、公钥授权24小时并定时续签；SAS迁移限速32MiB/s，
  热/温盘最低剩余空间10%。这些默认值不是大流量容量承诺，必须按实测调整。
- 使用 `findmnt -T <目录>`、实际盘阵信息和业务包长分布确认挂载位置。不要仅凭目录名判断
  SSD/SAS，也不要把系统盘某个目录误当成独立数据盘。

手动启用或扩容时，管理面容器内路径固定为 `/app/runtime/pcap-hot`、`/app/runtime/pcap-warm`、
`/app/runtime/pcap-private/private.key` 和 `/app/runtime/pcap-public`；宿主路径由
`REQUEST_PCAP_HOT_DIR` / `REQUEST_PCAP_WARM_DIR` 绑定。切勿把宿主物理路径直接当作容器内路径。
启用前需显式创建目录并确保API与pcapd的专用UID可访问；已有配置修改后重建对应服务。

### 裸机部署

裸机网关包同时包含 `jiuzhang-pcapd`、受控systemd单元及独立安装器。只有显式执行下列命令
才安装并启动持续抓包：

```bash
sudo bash gateway-linux-amd64/install-pcapd.sh \
  --package gateway-linux-amd64.tar.gz \
  --iface eth0 --ports 80,443 \
  --hot-dir /srv/jiuzhang-ssd/pcap \
  --warm-dir /srv/jiuzhang-sas/pcap \
  --node gateway-poc-01
```

管理面需使用相同节点ID，并把私钥/公钥目录分别配置为 `/var/lib/jiuzhang/pcap-private` 与
`/var/lib/jiuzhang/pcap-public`。正式包必须通过Ed25519验签和SHA-256检查；`--allow-unsigned`
只允许开发自验包。服务只保留 `CAP_NET_RAW`，不以 `privileged` 方式运行。

### 核验、下载和轮换

在访问日志详情的“PCAP证据”区域查看真实关联与完整性。核验需理由；下载需独立权限、理由和
当前账号密码，授权60秒内、当前用户当前会话、只能使用一次。下载前再次检查完整性、包范围、
保留期和丢包/截断状态。连接级证据可能含同连接其他请求，下载前必须确认授权范围。

密钥轮换接口为 `POST /api/v1/request-pcap/keys/rotate`，权限 `request_pcap.manage`，需理由和
密码二次确认。轮换保留历史证据解封能力并签发新公钥，不替换节点发布信任根。普通核验、下载、
轮换均记录操作审计；下载中断或完整性失败不能记为成功。

### 容量与性能验收边界

代码测试只能证明加密、关联、权限、迁移一致性与降级行为，不能证明SAS可承受指定业务流量。
生产启用前须在目标物理SSD+SAS上执行PCAP OFF/ON配对压测，记录实际RPS/PPS、包长分布、
TLS及HTTP协议比例、CPU/RSS、丢包、磁盘吞吐、IOPS、await、fsync、迁移积压及WAF P95/P99。
至少72小时组合长稳不能用短时峰值测试替代。达不到容量目标时应缩小抓包范围、增加盘阵或
独立证据存储，不得以静默丢包冒充全量证据。
