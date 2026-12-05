# 九章 WDSP 问题修复与新功能按日统计（2026-11-16 至 2026-11-25｜原子级明细版）

> **统计与核验截止时间**：2026-11-25 22:57（CST）
> **数据来源**：仓库全部 Git 提交与发布标签（`wdsp-v1.4.0` ～ `wdsp-v1.15.0` 及分支补丁）、`CHANGELOG.md`、`UPGRADE_INCIDENT_2026-11-17.md` 及生产服务器 `47.93.143.94` 实机验收记录。
> **口径说明**：本版延续**原子级独立缺陷 / 审计编号 / Bug 编号逐条拆列口径**（1 个独立问题点或审查编号 = 1 项），并对跨分支重复提交严格去重；`v1.11.1`、`v1.12.0`、`v1.13.0`、`v1.13.1`、`v1.14.0`、`v1.15.0` 已全部完成提交、打标签并推送至 `origin/main`，且均已在生产服务器 `47.93.143.94` 完成实机升级与公网验收。

---

## 一、总览统计

- **修复问题总计：256 个**（已全部修复、提交并推送至 `origin/main`）
  - 截至 `v1.10.0`：202 个（11-16 ～ 11-19 共 142 个 + `v1.10.0` 共 60 个，含全部 39 个 `B2–B12` 契约审查编号）；
  - `v1.11.0`（11-23 ～ 11-24）：39 个（11-23 16 个 + 11-24 23 个）；
  - `v1.11.1`（11-24 晚间生产实机缺陷修复）：5 个；
  - `v1.13.0`（11-25 凌晨）：5 个；
  - `v1.13.1`（11-25 上午应用详情配置页签重构与缺陷/单测修复）：3 个；
  - `v1.15.0`（11-25 晚间 Coraza 审计默认动作与攻击类型归一化修复）：2 个。
- **新增功能总计：50 个**（已全部实现、提交并推送至 `origin/main`）
  - 截至 `v1.10.0`：26 个；`v1.11.0`：10 个；`v1.12.0`（11-24 晚间）：2 个；`v1.13.0`（11-25 凌晨）：7 个；`v1.14.0`（11-25 中午）：1 个；`v1.15.0`（11-25 晚间）：4 个。
- **全部事项合计：306 项**（**306/306 均已提交并推送至远端**，工作区无未提交业务改动）

### 按天汇总表

| 日期 | 对应版本 / 提交来源 | 修复问题 | 新功能 | 当日合计 |
|---|---|---:|---:|---:|
| **2026-11-16** | `v1.4.0` + 离线安装分支 `5503f06` | **5** | **11** | **16** |
| **2026-11-17** | `v1.5.0` | **5** | **4** | **9** |
| **2026-11-18** | `v1.6.0` / `v1.6.1` / `v1.7.0` / `v1.7.1` / `v1.7.2` / `v1.8.1` + 打包提交 | **19** | **4** | **23** |
| **2026-11-19** | `v1.9.0` / `v1.9.1`（专项安全审计大修，359 文件） / `v1.9.2` | **113** | **3** | **116** |
| **2026-11-20** | 无独立提交（分支连续开发，并入 11-23 `v1.10.0`） | **0** | **0** | **0** |
| **2026-11-21** | 无独立提交（分支连续开发，并入 11-23 `v1.10.0`） | **0** | **0** | **0** |
| **2026-11-22** | 无独立提交（分支连续开发，并入 11-23 `v1.10.0`） | **0** | **0** | **0** |
| **2026-11-23** | `v1.10.0`（60 修 / 4 功）+ `v1.11.0` 首日项（16 修 / 5 功） | **76** | **9** | **85** |
| **2026-11-24** | `v1.11.0`（23 修 / 5 功）+ `v1.11.1`（5 修）+ `v1.12.0`（2 功） | **28** | **7** | **35** |
| **2026-11-25** | `v1.13.0`（5 修 / 7 功）+ `v1.13.1`（3 修）+ `v1.14.0`（1 功）+ `v1.15.0`（2 修 / 4 功），均已推送并实机升级 | **10** | **12** | **22** |
| **合计** | **`wdsp-v1.4.0` ～ `wdsp-v1.15.0`（全部已提交推送）** | **256** | **50** | **306** |

### 去重与归属规则

1. **跨分支严格去重**：
   - `5503f06`（11-16 `codex/wdsp-1.3.0-offline-installer-fix` 离线安装预加载镜像）与 `49bd7cc`（11-18 `main` 同一修复）合并计 **1 项**（归属首次修复日 11-16）；
   - `e902022`（`v1.7.2` 上传 10 分钟超时放宽）与 `6fca94f`（`v1.8.1` 合并发布）合并计 **1 项**（归属 11-18）。
2. **杂项不计入**：纯版本/变更日志发布提交（`chore(release)`）、仓库初始化 `README.md` 单行提交（`ee9cc95`）及删除本地残留编译产物 `server/api` 不计入问题或功能数。
3. **日期归属**：已提交项按 Git 提交日期归属；未提交的正在修复/开发中项按改动文件实际修改日期归属到 **11-23** 或 **11-24**。

---

## 二、逐日明细

---

### 2026-11-16（修复问题 5 个，新功能 11 个）

> 对应提交：`5503f06`（`codex/wdsp-1.3.0-offline-installer-fix`）、`f4832d0`（`wdsp-v1.4.0`）。

#### 修复问题（5 个｜均已修复）

1. **[已修复]** 离线安装脚本在 `compose up` 前未先加载并核验离线包内打包镜像导致启动失败（`5503f06`；11-18 `49bd7cc` 同步至主干，已去重计 1 项）。
2. **[已修复]** 云 API 远程观测跨批次与多实例事件配对不准确（`v1.4.0`）。
3. **[已修复]** 云 API 观测重复调用复用及节点平均耗时计算口径偏差（`v1.4.0`）。
4. **[已修复]** 云 API 远程观测隐私边界修正，确保不传输原始请求体（`v1.4.0`）。
5. **[已修复]** 事件持久化测试中异步落盘与读取竞态导致偶发失败（`v1.4.0`）。

#### 新增功能（11 个｜均已交付，来自 `v1.4.0`）

1. **[已交付]** 云 API 观测与 Kafka/ClickHouse 事件总线（Kafka 事件总线、Observation Receiver、Java 本地采集器、ClickHouse 投影及部署编排）。
2. **[已交付]** 数据流拓扑可视化（系统间 API 调用与敏感字段轨道、应用/实例双视图、条件筛选、上下游下钻、自适应画布及全屏模式）。
3. **[已交付]** API 资产价值与规范治理增强（应用资产价值、响应 Schema、专项报告调度、参数格式候选、用途分类、路径/响应/鉴权规范审计与防公式注入 CSV 导出）。
4. **[已交付]** 业务弱点检测与接口组限速（凭据传输、服务器信息泄露、对象枚举、流程偏离检测与整改复测；接口组管理及凭据/可信租户/动作/接口组限速）。
5. **[已交付]** 应用级风险策略覆盖与同设备多账号群控观察（趋势与主体明细，只观测不直接封禁）。
6. **[已交付]** 文件与数据安全检测及溯源水印（文本/JSON/XML 及 DOCX/XLSX/PPTX 敏感识别、魔数检查、OOXML 签名恢复、内容指纹关联与内联 HTML 水印）。
7. **[已交付]** 响应侧敏感安全深化（JSON/XML/text/SSE 值级敏感观测、响应采样、gzip/br 有界解压重编码、AES-256-GCM 加密、HMAC 映射及授权恢复）。
8. **[已交付]** 身份手工封禁与解封（管理 API、独立权限、审计、发布/回滚、前端操作及网关保护地址/白名单前优先 403 拦截）。
9. **[已交付]** 漏洞情报提醒（PHP 场景 NVD 同步与 JSON 导入、订阅聚合提醒、应用技术栈手动映射）。
10. **[已交付]** AI 安全运营与大模型防护能力（API 安全 Agent、运营反馈、连续失败熔断；大模型输入输出策略、Prompt 注入、内容、PII 与 Token 预算检测）。
11. **[已交付]** 容器运维通道（`containerops`）与合规工程底座（数据库兼容性、Kafka/ClickHouse 部署模板、第三方许可与 CycloneDX/SPDX SBOM）。

---

### 2026-11-17（修复问题 5 个，新功能 4 个）

> 对应提交：`52c6206`、`56cf70d`（`wdsp-v1.5.0`）。

#### 修复问题（5 个｜均已修复）

1. **[已修复]** Caddy 网关在 `cap_drop=ALL`、`no-new-privileges` 及宿主机低端口阈值 1024 下无法直接监听 82 等低端口（新增可审计启动降权器 `wdsp-gateway-bind` 以 UID/GID 1000 运行并仅保留 ambient `NET_BIND_SERVICE`）。
2. **[已修复]** 配置发布冒烟验证误依赖 Bot 墓碑端点，导致 Bot 未配置或 `RELEASED` 时发布失败（改为独立精确 HMAC 端点 `/_wdsp/internal/v1/publish-smoke`）。
3. **[已修复]** 完整包升级缺少显式 `--new-compose-file` 支持导致跨 Compose 结构升级受阻。
4. **[已修复]** 旧镜像回滚缺少一次性 legacy 配置，且 `gateway` 与 `netmgrd` 未同次重建引发协同异常。
5. **[已修复]** 升级 retag 前未校验镜像与 Compose 启动契约一致性，存在错误镜像覆盖风险。

#### 新增功能（4 个｜均已交付，来自 `v1.5.0`）

1. **[已交付]** 复杂对象授权组合关系（`OWNER` 与 `SHARED_WITH` 的 `ANY_OF` 组合，贯通向导、快照发布、网关决策、能力门与回滚校验）。
2. **[已交付]** 身份风险策略 `CHALLENGE` 处置（由 Bot 步骤消费请求内待挑战事实，仅实际下发挑战页时记录 `challenged`，发布能力门阻止旧网关误载）。
3. **[已交付]** 数据流 Trace 证据关联与内外网边界识别（按独立业务系统展示 API 调用与敏感字段，依据地址范围和来源证据标注内外网边界及未知态）。
4. **[已交付]** 完整运行包纳入 `containerops` 镜像，正式模式强制 Ed25519 签名、内容扫描、哈希与 RPM 校验。

---

### 2026-11-18（修复问题 19 个，新功能 4 个）

> 对应提交：`7986947`（`v1.6.0`）、`e97bd4e`（`v1.6.1`）、`3a9f5ec`（`v1.7.0`）、`239a689`、`49bd7cc`（已与 11-16 `5503f06` 去重）、`debb439`（`v1.7.1`）、`e902022`（`v1.7.2`）、`6fca94f`、`303e35c`、`fa160f9`（`v1.8.1`）。

#### 修复问题（19 个｜均已修复）

1. **[已修复]** 完整升级未覆盖全部变更组件/hostctl 单元/已启用 PCAP 数据面，且备份未验证即切换目录（`v1.6.0` 新增 `update-full` 独立验签闭环与健康后原子切换 `current`）。
2. **[已修复]** 升级验证把容器 `Created` 状态误判为可用（`v1.6.0` 改为按真实容器镜像 ID、运行状态及 HTTP 探针验收）。
3. **[已修复]** 升级 sidecar 重建非幂等，且失败回滚未按升级前版本精确回退本轮新增迁移（`v1.6.0`）。
4. **[已修复]** Web 声明的站点端口未通过受控宿主通道自动放行，需现场手工执行防火墙命令（`v1.6.0` 接入 hostctl 精确放行）。
5. **[已修复]** 健康检查脚本硬编码猜测开发默认地址与端口（`v1.6.0` 改为从真实 Compose 与 Caddy Admin 动态读取 API 与站点监听端口）。
6. **[已修复]** `containerops` 镜像构建缺少本地 `pcapevidence` replace 目录导致 `go mod download` 失败（`v1.6.1`）。
7. **[已修复]** 完整升级与 Web 宿主执行器未共享互斥锁，存在并发切换镜像风险（`v1.6.1`）。
8. **[已修复]** 升级回滚遗漏恢复原 release 的升级执行器配置（`v1.6.1`）。
9. **[已修复]** 源站详情抽屉直接显示英文原始接口字段名及未中文化的 `ACTIVE`/`DISABLED` 状态（`v1.7.1`）。
10. **[已修复]** 升级包大文件上传继承全局 30 秒读写超时在代理层触发 502（`v1.7.2` `e902022` 归入 `v1.8.1` `6fca94f`，仅上传端点放宽读写期限至 10 分钟，去重计 1 项）。
11. **[已修复]** 证书管理页缺失绑定应用、替换证书和解绑操作，应用详情错误声称后端无绑定 API（`v1.8.1`）。
12. **[已修复]** 超过 100 张证书时反查应用当前绑定证书遗漏（`v1.8.1` 新增 `GET /api/v1/applications/{id}/certificate` 直接查询）。
13. **[已修复]** 替换应用证书后绑定列表仍把旧证书显示为当前绑定（`v1.8.1` 仅保留活动关系）。
14. **[已修复]** 证书绑定/替换/解绑成功后混淆“关系已保存”与“配置已发布”状态（`v1.8.1`）。
15. **[已修复]** `.gitignore` 泛化 `coverage/` 规则误隐藏 `server/internal/coverage` 与 `gateway/dynamic_security/coverage` 真实源码（`v1.8.1` 限定根目录并恢复路由对账）。
16. **[已修复]** Web 升级包上传缺少真实字节/百分比进度反馈，且上传中允许关闭弹窗或修改文件/时机（`v1.8.1`）。
17. **[已修复]** 旧 release 缺少执行器锁目录时完整升级直接中止（`v1.8.1` `303e35c` 自动初始化锁目录）。
18. **[已修复]** Caddy Admin 正常返回空站点对象 `servers={}` 时健康检查误判为网关故障（`v1.8.1` `303e35c`）。
19. **[已修复]** 完整升级检查目标 gateway 启动入口早于 `docker load`，导致新主机备份后误中止（`v1.8.1` `fa160f9`）。

#### 新增功能（4 个｜均已交付）

1. **[已交付]** 请求级审计日志增强与敏感数据流向图（`v1.6.0`：组合筛选、趋势、Trace/Span、真实 TTFB、脱敏头体、去重聚合与真实证据下钻）。
2. **[已交付]** 可选 PCAP 请求级取证体系（`v1.6.0`：Linux AF_PACKET `pcapd`、加密分片、节点授权与密钥轮换、包范围关联、SSD 热/SAS 温分层迁移与到期墓碑、核验与单次限时下载）。
3. **[已交付]** 系统管理员 PCAP 采集受控启停（`v1.7.0`：系统控制页开关与首次配置、独立权限 `request_pcap.capture_control` 仅授 `SYSTEM_ADMIN`、v3 HMAC 宿主执行链与真实状态呈现）。
4. **[已交付]** 双发行版 WDSP 离线安装与保留数据复装（`239a689`：新增 `ops/install/lifecycle.py`、双发行版离线 `.run` 打包安装与 `install.sh --reuse-env` 复装）。

---

### 2026-11-19（修复问题 113 个，新功能 3 个）

> 对应提交：`12900d5`（`v1.9.0`）、`8bfde34`/`1cc3602`/`7bbc910`/`8833fc6`/`af73b06`/`4c9184c`/`88ecad0`（`v1.9.1` 专项安全审计大修，共改动 **359 文件、+16,511 行**）、`7dcfaf0`/`2581b3a`/`9a0fe4f`/`dcc4823`（`v1.9.2`）。

#### 修复问题（113 个｜均已修复）

**A. `v1.9.0` 网关与证书发布修复（2 个）**

1. **[已修复]** 中间件与数据库版本响应头泄露（管理台与业务网关固定删除 `Server`、`Via`、`X-Powered-By`、ASP.NET 及 MySQL/PostgreSQL/Redis/Valkey/ClickHouse 版本头，禁止旧配置或自定义规则恢复）。
2. **[已修复]** 离线部署 Caddy 发布找不到证书 PEM 文件（API 与 gateway 共享 `gateway-certs` 只读卷并在完整升级构建强制验收）。

**B. `v1.9.1` 宿主机升级、hostctl、PCAP 与部署安全加固（`8bfde34`，21 个）**

3. **[已修复]** `[C-01/N-02]` 升级执行器未内嵌信任锚，改为内嵌 Ed25519 发布公钥并在 `docker load` 前 fail-closed 验签，拒收未签名/篡改包。
4. **[已修复]** `[C-01/N-02]` 升级执行器状态与锁目录权限边界不足，迁至 `/var/lib/jiuzhang/upgrade-executor`（`0700 root:root`）并拒绝符号链接父目录与锁文件。
5. **[已修复]** 升级执行器未校验 `version_to` 路径穿越及 `upgrade-services.yml` 不可变性与危险配置字段。
6. **[已修复]** `[C-03/H-01]` `hostctl-exec.sh` 密钥读取与验签不安全，改用 Python `O_NOFOLLOW` 读密钥与常时间 HMAC 验签并移除命令行密钥参数。
7. **[已修复]** `[H-01/H-21]` `hostctl-exec.sh` 缺少持久化防重放与批量消费，新增持久化 `requestID` 防重放、阻断符号链接并支持 FIFO 批量消费。
8. **[已修复]** `install-hostctl.sh` 存在 `chmod 1777` 危险回退及模板替换未按字面量转义。
9. **[已修复]** `[H-02]` `install-pcapd.sh` 在传入 `--allow-unsigned` 时未对篡改签名 fail-closed 拒绝。
10. **[已修复]** PCAP 采集目录白名单过宽且未拦截符号链接组件与非空外部目录，收紧至 `jiuzhang` 专属前缀。
11. **[已修复]** PCAP 宿主状态文件跨次 hostctl 运行易丢失且未合并既有 Compose profiles，统一迁至 `runtime/hostctl/pcap-status.state`。
12. **[已修复]** `[C-04]` 裸机 PostgreSQL 本地认证与 socket 边界过宽，改为 `--auth-local=peer`、私有 socket 目录并收紧裸机备份权限。
13. **[已修复]** `[H-06]` 裸机 `restore.sh` 恢复前未校验 tar 归档（防路径穿越）与 manifest 完整性。
14. **[已修复]** `[H-04/H-21]` 恢复容器 `read_only`、`cap_drop: [ALL]`、非 root 运行配置，移除 Compose 健康检查命令行明文 `valkey-cli -a` 改用 `REDISCLI_AUTH`。
15. **[已修复]** `[H-05]` 升级失败回滚后未归档状态文件导致外层 `update-full.sh` 触发双重回滚。
16. **[已修复]** 非连续编号数据库迁移回滚按差值估算易误退，改为按本轮实际应用数量精确回退。
17. **[已修复]** `[M-O1/M-O4]` 运行时补丁升级 `gateway` 时遗漏联动重建 `netmgrd`，及独立升级启动脚本补齐规范 `#!/usr/bin/env bash` 头。
18. **[已修复]** `.run` 离线包解包未拦截路径穿越/符号链接/SUID 位，且单系统 RPM 目录缺少 `rpms.sha256` 校验。
19. **[已修复]** `install.sh` 强化端口校验、移除外联百度连通性探测并强制绑定校验 manifest。
20. **[已修复]** `[M-O4]` `common.sh` 解析含等号/引号/重复键的 `VALKEY_PASSWORD` 异常、`factory-reset.sh` API URL 错误及 `ops/restore/restore.sh` 未校验 UUID/未用 `jq`。
21. **[已修复]** `[M-O5]` K8s 清单加固 `fsGroup`/`defaultMode`/`--token-file` 及 `wdsp-agent` Dockerfile 非 root 安全加固。
22. **[已修复]** `[M-O6]` `tune-gateway-baremetal.sh` 拒绝非法网卡名并安全引用参数；`netapply.sh` 清理 nmcli 残留路由、校验 netplan 并在生效后才保存。
23. **[已修复]** `[M-O7]` `install-console.sh` 校验用户名合法性并先暂存校验 sudoers；`collect.sh` 扩展 Basic/API Key/CSRF 及混合大小写变量脱敏；`jiuzhang-netmgrd.service` 单元加固。

**C. `v1.9.1` 网关防护管线、L7 内容控制、BOLA 与 GraphQL 加固（`1cc3602`，20 个）**

24. **[已修复]** `[C-07]` 全链路路径规范化不一致导致 `//`、`/.`、`/..` 绕过 Bot 保留命名空间、JWT 选择器与 MachineID 路径绑定（统一 `CanonicalPath`/`CanonicalSegments`）。
25. **[已修复]** `[C-08]` BOLA 与 StrongFlow 因 `//`、`.`、`..` 路径分段错位绕过检测，及 `Method=""` 时未按 `EndpointKey` 过滤方法。
26. **[已修复]** `[C-09]` 跨租户 BOLA（`identityTenant != objectTenant`）在双闸 `PROTECT` 且资格全真时未执行实断拦截。
27. **[已修复]** `[C-10]` `>4 MiB` 与 `1–4 MiB` 截断大请求体绕过 API 动态防护请求与响应控制管线。
28. **[已修复]** `[C-11]` GraphQL DAG 片段展开存在指数级复杂度 DoS（改为记忆化饱和成本计算）。
29. **[已修复]** `[C-11]` GraphQL 片段深度限制、循环检测顺序与别名预扫存在绕过漏洞。
30. **[已修复]** `[C-11]` GraphQL `CostCacheKey` 缺失 `OperationName` 导致多操作文档串用成本缓存。
31. **[已修复]** `[N-01]` 1.9.0 L7 内容控制在响应直通切换前跳过 `response_header` 检查。
32. **[已修复]** `[N-01]` 1.9.0 L7 响应规则覆写网关本地终结响应（如 JWT 401 状态码与响应体）。
33. **[已修复]** `[N-01/M-G3]` L7 `header`/`response_header`/`query`/`cookie` 多值匹配漏检（修复正向任一命中与 `ne` 任一违规即不命中）。
34. **[已修复]** `[H-07]` 多头冲突 `X-Real-IP` 等 IP 伪造未标记 `HeaderInvalid` 并回退直连 IP。
35. **[已修复]** `[H-08]` 携带多凭据可绕过身份手工封禁与风险引擎识别。
36. **[已修复]** `[H-08]` 风险引擎 `MemoryStore` 只读 `State()` 查询淘汰已罚分攻击者记录，且 `ShouldEmit` 缺少有界 LRU 防内存泄漏。
37. **[已修复]** `[H-09]` 含响应改写或合规控制的端点可被 `Range`/`206` 部分响应绕过（剥离 `Range` 并对 `206` fail-closed）。
38. **[已修复]** `[H-10/M-G6]` MachineID chunked `>4 MiB` 无 `content-digest` 请求在 `PROTECT` 下未 413 拒收、未记 `wafActionBlock` 及重放窗 TTL 缺口。
39. **[已修复]** `[H-11]` MCP `PROTECT` 模式下 JSON-RPC batch 数组被放行及 `path_prefix` 路径穿越绕过。
40. **[已修复]** `[M-G1]` 访问日志捕获响应体时未对 `access_token`/`refresh_token`/`id_token`/`client_secret`/`password` 等敏感字段脱敏。
41. **[已修复]** `[M-G2]` 伪造请求头可绕过风险引擎下发的 `CHALLENGE` Bot 挑战。
42. **[已修复]** `[M-G4]` 自动临时封禁洪峰淘汰人工临时封禁记录且本地缓存无上限。
43. **[已修复]** `[M-G5/M-G6]` `MaskCrypto` 缺少 HKDF 子密钥隔离、AAD 绑定与长度定界 HMAC-MAP 防碰撞，及 `APIResponseCapture` 溢写磁盘错误未计数。

**D. `v1.9.1` 网关守护进程 `pcapd`/`tproxyd`/`havipd`/`netmgrd` 加固（`7bbc910`，11 个）**

44. **[已修复]** `pcapd` `RestrictEvidenceWriter` 静默忽略 `setfsgid`/`setfsuid` 失败且切换失败后未恢复原 GID/未校验恢复结果。
45. **[已修复]** `pcapd` `SOL_PACKET` 选项及延迟证据刷盘未使用受限写入者身份。
46. **[已修复]** `pcapd` 证据元数据记忆存在 nil 解引用与并发数据竞争。
47. **[已修复]** `pcapd` 活跃包范围与连接请求映射表无界增长导致内存膨胀风险。
48. **[已修复]** `tproxyd` 未拒绝指向自身监听地址的自环 `OrigDst` 拨号导致连接循环耗尽。
49. **[已修复]** `tproxyd` 未列明 TLS SNI 默认放行透传而非 fail-closed，且未确保 `protect_hosts` 优先于透传白名单。
50. **[已修复]** `[H-13]` `havipd` 配置指纹未变但 `keepalived` 意外退出进入 `FAULT` 后不会自动拉起恢复。
51. **[已修复]** `havipd` 高可用组重命名时未先停止旧实例即启动新实例，且停止进程未升级至 `SIGKILL`。
52. **[已修复]** `netmgrd` 未拒绝超限诊断请求文件，且停止抓包时残留孤儿 PCAP 文件未清理。
53. **[已修复]** `[M-G7]` `netmgrd` 诊断输出截断可能破坏多字节 UTF-8 字符边界。
54. **[已修复]** `netmgrd` 命令执行期间未有界缓冲输出且进程终止定时器存在资源泄漏。

**E. `v1.9.1` 管理面认证、SSRF、自定义规则、网关配置与出站客户端加固（`8833fc6`，20 个）**

55. **[已修复]** `[C-05]` 自定义规则 `Name` 与参数校验缺失导致 SecLang 动作注入及奇数尾反斜杠逃逸漏洞。
56. **[已修复]** `[C-06]` SSRF 防护被 IPv4-mapped IPv6、IPv6 Zone ID、云元数据与回环地址绕过。
57. **[已修复]** `[C-06]` 源站连通性测试接口信任客户端传入 `allow_private` 参数导致内网探测绕过。
58. **[已修复]** `[H-14]` 站点自定义头未拦截 Caddy 占位符外泄与控制字符注入。
59. **[已修复]** `[H-15]` 启用 HTTP→HTTPS 重定向时明文 HTTP 仍下发 `pathRouteEntries` 绕过 308 重定向，且 `StripPrefix` 位于 Guard/WAF 之前导致路径绕过。
60. **[已修复]** `[H-16]` 网关配置落盘未脱敏 `bot_policy.signing_keys` 等密钥且文件权限未收紧至 `0600`。
61. **[已修复]** `[H-17]` `CaddyClient` 自动跟随 307 重定向及 Unix Socket 访问边界加固。
62. **[已修复]** `[H-18]` 主动扫描 `apiscan` 修改 `base_url`/`allowed_paths` 后未自动吊销既有双人审批授权。
63. **[已修复]** `[H-18]` 主动扫描漏洞复测缺少前置守卫且存在假通过误报。
64. **[已修复]** `[H-19]` 修改密码未检查是否与当前密码相同（即使无历史记录或 `HistoryCount=0`）。
65. **[已修复]** `[H-19]` TOTP 验证码在 90 秒窗口内可重放且未精确记录匹配时间步长。
66. **[已修复]** `[H-19]` TOTP Challenge 与登录 CAPTCHA 校验非原子单次消费且存储故障未 fail-closed。
67. **[已修复]** `[H-20]` AI 模型提供方 `allowed_targets` 允许回环与云元数据地址。
68. **[已修复]** `[H-20]` AI 流式对话 SSE 客户端未限制未分帧缓冲与总读取字节数。
69. **[已修复]** `[H-20]` 出站 HTTP 客户端在同主机不同端口或跨协议重定向时未剥离认证头。
70. **[已修复]** `[M-S1]` `APP_ENV` 未做归一化与白名单校验，允许 `"PROD"` 或未知环境名绕过生产安全门禁。
71. **[已修复]** `[M-S2]` `COOKIE_SECURE=true` 时未无条件设置会话 Cookie 的 `Secure` 标志。
72. **[已修复]** `[M-S3]` 用户启用/解锁状态机竞态与用户存储 SQL 守卫缺陷。
73. **[已修复]** `[M-S4]` CSRF 校验非恒定时间、重复签发覆盖在途 Token 及 HTTPS 请求未拒绝 HTTP Origin。
74. **[已修复]** `[M-S5/M-F1/M-S12]` `DISABLED`/`LOCKED` 账号跳过 Argon2id 校验导致登录耗时枚举；漏洞情报引用 URL Scheme 未校验及手动同步受 30s 写截止时间中断（扩展至 5 分钟）。

**F. `v1.9.1` 升级、备份恢复、PCAP、证书与容器运维加固（`af73b06`，16 个）**

75. **[已修复]** 访问日志 `NullableIP` 接受带作用域 IPv6 或非法格式，且审计流向构图丢弃边请求计数与节点过滤条件。
76. **[已修复]** 授权冲突项 `principals` 被错误序列化为 base64 而非 JSON 数组，及数据流节点累计错误率与健康度计算错误。
77. **[已修复]** 备份 `worker` 未装配失败告警回调导致后台任务失败静默无告警。
78. **[已修复]** `.jzbk` 备份缺少清单 HMAC 验签，清单易被篡改或剥离。
79. **[已修复]** `.jzbk` 备份分块缺少 AAD 绑定，分块可被重排或跨备份移植。
80. **[已修复]** `.jzbk` 导出缺少 `REPEATABLE READ` 快照一致性，且恢复解压未拒绝重复表及未设解压大小上限。
81. **[已修复]** 证书状态/过期计算未用统一传入时间、私钥匹配未用 `Public.Equal`、未拒收非法证书链/空加密器及摘要 JSON 转义缺陷。
82. **[已修复]** 证书活动绑定关系并发变更缺少事务锁。
83. **[已修复]** `containeropsd` 误用全局 client timeout 而非单次操作超时、回滚复用已取消 context、延迟任务阻塞立即任务、日志流单行无界读取及 socket 非原子创建。
84. **[已修复]** PCAP 采集控制写 flag 失败导致设置状态脱节、宿主未停时未重试关闭及系统运维写 flag 未校验 `requestID`/`action`。
85. **[已修复]** PCAP 密钥轮换与签发节点公钥存在并发竞态。
86. **[已修复]** PCAP spool 队列被 64 个卡死文件饿死、过期卡死 sidecar 未隔离及同连接兄弟请求关联互相干扰。
87. **[已修复]** PCAP 分层存储过期清理遗漏热层/正在过期热层工件，且迁移中断的工件无法续迁。
88. **[已修复]** 备份导入接口慢速请求体受全局超时截断（单独放宽导入读写期限）。
89. **[已修复]** 升级状态机校验失败后卡死在 `VERIFYING` 而非触发回滚，且 `FAILED` 状态会触发双重回滚。
90. **[已修复]** 升级包上传未拒绝危险文件名、非流式直写/缺少并发信号量与空间预检、文件段后表单字段遗漏及失败误删复用目标或残留孤儿文件。

**G. `v1.9.1` 分布式 Agent、Kafka 摄取与管理前端安全加固（`4c9184c`，18 个）**

91. **[已修复]** `[H-22.1/M-A1]` 已绑定证书或已吊销 Agent 可降级回退至 Bearer 认证，且吊销凭据哈希未使 Bearer 失效。
92. **[已修复]** Agent PoP 认证缺少请求重放防护。
93. **[已修复]** `[H-22.2]` Agent HTTP v2 伪造或跨 Agent 的 `application_binding_id` 越权入库与资产联动。
94. **[已修复]** `[H-22.3]` Agent HTTP 传感器未对嵌套 JSON 递归脱敏，且 L0 请求事件未脱敏敏感 Query 参数。
95. **[已修复]** Agent HTTP v1 请求体含 `\x00` 毒丸字节致入库报错，及解析字段超服务端长度限制。
96. **[已修复]** Agent 注册不支持 `--token-file` 与 `WDSP_ENROLL_TOKEN` 环境变量，易通过命令行暴露 Token。
97. **[已修复]** `[M-A3]` Agent 观测缓冲目录未派生自 `stateDir`、能力关闭时仍写盘缓冲及永久错误批次被重复压入重试队列。
98. **[已修复]** Agent 退出未等待 worker 完成即关闭缓冲、Tap 停机并发竞态、指标快照丢 Tap 断连计数及证书管理器缺密钥/证书 panic。
99. **[已修复]** Kafka 消费组 rebalance 锁泄漏与单批消息缺少分片上限。
100. **[已修复]** ECharts 审计流向 Tooltip 与大屏节点名称未做 HTML 转义导致的存储型 XSS。
101. **[已修复]** 前端未校验并拦截 `javascript:` 危险链接协议导致的链接注入。
102. **[已修复]** 1.9.0 XHR `uploadWithProgress` 未限制响应体上限导致大响应 OOM（超限立即 abort 并抛 `RESPONSE_TOO_LARGE`）。
103. **[已修复]** 非 HTTPS 局域网访问调用 `crypto.randomUUID` 引发运行崩溃。
104. **[已修复]** 公开/探测认证端点 401 误触发全局会话失效登出，而已认证 `/auth/*` 端点 401 未触发登出。
105. **[已修复]** 切换登录账号或改密成功后未清空 `QueryClient` 缓存与全部状态 store 导致跨账号数据串用。
106. **[已修复]** `ProtectWizard` 切换窗口后旧影响评估乱序覆盖新 `impact`/`confirm_token`，及签署后退回修改四要素未重置签署状态。
107. **[已修复]** PCAP 证据在途核验完成后污染新切换 `requestId` 缓存导致证据串单，及下载弹窗重开残留旧密码；升级预检竞态与 PCAP 控制表单端口/异常校验缺陷。
108. **[已修复]** 访问日志、对象授权、态势页、证书标签页与绑定弹窗缺少跨模块 RBAC 门禁仍发未授权请求；审计流向下钻标签不可关闭、重置筛选未清受控项及登录回跳误拦已授权 APM 页面。

**H. `v1.9.2` 3D 大屏 CSP 崩溃与全前端中文化修复（`7dcfaf0`、`9a0fe4f`，5 个）**

109. **[已修复]** `/big-screen/attack-monitor` 与 `/big-screen/globe` 因 `claygl` 调用 `new Function` 在生产严格 CSP（`script-src 'self'`）下白屏崩溃（新增纯 JS 递归下降解析器 `clayglExpr.ts` 自动替换）。
110. **[已修复]** `GlobeAttackMap` 底图生成、初始化与 `setOption` 抛错直接打崩整页（补充 `try/catch` 优雅降级）。
111. **[已修复]** 应用详情「API 资产价值」9 维评分名称（`admin_capability` 等）显示原始英文且排版粘连。
112. **[已修复]** APM 服务详情 WAF 动作分布键大小写不匹配导致统计归类错误。
113. **[已修复]** `ModelMaturityPage`（18 项指标键）、`SystemUpgradePage` 预检、`SystemMonitoringPage`/`RuntimeOpsScreen`、`RolesPage`/`ProfilePage`（36 个权限模块）、`AuditsPage`、`CustomRulesPage`、`WafRulesPage`、`DataFlowDetails` 与 `RecordDetailDrawer` 等全站 140+ 页面原始英文枚举/键名展示（新增集中字典 `i18nLabels.ts`）。

#### 新增功能（3 个｜均已交付）

1. **[已交付]** L7 请求体、返回头（名称/存在性）与返回体内容控制（`v1.9.0`，支持包含/等于/不等于/前缀/RE2 正则、请求响应分阶段首中即停及规则测试器同步支持）。
2. **[已交付]** L7 有界正文检查（≤1 MiB）与超限/流式/解码失败明确透传降级机制（`v1.9.0`）。
3. **[已交付]** 全系统列表页手动刷新与自定义秒数自动刷新（`v1.9.2` `2581b3a`：`TableRefreshControl` 接入 `SmartTable` 覆盖 128 个列表页 + 6 个原生表格页，支持 3–3600 秒自定义、快捷档、防并发重入、后台暂停与本地记忆）。

---

### 2026-11-20 ～ 2026-11-22（无独立提交：修复 0 个，新功能 0 个）

> 期间团队于 `2026-11-19 20:25` 切出 `feat/whitelist-management-and-event-disposition` 分支持续开发 URL 白名单、离线 GeoIP 引擎、L7 增强、多表勾选导出、WAF 规则中文化及 `B2–B12` 全站契约排查修复；相关成果统一于 **2026-11-23 11:38–11:40** 合并提交并发布 `wdsp-v1.10.0`。

---

### 2026-11-23（修复问题 76 个，新功能 9 个｜均已提交发布）

> 对应提交：
> - **`wdsp-v1.10.0`**：`a59e39f`、`8264159`、`079c171`、`ebd1980`、`692314a`、`fa9d5ba`（11-23 11:38–11:40）；
> - **`wdsp-v1.11.0`（11-23 研发项，于 11-24 16:40 随 `v1.11.0` 提交推送）**：`929e539`、`d90ce4a`、`66199ba`、`5f8ca7b`、`b19c4de`。

#### 修复问题（76 个｜均已修复，含 `v1.10.0` 60 个 + `v1.11.0` 16 个）

**A. `v1.10.0` 网关与归属地引擎修复（已修复，4 个）**

1. **[已修复]** 标准浏览器请求头（Client Hints）及静态 CSS 响应触发敏感检测误报。
2. **[已修复]** 敏感检测 `exclude_fields` 配置未覆盖值级匹配。
3. **[已修复]** 发布冒烟端点被 L7 Host 重定向规则误拦（仅已认证探针绕过且发布端禁止跟随重定向）。
4. **[已修复]** MMDB 离线归属地解析指针循环风险与双 Schema 兼容性缺陷。

**B. `v1.10.0` AI 分析、编排与提示词修复（已修复，10 个）**

5. **[已修复]** `[B2-4]` 结构化事件分析端点意图被通用路由误劫持。
6. **[已修复]** `[B2-5]` AI 分析端点 IPv6 地址与目标 ID 隔离提取异常。
7. **[已修复]** `[B2-6]` AI 分析一次性会话未清理导致会话泄漏及空请求体未校验。
8. **[已修复]** `account` 类 URI 误触关键词落入 CC 分支及 `event_id` 优先级错乱。
9. **[已修复]** AI 审计记录 JSON tag 错位及前端响应解包异常。
10. **[已修复]** AI 策略建议草稿缺失 `NOISE_REDUCTION` 类型支持。
11. **[已修复]** `[B4-04]` AI What-If `remove_exception` 超过 100 条截断（按 `page_size=100` 翻页拉全）。
12. **[已修复]** AI 分析与建议接口 `rule_id` 错传字符串类型导致后端解析失败。
13. **[已修复]** AI 提示词模型回归测试受默认 60 秒超时中断。
14. **[已修复]** AI 模型评估页缺失 `ai.usage.read` 权限门禁。

**C. `v1.10.0` 后端契约、SQL 与校验修复（已修复，18 个）**

15. **[已修复]** `[B7-2]` LLM 安全策略创建事务 SQL 14 个占位符绑定错误。
16. **[已修复]** `[B12-03]` MCP 目录再导入在 `preserve_description=true` 且空描述时覆盖存量 digest/preview 与 `APPROVED` 审核态。
17. **[已修复]** `[B12-04]` MCP `UpdateCatalog` 不支持重命名 `name` 及同名未返回 409 `ErrDuplicateName`。
18. **[已修复]** 授权向导 `impact_snapshot` 错误序列化为 base64 而非 JSON 对象。
19. **[已修复]** 对象模型更新接口 `ANY_OF` 组合校验及时间参数校验缺陷。
20. **[已修复]** `[B5-02]` 报表归档 `ArchiveItem` 序列化缺失 `file_format`/`file_hash`/`file_size`/`archive_id` 契约对齐。
21. **[已修复]** `[B5-06]` 报表删除接口未正确校验 `reports.delete_own`/`reports.delete_all` 权限（缺权 403、未认证 401）。
22. **[已修复]** 保护策略异常阈值越界及小数输入校验漏洞。
23. **[已修复]** 登录日志导出被默认 100 条分页上限截断。
24. **[已修复]** 敏感数据类型导出文件回灌导入时拒收导出元数据字段。
25. **[已修复]** 配置版本接口缺失 `validation_result` 字段。
26. **[已修复]** CRS 规则目录为空执行同步未报错（静默成功）。
27. **[已修复]** `[B6-7]` API 数据流证据 `fields` 返回 `null` 切片引发前端崩溃。
28. **[已修复]** `[B8-05]` 角色列表返回 `null`/空数组导致用户管理页筛选与弹窗崩溃。
29. **[已修复]** `[B9-7]` 域名列表返回 `{ items: null }` 引发前端渲染异常。
30. **[已修复]** `[B12-05]` 新建用户校验允许 3 位用户名与点号 `.`，规范为 4–64 位 `[a-zA-Z0-9_-]`。
31. **[已修复]** `[B12-06]` 用户管理 `RESOURCE_CONFLICT` 吞没后端具体冲突消息且未触发列表刷新。
32. **[已修复]** `[B12-10]` 用户管理缺失 `totp_enabled` 字段展示及 `usersApi` 操作方法未适配 `{ message }` 返回体。

**D. `v1.10.0` 前端接口契约与交互全站排查修复（已修复，28 个）**

33. **[已修复]** 前端 401 公开白名单路径 `/auth/totp-verify` 拼写错配。
34. **[已修复]** `[B4-03]` 例外规则仅填写非宽泛 `uri_regex` 时未渲染并要求勾选 `risk_acknowledged`。
35. **[已修复]** `[B4-05]` 例外规则状态筛选缺少「草稿（DRAFT）」及详情未正确渲染草稿标签。
36. **[已修复]** `[B4-06]` 例外影响预览未展示 `normalized_scope.uri_regex` 且未兼容可空数组字段。
37. **[已修复]** `[B4-09]` 启用例外规则未兼容 `{ exception }` 包装返回体导致状态未刷新。
38. **[已修复]** `[B6-5]` 系统设置原生 JSON `boolean` 项 Switch 渲染、脏标记对比及提交类型错配。
39. **[已修复]** `[B6-12]` 系统设置与告警抑制原生 JSON `number` 项调用 `.trim()` 抛 `TypeError` 且未按原生 number 提交。
40. **[已修复]** `[B6-11]` 数据流向页 `data_type` 筛选未提交规范大写编码且不支持中文/小写归一。
41. **[已修复]** `[B7-1]` 报告模板页使用旧错误章节键而非后端 `SectionTitles` 规范键。
42. **[已修复]** `[B7-5]` 报告模板编号格式提示残留无效 `{TYPE}/{DATE}` 且超 50 字符未在前端拦截。
43. **[已修复]** `[B8-04]` WAF 规则来源筛选下拉包含后端非法 `CUSTOM` 值且缺 `USER_CUSTOM` 等合法来源。
44. **[已修复]** `[B9-1]` 路径转发规则 `PATCH` 更新缺少 `version` 字段导致冲突。
45. **[已修复]** `[B9-2]` HSTS 开启改 `max-age` 后再关闭丢弃正整数 `hsts_max_age` 及未限制 `min=1`。
46. **[已修复]** `[B9-4]` 源站创建/编辑表单保存时丢失既有配置字段。
47. **[已修复]** `[B9-5]` 前端 `POST /upstreams/test` 误传后端拒绝的 `allow_private` 参数。
48. **[已修复]** `[B9-6]` 路径转发 `create`/`update` 未解包 `{ route, message }` 响应体。
49. **[已修复]** `[B9-8]` 漏洞参考 `published_at=null` 时列表与详情渲染异常及保存未兼容 `{ message }`。
50. **[已修复]** 漏洞情报页前后端字段契约不对齐。
51. **[已修复]** `[B10-1]` JWT 信任配置读取与预检丢弃/未归一化 `issuers[].role_claims` 及限制常量。
52. **[已修复]** `[B10-3]` 报告定时计划表单误提供后端不支持的 `CUSTOM` 周期选项。
53. **[已修复]** `[B10-4]` 编辑历史 `day_of_*=0` 报告计划切换月报/周报时未归一化为合法 `1..28`/`1..7`。
54. **[已修复]** `[B10-5]` 自定义规则输入不完整 `CNNVD-`/`CVE-` 前缀误走精确参数触发服务端 400。
55. **[已修复]** `[B10-6]` AI 运维定时计划编辑保存丢弃 `config`（`window_hours`/`limit`）。
56. **[已修复]** `[B11-1]` 交付检查列表未展示 `overall_result`（含 `PENDING`）与 `started_at`。
57. **[已修复]** `[B11-2]` 点击运行交付检查未消费 `{ check, results }` 并错误请求 `/delivery-checks/undefined`。
58. **[已修复]** `[B11-3]` 交付检查详情表未使用 `item_key` 作为 `rowKey` 且 `PENDING`/`FAIL` 提示缺失。
59. **[已修复]** 多页导出按钮被 Tooltip 遮挡导致无法点击展开下拉菜单。
60. **[已修复]** API 准入页超 100 端点截断及 API 安全/APM/升级任务/风险身份/Bot 空态/网络配置/L7 表单校验契约缺陷。

**E. 11-23 午后/晚间修复项（已随 `wdsp-v1.11.0` 提交推送，16 个）**

61. **[已修复]** 参数模型语义推断与统计画像误将 `Sec-CH-UA-Mobile` 等标准 HTTP/浏览器协议头判为 `phone` 等敏感字符串语义（`v1.11.0`，`apimodels/semantic.go`、`statistics.go`）。
62. **[已修复]** 完整离线升级交互密码输错直接退出且不支持中断后从备份登录点续传（`v1.11.0`，`update-full.sh`/`apply.sh`/`common.sh`）。
63. **[已修复]** 离线升级后 Web 容器在 `cap_drop: ALL` 下因 Caddy 二进制残留低端口绑定文件能力无法启动（`v1.11.0`，`web/Dockerfile`/`build.sh`）。
64. **[已修复]** 1.8.1→1.10.1 升级后 `netmgrd` 移除 `CAP_DAC_OVERRIDE` 无权读写 `1000:1000` 的 `sidecars`/`diag` 目录及诊断文件导致健康检查持续 503（`v1.11.0`，`jiuzhang-netmgrd.service`/`capability_report.go`/`hagroups/sidecar.go`/`netdiag/`）。
65. **[已修复]** 配置发布页回归门禁在默认 `OFF` 态渲染黄色警示条干扰常规配置发布（`v1.11.0`，`RegressionGateNotice.tsx`）。
66. **[已修复]** 管理后台侧边栏菜单图标映射残留多余 `/security-regressions` 条目（`v1.11.0`，`AdminLayout.tsx`）。
67. **[已修复]** 管理面自定义规则晚于 OWASP CRS 949 加载导致 `phase:2` 阻断被 CRS 抢占（`v1.11.0`，`docs/RULE_PACKS.md`、`custom_rules_order_test.go`）。
68. **[已修复]** 自定义规则创建需手工填写执行阶段易出错（`v1.11.0`，`customrules.go` 改为按 `target_variables` 自动推导阶段 1/2）。
69. **[已修复]** 静态资源（图片/JS/CSS/字体/归档等）与非 API 流量持续入库 `api_endpoints` 污染 API 资产表（`v1.11.0`，迁移 `000229`、`classifier/static.go`、`apiprotect.go`、四条发现入口统一接入过滤闸门）。
70. **[已修复]** API 资产列表、统计与授权端点配额口径未统一按 `is_api=TRUE` 对齐（`v1.11.0`，`apiassets/`、`agents/`）。
71. **[已修复]** 敏感字段名 `phone`/`mobile`/`tel`/`email`/`mail` 词根过宽导致 `mailer`/`hotel`/`microphone`/`automobile` 等非敏感词误报（`v1.11.0`，`detectors/sensitive.go`）。
72. **[已修复]** URL 路径字面段（如 `/mobile.zip`、`/remind_password.zip`）与标准浏览器头（`Sec-CH-*`/`Sec-Fetch-*`/`Sec-WebSocket-*`）触发 `sensitive.field` 误报（`v1.11.0`，`sensitive.go`/`protocol_headers.go`/`accesslogs/flow.go`/`runtime_fields.go`）。
73. **[已修复]** 扫描探测（404/405/410、被阻断、`NON_API`、响应体未检诊断或仅噪声字段）污染历史 `api_sensitive_fields` 与 `api_cross_border_events` 跨境记录（`v1.11.0`，迁移 `000228`、`apigeo/sweep.go`）。
74. **[已修复]** 18 条内置文件合规默认种子规则理由包含“初始建议：”“webshell 投递面”等内部研发术语（`v1.11.0`，迁移 `000227` 幂等优化）。
75. **[已修复]** `SmartTable` 拖拽未设宽度列从默认 120px 跳变，且列总宽超过 `scroll.x` 时横向滚动区不联动扩展（`v1.11.0`，`SmartTable.tsx`）。
76. **[已修复]** API 弱点页列表/详情暴露冗余英文弱点编码、未确认弱点“指派”按钮缺少先确认提示且指派弹窗未回填已有 `due_date`（`v1.11.0`，`ApiWeaknessesPage.tsx`）。

#### 新增功能（9 个｜均已交付，含 `v1.10.0` 4 个 + `v1.11.0` 5 个）

**已交付（`v1.10.0`）**

1. **[已交付]** URL 白名单管理与安全事件处置收敛（`a59e39f`，迁移 `000223`：全局/应用级 URL 白名单、网关 `urlwhitelist` 模块、过期清理、「白名单管理（IP/URL）」页、安全事件一键加白与精确例外草稿联动）。
2. **[已交付]** 离线 IP 归属地引擎升级（`8264159`：移除 `qqwry.dat`，新增 `ip2region` xdb + MMDB 混合离线归属地查询与批量接口，适配容器/裸机/离线打包及全站展示）。
3. **[已交付]** L7 `host` 条件、重定向保留路径/查询参数与敏感字段脱敏样本（`079c171`，迁移 `000224`：新增 `masked_sample` 与网关内存脱敏样本采集展示，绝不落明文）。
4. **[已交付]** 多列表页勾选导出（按 IDs）、顶部快捷入口与 WAF 规则中文化（`ebd1980`：8 个核心列表页支持勾选导出；顶部新增配置发布与站内告警铃铛入口；`wafrules/i18n.go` + `rule_names_zh.json` 规则与命中消息中文化；流程级频控与提示词回归详情）。

**已交付（`v1.11.0`，11-23 研发项）**

5. **[已交付]** 行为策略与风险策略独立操作指南页及表单优化（`BehaviorPolicyGuidePage.tsx`、`RiskPolicyGuidePage.tsx`）。
6. **[已交付]** WAF 规则自动解析元数据与人工中文说明持久覆盖（迁移 `000226`、`parse_spec.go`、`details.go`、`rule_specs_zh.json`、`WafRulesPage.tsx`）。
7. **[已交付]** API 资产发现过滤规则配置与存量噪声安全清理（`apiassets/cleanup.go`、`handler_filter_cleanup.go`、`DiscoveryFilterModal.tsx`、`CleanupNoiseModal.tsx`）。
8. **[已交付]** API 规范导入扩展 7 种新格式（Protobuf `.proto`、WSDL、XSD、RAML、API Blueprint `.apib`、HAR 脱敏骨架、AsyncAPI）及 ZIP 多文件归档解析与审计（`spec_*.go`、`ApiSpecsPage.tsx`）。
9. **[已交付]** API 拓扑页重构（路径模块级自动收敛视图、HTTP 方法语义配色、单接口上下游详情抽屉与调用边详情面板，`ApiTopologyPage.tsx`/`TopologyDetailDrawers.tsx`/`topologyUtils.ts`）。

---

### 2026-11-24（修复问题 28 个，新功能 7 个｜均已随 `wdsp-v1.11.0` / `v1.11.1` / `v1.12.0` 提交推送）

> 对应提交：`929e539` ～ `b19c4de`（`wdsp-v1.11.0`）、`850be01` / `5d0e1bf`（`wdsp-v1.11.1`）、`ea21c83` / `cf97828`（`wdsp-v1.12.0`），均已推送至 `origin/main`。

#### 修复问题（28 个｜均已修复并推送）

1. **[已修复]** 数据库 20 条内置用途及多维分类默认说明残留英文缩写与启发式路径标注（迁移 `000230` 幂等中文化）。
2. **[已修复]** 用途分类页重复展示“维度=用途”列、内置分类旁显示英文 `code`、缺“查看”入口与搜索/来源筛选（纯中文重构已合入主干）。
3. **[已修复]** API 调用边聚合按 `endpoint_key` 直接 `LEFT JOIN api_endpoints` 产生同应用同名端点伪调用边，并清理存量伪边（迁移 `000231`、`aggregations/call_edges.go`）。
4. **[已修复]** API 风险发现与报表中 WAF 规则类发现直接展示英文标题（`apisecurity/finding_i18n.go`、`reports/i18n.go` 读取层复用 3400+ 条规则中文词表与 Coraza 核心规则兜底）。
5. **[已修复]** 风险发现、运行时事件、影子/僵尸接口与大屏处置抽屉分散且扩展类型（`SCHEMA_*`/`LLM_*`）回退原始英文码（`ApiFindingHandling.tsx`、`useApiFindingHandling.ts` 统一收敛）。
6. **[已修复]** 顶部站内告警铃铛按 `view=ACTIVE` 计数导致确认/解决/忽略后角标不消退，且 409 冲突未自动刷新缓存（`HeaderAlertsPopover.tsx` 改为精确统计未处理 `status=OPEN`）。
7. **[已修复]** 1.8.1→1.10.1 升级未把旧 `runtime-data` 中既有站点证书迁移到新建 `gateway-certs` 卷，导致网关 `--resume` 加载 `autosave.json` 失败循环重启（`ops/upgrade/apply.sh`、`upgrade-executor.sh`、`UPGRADE_INCIDENT_2026-11-17.md`）。
8. **[已修复]** `CHManager.Resolve` 把 ClickHouse 首次建连失败永久缓存为 `nil` 且 `OpenClickHouse` Ping 失败存在连接泄漏（`apm/ch_manager.go`、`chstore.go`、`settings_handler.go` 改为 15 秒冷却自动退避重连及保存 APM 设置强制重建）。
9. **[已修复]** 升级、回滚、安装及 PCAP 切换重建 `api` 容器后丢失附加的 `jiuzhang-apm_apm-data` 等网络导致数据流持续报 ClickHouse 不可用（`apply.sh`/`rollback.sh`/`upgrade-executor.sh`/`install.sh`/`pcap_capture_control.py` 自动保留并探测接入，`check.sh` 新增 `--strict-clickhouse-network`）。
10. **[已修复]** 旁路镜像 `mirrorcap` 按 `intf.MTU`（1500B）分配接收缓冲导致 1514B 满帧、1518B 802.1Q VLAN 帧及 GRO/TSO 超帧被静默截断（`capture_linux.go` 扩至 64KB 并设 4MB `SO_RCVBUFFORCE`）。
11. **[已修复]** 旁路镜像 `mirrorcap` `AF_PACKET` 阻塞 `recvmsg` 不响应 `Close()` 致 goroutine 泄漏及 `Close`/`Run` 并发操作 `tcpassembly.Assembler` 数据竞争（改为 1s `SO_RCVTIMEO` + 单协程持有 `Assembler`；同步修复 `pcapcapture/capture.go` `FlowMeta` 结构适配）。
12. **[已修复]** 旁路镜像 `mirrorcap` 在 `read_only` 容器缺少 `/tmp/coraza` 目录及沿用 POC `SecAuditEngine On + Part C` 违背脱敏与磁盘底线（`detect.go` 自动建目录并覆写 `RelevantOnly + ABIJDEFHZ`）。
13. **[已修复]** 旁路镜像端口收集误将纯 HTTPS 端口纳入明文 HTTP 检测（`gatewayconfig/sidecars.go` 仅收集明文 HTTP 端口，纯 HTTPS 仅做 SNI 发现）。
14. **[已修复]** 运行时采集器与站点发现采集器在只读日志卷下写入 `.errors` 文件失败（`apiruntime/collector.go`、`sitediscovery/collector.go` 将 `.errors` 同落可写 checkpoint 目录）。
15. **[已修复]** 纯身份存在性 INFO 明细（`identity.cookie_present`/`token_present`）单独触发主事件表入库造成刷屏（`apiruntime/collector.go`）。
16. **[已修复]** 运行时事件缺少按 Host（精确与泛域名）自动回填应用归属（`apiruntime/resolver.go`）。
17. **[已修复]** 三权分立中系统管理员残留 7 大安全/业务菜单对应的 17 个越界权限点，及 `SECURITY_ADMIN` 角色名称与职责边界不清晰（迁移 `000232` 更名为「运维管理员」、新增 `big_screen.runtime.read` 隔离大屏、剥离越界权限并补授 4 个业务权限给运维管理员）。
18. **[已修复]** API 模型成熟度页视觉层级粗糙及数值/百分比缺少中文格式化（`ModelMaturityPage.tsx`、`model-maturity.css`）。
19. **[已修复]** 暴露面评估引擎将在线串接拦截模式 `TRANSPARENT` 误按旁路 `MIRROR` 排除配置证据（`apiexposure/engine.go`）。
20. **[已修复]** `GET /api/v1/api-security/nodes` 绑定在动态防护路由导致非全产品形态下 HA 主备页无法加载节点列表（`apinodes/handler.go` 解耦基础节点查询路由）。
21. **[已修复]** HA 主备页未排除网桥成员口与镜像口存在误选冲突、表单校验失败抛未捕获 Promise 拒绝且未明确提示仅下发本节点边车（`HaGroupsPage.tsx`）。
22. **[已修复]** 网络配置页前端网桥名与 CIDR 校验未严格对齐后端 `br0~br99` 与纯 IPv4 CIDR 规则（`NetworkConfigPage.tsx`）。
23. **[已修复]** 健康检查对 `proxy_protocol` 监听端口发空 TCP 探针在 Caddy 触发 EOF 告警，且未检查容器 `Health` 状态（`ops/healthcheck/check.sh` 优先 `ss` 探测并纳入 `Health` 检查）。
24. **[已修复]** `sqlSeedPasswordHistory` 在 `INSERT INTO password_histories ... SELECT $1, $2 WHERE NOT EXISTS (... password_hash = $2)` 缺少显式类型转换，导致 PostgreSQL 报 `ERROR: inconsistent types deduced for parameter $2 (SQLSTATE 42P08)`，阻断 `1.11.0` 升级补建默认三权账号及新建/改密/重置密码（`v1.11.1` `850be01`，`server/internal/users/store.go` 显式声明 `$1::uuid` / `$2::varchar`，并经真实 PG16 实库复现与验证）。
25. **[已修复]** `ops/upgrade/rollback.sh` 回退数据库迁移前未先停止处于 `Restarting` 循环中的 `jiuzhang-api`，容器并发重跑 `migrate up` 触发“数据库迁移版本未递减”中止回滚（`v1.11.1` `850be01`，回退前先采集附加网络并 `stop api`）。
26. **[已修复]** 升级失败回滚至无 `group_add: ["1000"]` 的旧版 `netmgrd`（如 `1.10.1`）时，`gateway-admin/sidecars` 维持 `1000:1000 0770` 导致旧 `netmgrd` 权限拒绝持续 503（`v1.11.1` `850be01`，`rollback.sh` 自动恢复为 `0:1000 0770`）。
27. **[已修复]** `ops/offline-package/build.sh` 使用 `! -name 'manifest.json'` 误排除 `agents/packages/manifest.json`，导致安装/升级校验打印未收录告警（`v1.11.1` `850be01`，收窄为 `! -path './manifest.json'`）。
28. **[已修复]** `ops/offline-package/build-update-full.sh` 末行 `$ARCHIVE（$SIZE 字节）` 未加花括号，在 macOS Bash 3.2 下触发 `unbound variable`（`v1.11.1` `850be01`，改为 `${ARCHIVE}` / `${SIZE}`）。

#### 新增功能（7 个｜均已交付并推送）

1. **[已交付]** 微服务真实 RPC / 服务间调用图谱（`v1.11.0`，迁移 `000231`、`service_rpc_graph.go`、`ApiGraphPage.tsx`、`graphUtils.ts`）。
2. **[已交付]** 分布式流量 Agent 跨平台安装、原生服务化与多平台只读抓包（`v1.11.0`，`wdsp-agent/`、`packaging/wdsp-agent/`、`InstallGuidePanel.tsx`）。
3. **[已交付]** 网关连接与会话大屏及全维度实时/历史趋势监控（`v1.11.0`，`GatewayConnectionScreen.tsx`、`runtimehealth/gateway_trend.go`、`connection_metrics.go`）。
4. **[已交付]** 网口管理物理网口 IP 地址自动采集与展示（`v1.11.0`，迁移 `000233`、`netif/`、`nodeinterfaces/`、`NodeInterfacesPage.tsx`）。
5. **[已交付]** 透明串接（`tproxyd`）与镜像旁路（`mirrorcap`）生产级交付、看门狗与 TLS SNI 透传白名单（`v1.11.0`，迁移 `000234`、`gateway/tproxyd/`、`gateway/netmgrd/transparent.go`、全套交付编排）。
6. **[已交付]** API 接口批量启动学习与学习默认选项查询（`v1.12.0` `ea21c83`，`POST /api/v1/api-security/endpoints/learning/start`、`GET /learning/options` 与前端勾选批量弹窗）。
7. **[已交付]** 确认正式资产时可选自动启动模型学习（`v1.12.0` `ea21c83`，迁移 `000235_api_learning_auto_start_on_confirm`、`api_learning:auto_start_on_confirm` 开关与确认弹窗勾选项）。

---

### 2026-11-25（修复问题 10 个，新功能 12 个｜均已随 `wdsp-v1.13.0` ～ `wdsp-v1.15.0` 提交推送并完成实机升级）

> 对应提交：`337711f`、`590a64b`、`9bf902b`、`cfc27c6`（`tag: wdsp-v1.13.0`，01:39 推送）；`4ff6f07`、`a00fe33`（`tag: wdsp-v1.13.1`，09:21 推送）；`7d5d2fe`、`43a770e`（`tag: wdsp-v1.14.0`，12:55 推送）；`59a8ef5`、`fc59d62`、`e0eb783`、`83de70b`（`tag: wdsp-v1.15.0`，21:12 推送）。

#### 修复问题（10 个｜均已修复并推送）

1. **[已修复]** 首页仪表盘未将 `DEGRADED` 状态计入异常应用，且异常源站统计未过滤已停用、关闭健康检查或 `MIRROR` 旁路应用的源站（`v1.13.0` `9bf902b`，`server/internal/dashboards/store.go`）。
2. **[已修复]** 多节点配置发布扇出未跳过本机主节点，导致本机已加载后再经次要节点清单重复调用 `/load`（`v1.13.0` `9bf902b`，`server/internal/gatewayconfig/publisher.go` `SetLocalNodeName`）。
3. **[已修复]** 配置快照脱敏与回滚/重载重注入未覆盖 `apps.tls.certificates.load_pem[*].key` 与 TLS 会话票据多密钥（`v1.13.0` `9bf902b`，`gatewayconfig/config_secrets.go`、`guard.go`、`guardconfig/apiruntime.go` 改为全量脱敏与 fail-closed 重注入）。
4. **[已修复]** 8 个后端导出接口（访问控制事件、访问日志、访问规则、API 资产、操作审计、交付巡检、登录日志、安全事件）及前端规范审计导出 CSV 缺少 UTF-8 BOM、残留英文表头/枚举或公式注入风险，且访问规则 CSV 导入不兼容 BOM 与中文表头（`v1.13.0` `590a64b`）。
5. **[已修复]** `SmartTable` 首次访问与重置列配置不支持按列声明默认隐藏（`v1.13.0` `9bf902b`，`SmartTable.tsx` 新增 `defaultHiddenKeys`）。
6. **[已修复]** 应用详情 4 个核心配置页签（「代理与头合规」「JWT 信任策略」「Bot 挑战策略」「证书绑定」）布局割裂、操作入口分散及 AntD 6 弃用属性告警（`v1.13.1` `4ff6f07`，新增共享组件 `DetailTabPrimitives.tsx` 与 `detailTab.css`：收敛内核安全头与底部保存收口栏、JWT 升级 3 栏交互模式卡并支持预检自动滚动聚焦、证书绑定以含 SAN 域名胶囊的 SSL 凭证卡与 ACME 双列面板取代单行 7 列 `SmartTable`）。
7. **[已修复]** Bot 挑战策略表单未直接以 `policyToFormValues` 初始化导致首帧空态闪烁，同步新增实时信号组覆盖仪表条（统计请求行为/访问序列/客户端声明三组规则数、权重和及达标状态）、多节点卡片网格及模拟 HTTPS 浏览器窗框预览（`v1.13.1` `4ff6f07`，`BotPolicyTab.tsx`、`BotChallengePreview.tsx`）。
8. **[已修复]** 证书绑定页按钮文案不统一及 `CertificatesTab.test.tsx` 既有 2 项失败单测（`v1.13.1` `4ff6f07`，统一为 `绑定证书`/`替换证书`/`解绑证书`，补充 SAN 域名凭证卡与详情抽屉单测，应用详情 10/10 文件 74/74 用例全绿）。
9. **[已修复]** Coraza 缺失 Phase 1/3/4/5 `SecDefaultAction` 导致仅写 `block` 而未显式写 `log` 的规则命中不写入审计日志 `messages`（`v1.15.0` `59a8ef5` + `e0eb783`：`gateway/rules/crs/crs-setup.conf` 补齐 `phase:1..5` 默认动作、`server/internal/gatewayconfig/generator.go` 幂等内联兜底兼容增量升级旧挂载目录，并新增 `phase1_audit_logging_test.go` 回归测试）。
10. **[已修复]** OWASP CRS 4.x 与 `CUSTOM_PACK` 攻击标签归一化覆盖不全，且 `OWASP_CRS/ATTACK-GENERIC` 覆写前序精确攻击标签导致事件退化为「其他」（`v1.15.0` `59a8ef5`，`server/internal/wafrules/sync.go`、`server/internal/securityevents/normalize.go` 补齐映射并修正兜底优先级）。

#### 新增功能（12 个｜均已交付并推送，来自 `wdsp-v1.13.0` / `v1.14.0` / `v1.15.0`）

1. **[已交付]** 双机主备高可用协同代理 `hasyncd` 与 `havipd` 完整交付（`v1.13.0` `9bf902b`，迁移 `000236`、`gateway/hasyncd`、`gateway/havipd` 健康检查与 `track_interfaces` 联动、Dockerfile、systemd 单元、离线/裸机/双机实验室编排、`ha_events` 历史表、`HA_SPLIT_BRAIN` 脑裂告警及 `HaGroupsPage`/`ApiNodesPage`/`NetworkConfigPage`）。
2. **[已交付]** 跨节点安全协同同步引擎（`v1.13.0` `9bf902b`，`server/internal/nodesync`：内网 SSRF 防重绑定、HMAC 鉴权代理客户端、Caddy 业务哈希校验、边车与防火墙远端同步及节点遥测汇聚）。
3. **[已交付]** 主备双机先备后主集群滚动升级（`v1.13.0` `9bf902b`，迁移 `000237_upgrade_node_executions`、`server/internal/upgrades/cluster.go`、`HA_ROLLING` 模式、逐节点执行明细追踪与 `SystemUpgradePage` 集群视图）。
4. **[已交付]** OCI 镜像层增量升级包与执行器多边车守卫（`v1.13.0` `9bf902b`，`ops/upgrade/image-delta.py`、`build-upgrade-pack.sh`、`upgrade-executor.sh`：离线/链式层差计算、防篡改校验、低收益自动回退完整层、`hasyncd`/`pcapd` profile 守卫及 53 项运维测试）。
5. **[已交付]** ACME v2 自动申请 SSL 证书与到期自动续约（`v1.13.0` `9bf902b`，迁移 `000238_auto_ssl_acme`、网关 `acme_http01.go`、后端 `server/internal/acme` 订单/续签替换链/EAB 加密/告警及前端 `AcmeSettingsModal`/`AcmeOrdersTable`/`CertificatesTab`）。
6. **[已交付]** 源站周期并发健康探测与「API 接口按筛选条件全量批量启动学习」（`v1.13.0` `9bf902b`，`runtimehealth/collector.go`、`upstreams/tester.go`、`UpstreamsTab.tsx`、`ApplicationsPage.tsx`；`apiassets/handler.go` `apply_to_filtered` 最多 2000 接口快照分页启动）。
7. **[已交付]** 聚信压测工具（JuXin Bench）交付压测套件（`v1.13.0` `337711f`，`test/performance/delivery-stress/`：`l7bench`、`bench-origin`、k6 六合一脚本、RFC 2544 二分无损搜索、带压安全评分卡、事件日志对账与 RFC 9411 报告汇总器）。
8. **[已交付]** 域名级 WAF 防护策略选择与全链路编译下发（`v1.14.0` `7d5d2fe`，迁移 `000239_domain_protection_policy`、备份拓扑依赖调整、后端三态 `policy_id` 校验与 409 删除保护、网关按域名独立策略编译与 `mirrorcap`/`tproxyd` 联动、应用级 `BYPASS` 最高优先及前端域名策略选择器与策略详情绑定域名清单）。
9. **[已交付]** 国密 SM2/TLCP 1.1 双证书与同端口国际/国密协议自识别复用网关（`v1.15.0` `e0eb783`，迁移 `000240_gm_certs_and_tls_protocol_policy`、引入 MIT 许可 `gotlcp v1.6.1`/`gmsm v0.44.1`、`tlsmux` ClientHello 嗅探与复用监听器、双槽位并发活动绑定、SM2 签名+加密双证解析与密文落库、TLCP 回源传输层、发布快照私钥全量脱敏与 TLCP 冒烟探针）。
10. **[已交付]** 站点级 TLS/HTTP 协议降级策略与回源 SSL 加载配置（`v1.15.0` `e0eb783`，`app_tls_configs` 表、`appconfigs/tls_store.go`、`gatewayconfig/tls_config.go`、`tls_bridge.go` HTTP 版本门控、`TLSProtocolPolicyCard.tsx` 及源站/路径转发 TLCP 回源配置）。
11. **[已交付]** SSL/HTTPS/国密加密会话分析全链路（`v1.15.0` `e0eb783`，迁移 `000241_tls_session_analysis`、`tlsmux/session_log.go` JA3 与握手 JSONL 日志、`server/internal/tlssessions` 采集/留存/统计查询、访问日志 TLS/国密/JA3 字段扩展及前端「加密会话分析」页 `TLSSessionsPage`）。
12. **[已交付]** 聚信压测工具 4 层（TCP 单/双向、UDP）传输吞吐封装与 RFC 9411 PDF 交付报告导出（`v1.15.0` `fc59d62`，`l4-throughput.py`、`summarize-run.py --l4-json/--out-pdf`、客户报告模板及 14/14 单元测试）。

---

## 三、最新发版与实机验证记录（截至 2026-11-25 22:57）

- **Git 发布状态**：`main` 与 `origin/main` 已完全同步于 `83de70b`（`tag: wdsp-v1.15.0`），`wdsp-v1.11.0` ～ `wdsp-v1.15.0` 全部标签均已推送远端，已合并特性分支 `feat/gm-tlcp-tls-policy` 已清理。
- **线上实机验收记录（`47.93.143.94`）**：
  - `1.10.1 → 1.11.1`（11-24）：完整离线升级（`update-full`）实机验收通过（10 容器全健康、迁移 `000226`～`000234` 落地、三权账号齐全、公网 `:8443`/`:8080` 与 `jxdr.cn`:443 返回 `HTTP/2 200`）；
  - `1.11.1 → 1.12.0`（11-24）：轻量签名升级包经管理面上传并由宿主机 `jiuzhang-upgrade-executor` 在线升级验收通过（31 秒 `SUCCESS`，网关零中断，迁移 `000235` 与 `api_learning.auto_start_on_confirm` 落地）；
  - `1.12.0 → 1.13.0`（11-25 08:15）：完整离线升级包 `jiuzhang-wdsp-update-full-1.13.0-amd64.tar.gz`（~672 MiB，15 个非 `:latest` 镜像、260/260 文件与 Ed25519 签名全绿）实机验收通过（加密 FULL 备份 `6b132944-6244-4e34-984d-77aeb9559aae` 已留存；11/11 容器健康运行含新增 `jiuzhang-havipd` 与 4 个 sidecar `--healthcheck` 均 `OK`；`/opt/jiuzhang-wdsp/current`、`hostctl`、升级执行器与 `jiuzhang-image-delta.py` 原子切换至 `1.13.0`；PostgreSQL 迁移 `000236`～`000238` 实机落地；公网全部 `HTTP/2 200`）；
  - `1.13.0 → 1.13.1`（11-25 11:42）：轻量签名 OCI 层差量升级包 `jiuzhang-wdsp-upgrade-1.13.1-amd64.tar.gz`（19.8 MiB，`api` 复用 97 MiB、`web` 复用 182 MiB）经管理面上传，任务 `e924d878-bae7-49d6-8cd4-68baa563e107` 38 秒 `SUCCESS`，首次生产实机验证 `layer-delta` 全链路生效；
  - `1.13.1 → 1.14.0`（11-25 13:12）：二级链式层差量升级包 `jiuzhang-wdsp-upgrade-1.14.0-amd64.tar.gz`（20.0 MiB，`api` 复用 96 MiB、`web` 复用 182 MiB）经管理面上传，任务 `2536f0be-f1c5-45a3-851f-fec31a205f06` `SUCCESS`，迁移 `000239_domain_protection_policy` 实机落地、`system:current_version="1.14.0"` 落库；
  - `1.14.0 → 1.15.0`（11-25 22:56）：**三级链式 10 组件层差量升级包** `jiuzhang-wdsp-upgrade-1.15.0-amd64.tar.gz`（`46,375,273` B / ~44.2 MiB，跨 `1.13.0 → 1.13.1 → 1.14.0` 共复用 **410 MiB** 基础层，7 个边车差量 0 MiB、`api` 19 MiB、`gateway` 23 MiB、`web` 1 MiB）经管理面上传，任务 `1d4b9eb8-2ff6-4a47-839a-44f116a3069a` 49 秒 `SUCCESS`；全部 10/10 组件镜像 ID 与 `1.15.0` 精确一致（`hasyncd`/`pcapd` 按 profile 守卫保持关闭）、11/11 运行容器健康（4 个 sidecar `--healthcheck` 均 `OK`，网关 PID 1 `/usr/bin/caddy --resume`、`Uid/Gid=1000`、`CapEff=0x400`、`NoNewPrivs=1`）、迁移 `000240` 与 `000241` 及 `app_tls_configs`/`tls_handshake_events`/新增列实机落地、`system:current_version="1.15.0"` 落库、公网 `:8443`/`:8080` 及 `www.jxdr.cn` `:443` 均返回 `HTTP/2 200`。
- **本机自动化回归结果**：
  - `v1.13.0` ～ `v1.14.0`：历次发版对应网关、后端、前端、运维与压测回归全部通过；
  - `v1.15.0`：网关（`corazasemantics`/`eventparser`/`dynamic_security` 全包/`tlsmux`/`jiuzhang_guard`）、后端 14 个变更包（含 `gatewayconfig` 内联 `SecDefaultAction` 新断言）、前端 `typecheck`/`lint`/`build` 及 5 文件 26/26 用例、压测套件 14/14 Python 用例全部通过。
- **仍未执行项（`NOT_RUN`）**：目标 Linux/amd64 双机实机 HA 切换与 `HA_ROLLING` 滚动升级演练、公网真实 CA（Let's Encrypt）ACME 签发/续期闭环、国密客户端实机 TLCP 1.1 握手与双证压测、宿主机 `firewalld` 自动放行闭环（该 ECS 由云安全组托管）、线上反向回滚演练（`1.15.0 → 1.14.0`）、独立 APM ClickHouse/Kafka/Agent 数据面升级、Playwright E2E 及压测机物理万兆压测。
