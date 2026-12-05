# 九章 WDSP 更新与修复统计（2026-11-27 至 2026-11-29｜原子级标题版）

> **统计范围**：2026-11-27 ～ 2026-11-29（对应版本 `wdsp-v1.18.0` ～ `wdsp-v1.24.0`，全部已提交、打标并推送至 `origin/main`）
> **更新截止时间**：2026-11-29 17:48（CST）

## 汇总统计

| 日期 | 对应版本 | 更新 | 修复 | 合计 |
|---|---|---:|---:|---:|
| **2026-11-27** | `v1.18.0` / `v1.19.0` | 10 | 29 | 39 |
| **2026-11-28** | `v1.19.1` / `v1.20.0` / `v1.20.1` / `v1.21.0` / `v1.21.1` / `v1.22.0` | 15 | 6 | 21 |
| **2026-11-29** | `v1.23.0` / `v1.23.1` / `v1.24.0` | 13 | 17 | 30 |
| **合计** | **`wdsp-v1.18.0` ～ `wdsp-v1.24.0`** | **38** | **52** | **90** |

---

## 2026-11-27（`v1.18.0` / `v1.19.0`）

### 更新（10）

1. 自定义拦截页面与多版本管理（可视化/HTML 双模式、HTML/CSS 净化、4 套内置预设、不可变版本回滚及全局/应用×场景绑定）
2. 防护规则库提取并展示原始 SecRule 指令原文（保留多行格式与链式子规则）
3. 防护策略生效内容全景视图（生成指令、加载阶段、覆盖/自定义规则/例外及单条规则生效态与原文）
4. 例外策略实际编译内容预览（展示 WAF 真实 SecLang 与 API 例外编译 JSON）
5. 网关内置 LLM 安全检测规则只读目录（直接读取编译期正则，在「LLM 安全策略」页呈现）
6. 升级 `coraza-caddy` 至 `v2.6.0` 并补齐 WebSocket（`ws://`/`wss://`）全链路支持、集成测试与 SBOM 同步
7. CI 流程升级 Go 1.25.6、增加 OpenAPI 合并防漂移检查与宿主机运维/升级/离线交付 Python 回归套件
8. 应用级 HTTP 代理响应压缩（Caddy `encode`：`zstd`/`gzip`，保持明文检测并自动跳过已压缩/SSE/小响应）
9. 源站连通性测试私网受控放行与 CIDR 白名单（支持系统设置在线配置，始终硬拦截回环/链路本地/云元数据）
10. 系统告警全量中文化（统一规范后端告警标题/摘要/类型及顶栏弹窗、列表页与维护窗口文案）

### 修复（29）

1. 修复网关全部 ResponseWriter 包装器处理 HTTP 101 升级、1xx 信息响应、嵌套 `Unwrap` 劫持及 Hijack 后误触发 Flush/Finish/状态码伪造问题
2. 修复静态 Caddyfile（主配置与 `tproxy-lab`）中安全响应头与 `coraza_waf` 链序不一致
3. 修复网关配置发布读取应用、访问控制规则与限流策略受默认 20 条分页上限截断
4. 修复 8 个网关策略加载器遇到真实数据库故障时静默降级忽略（改为 fail-hard 中止发布，仅兼容旧库未建表）
5. 修复配置应急回滚重注入密钥强依赖完整 `BuildGuardConfig` 导致策略表损坏时回滚失败
6. 修复 `stripAPIGuardSections` 遗漏剥离强流程、gRPC 绑定、MCP 目录/绑定、机器身份与授权快照元数据等新增配置段
7. 修复配置回滚重放未清零新增 runtime 标志及强流程-only 快照缺失 HMAC 密钥重注入
8. 修复 `CaddyClient.GetCurrentConfig` 4 MiB 上限静默截断大型配置（提升至 32 MiB 且超限 fail-closed）
9. 修复 LLM 安全检测器未展开 JSON 数组嵌套元素导致多轮对话提示注入/违规内容/PII 漏检且 `message_index` 写死为 `0`
10. 修复 API 动态防护响应相位未将 `Exceptions` 透传给决策引擎导致响应侧已豁免规则误阻断
11. 修复启用 MCPGuard 时请求 `r.URL` 为 `nil` 触发空指针 panic
12. 修复响应侧拦截与 fail-closed 抑制缺失访问日志阻断标注及流式 fail-open 归因误报为 `file` 检测器
13. 修复 L7 响应头拦截在捕获丢弃后未回落执行自定义 L7 响应动作
14. 修复 `MCPSSEWriter` 预算降级返回值违反 `io.Writer` 契约及未识别 `\r\n\r\n`/`\r\r` SSE 事件边界
15. 修复 Valkey 令牌桶限流脚本缺少 `ARGV[5]=limit` 导致已用量口径不一致及异常回复切片越界 panic
16. 修复 `mirrorcap` 超并发上限或无消费者时仍拉起多余丢弃 goroutine
17. 修复 `tlsmux` HTTP/1.0 回源无界读取请求体存在 OOM 风险（增加 32 MiB 硬上限）
18. 修复 `tlsmux` `MuxListener.Close()` 与并发 `deliverReady()` 数据竞争及残留连接 FD 泄漏
19. 修复 `xdpguard` 内核 LPM Trie Map 满容量同步先增后删触发 `E2BIG` 引发 fail-open 摘除 XDP 链接
20. 修复 AI 运维 Agent 处理短切片、短事件 ID 或异常/空工具返回时触发越界或类型断言 panic
21. 修复 AI 模型流式 SSE 客户端不兼容 CRLF 事件分隔符及流中途断连静默伪装为成功返回
22. 修复授权确认模块读取已废弃设置键 `authz.clock_skew_max_seconds` 导致时钟偏移配置与网关运行态失配
23. 修复 `crssync` 独立 CLI 硬编码路径与数据库口令风险（改为 flags/环境变量读取且缺口令 fail-closed）
24. 修复升级执行器禁止宿主机挂载路径白名单过窄（补禁 `/var/run`、`/run`、`/var`、`/opt`、`/home`）
25. 修复升级执行器任务失败后未清理 `$WORK_DIR/$CURRENT_JOB` 临时工作目录
26. 修复 `build-upgrade-pack.sh` 自动规划忽略普通 `ops/` 宿主机脚本导致漏报需走完整升级包
27. 修复 openEuler/兆芯离线安装自解压头在缺少 `rpms/rpms.sha256` 时静默跳过校验
28. 修复 `Makefile` `build-server` 目标指向无效路径 `./cmd/server` 及 `.PHONY` 声明缺失
29. 清理仓库误跟踪的 Python `__pycache__/*.pyc` 字节码文件及 `.dockerignore` 无效残留条目

---

## 2026-11-28（`v1.19.1` / `v1.20.0` / `v1.20.1` / `v1.21.0` / `v1.21.1` / `v1.22.0`）

### 更新（15）

1. 纯离线 WAF 规则包验签、静态安全门禁、版本化软链存储与离线制包/验签 CLI
2. 离线规则包跨模块热生效联动（网关显式版本配置、规则软归档、`mirrorcap` 无重启热重载、升级互斥与失败/漂移告警）
3. 离线规则包 HA 双机先备后主同步（`hasyncd` 独立验签、脑裂保护与受控降级重同步）
4. 离线规则包全拓扑版本化 `gateway-rules` 卷交付、升级不降级保护与全裸机/SELinux 适配
5. FULL 备份归档自动封入当前生效签名规则包及灾备恢复独立重验还原
6. 离线 WAF 规则包两步式上传预览、一键生效与历史回滚 Web 管理界面
7. GeoIP 归属地库多槽位管理、零重启无锁热重载与 3 版本可逆回滚（`ip2region`/`DB-IP`/`MaxMind` 在线定时与离线上传）
8. GeoIP 归属地库 HA 备节点签名推送同步与集群一致性检测
9. 威胁情报 IP 黑名单多源订阅同步、空集/骤降/连续失败熔断与安全出站网络控制层（DNS 防重绑定与代理认证加密）
10. IP 库与威胁情报管理页面及 GeoIP/威胁情报 4 类系统告警联动
11. 威胁情报新增 3 个活跃官方预置源（`IPsum Level 5`、`Spamhaus DROP`、`Emerging Threats`）及精确出站白名单放行
12. 多受众视角安全报告体系（`EXEC` 领导决策专报、`OPS` 安全运维版、`DEV` 研发整改版、`COMPREHENSIVE` 综合完整版）
13. 5 类行业属性报告定制（通用/金融/能源/公安/国防）与 HTML/PDF/Word 横竖版 A4 导出
14. 情报中心统一导航整合（聚合威胁情报 IP 库、GeoIP 快捷入口与漏洞情报）
15. PDF 中文字体（`NotoSansCJKsc-VF.ttf`）全链路构建与镜像层交付双门禁校验

### 修复（6）

1. 修复 Coraza v3.7.0 重复定义 `SecDefaultAction` 导致网关发布 `/load` 返回 400
2. 修复 `sanitizeCaddyError` 500 字节截断过短掩盖嵌套处理器根因错误（扩至 2000 字符按 rune 安全截断）
3. 修复 WAF/CRS 内部规则与排除规则（`905100`/`905110`）归类不全、中文规则名检索缺失及策略生效详情展示缺陷
4. 修复 `mirrorcap --healthcheck` 未降权至 `1000:1000` 导致访问 `0750` `gateway-rules` 卷报 `permission denied` 阻塞全量升级
5. 修复已停用 `abuse.ch SSLBL` 威胁情报预置源残留问题（无在册规则安全清理、有存量规则自动停用转纯离线保留）
6. 修复 PDF 报告中文表格分页折行溢出及干净 worktree 构建静默丢失中文字体问题

---

## 2026-11-29（`v1.23.0` / `v1.23.1` / `v1.24.0`）

### 更新（13）

1. Web 全量编排升级（`update-full`）统一签名包协议与构建自检（内嵌单行 `manifest.sig`、`min_executor_protocol: 2`）
2. 宿主机升级执行器 v2：零特权 `O_NOFOLLOW` 防 TOCTOU 校验、WAL 2PC 崩溃自恢复、8 阶段实时进度与新 inode 原子自更新
3. 全量升级 `apply.sh`/`rollback.sh` 增强（复核既有备份 ID 哈希、延后卷/权限迁移至切换阶段、白名单状态加载与 overrides/profiles 还原）
4. 升级后端大包分片断点续传（`WriteAt` 零翻倍写盘、单遍流式验签）、能力探测接口与 4 项新增预检及 HA fail-closed 保护
5. 升级管理页面重构（大包分片上传/速率/ETA/取消续传、风险披露、7 步宿主机阶段时间轴与就绪后重载）
6. 升级失败码全量中文化与可执行排障指引面板（含一键复制宿主机命令）
7. 交付卫生加固（补齐根/网关/前端 `.dockerignore` 并强化离线包/升级包/裸机产物卫生校验）
8. 自定义 WAF 规则支持响应阶段检测（阶段自动推导、请求/响应变量混选与非集合 `:selector` 校验及事件归一化）
9. 自定义规则填写说明抽屉与 10 套请求/响应实战规则案例一键套用
10. Coraza 响应体检查扩展覆盖 JSON/XML/JS 业务与 API 类型（严格排除 SSE 与二进制流）
11. API 数据流向与 APM ClickHouse 降级态精细化区分（未配置 / 存储不可用 / 无数据 / 空图）
12. ClickHouse 数据面表结构（`wdsp.api_observations`/`wdsp.data_flow_contributions`）按需自动初始化与升级/健康检查校验
13. ClickHouse DSN 全链路脱敏加固与错误日志防口令泄露

### 修复（17）

1. 修复 `apigeo.UpdateSlotConfig` 复用 SQL 参数类型推导冲突（PostgreSQL `42P08`）及 Cron/预设名长度与控制字符校验缺口
2. 修复前端 GeoIP、威胁情报与出站网络设置校验不严及后端错误未显式透出问题
3. 修复 `ops/lib/signing.sh` 在 Linux GNU `base64` 下 76 列折行与离线包 `files_manifest_sha256` 序列化不一致
4. 修复分片上传末片稀疏写使逻辑文件大小虚高绕过磁盘空间预留校验
5. 修复后端重启导致 `VERIFYING` 状态分片上传会话永久滞留锁死并发槽位（增加超时回收与允许取消）
6. 修复分片上传异步校验内部错误吞没与瞬时入库失败未恢复 `payload.part` 供重试
7. 修复开机孤儿作业清扫顺序缺陷（防止误关调度器刚晋升的 `SCHEDULED` 任务）及 `update-full` 超时时间与回滚失败原因丢失
8. 修复升级包清单路径校验不严及对已回滚/预切换失败作业重复触发破坏性数据库还原
9. 修复宿主机执行器非 UUID 文件名与 `job_id` 伪造风险，以及空 `package_type` 触发 `IFS` 字段错位解析
10. 修复宿主机执行器未独立校验 `min_executor_protocol`/`min_executor_version`（改为根侧独立门禁不轻信 API 预检）
11. 修复全量升级与回滚遗漏旧 `compose-overrides.d` 及活跃 profile（`pcapd`/`hasyncd`）服务旧镜像采集与还原
12. 修复宿主机崩溃恢复失败引发重启死循环（归档事务并保留诊断日志）、恢复等待超时与稳定性重试边界
13. 修复前端全量升级 CLI 命令参数缺漏、`host_disk` DTO 字段不对齐及非致命告警自动跳转保护缺陷
14. 修复 `web/Caddyfile.docker` 对 `/api/v1/upgrades/*` 反代流式上传超时截断
15. 修复 `.dockerignore` 与 `gateway/.dockerignore` 通配 `**/coverage/` 误排除 Go 生产包导致容器构建失败
16. 修复 Coraza `SecAuditLogRelevantStatus` 导致 `OBSERVE/LOG` 规则在 200 响应下漏记审计日志及未命中 404/500 刷盘问题
17. 修复 ClickHouse 运行期网络断连/EOF/超时导致坏连接被永久缓存无法自愈
