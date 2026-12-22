# 版本说明（ABE 安全分发扩展）

| 项目 | 内容 |
|---|---|
| 当前版本 | `campus-file-verify` 0.4.0（P1-B 优先功能 + Windows 打包；2026-12-22） |
| 适用代码 | 分支 `feat/p1b-v0.4.0`，基于 0.3.0 检查点 `1bf3b1c`；分支已推送、未打标签；远端 CI 以该分支最新 Actions 记录为准 |
| 当前测试 | 项目 `.venv`：321 passed；全新 venv 按 requirements.lock：321 passed；0 failed、0 skipped |
| 本轮范围 | FR-22 文件版本/快照/恢复、FR-23 数字签收回执、FR-24 独立离线验证凭证、FR-25 文件工作台、Windows 打包/演示/CI；**FR-26～FR-28 未实施** |
| 详细记录 | [0.4.0 P1-B 实施记录](p1b-v0.4.0-implementation-report.md)、[格式变更](p1b-v0.4.0-format-changes.md)、[人工验收清单](p1b-v0.4.0-acceptance-checklist.md)、[0.4.0 性能 JSON](p1b-v0.4.0-abe-performance-results.json)；0.3.0 记录如下保留 |

> 以下 §1 起的 0.3.0 细节保留为历史记录；其中“P1-B 未实施”等表述仅适用于当时的 0.3.0。0.4.0 的变更、测试和未完成项以 [0.4.0 P1-B 实施记录](p1b-v0.4.0-implementation-report.md) 为准。

## 1. 0.3.0 新增与修复

### 1.1 P0 安全与可靠性

- **P0-01 路径隔离**：集成分发/备份目录策略；拒绝与 ABE 数据、顶层签名密钥、数据库、已知备份目录的双向包含；处理 Windows 大小写、符号链接/junction；动态设置只在验证后保存。
- **P0-02 原子无覆盖**：新增 `fileops`，统一默认 no-clobber、显式覆盖、临时文件 fsync、失败清理和跨进程文件锁；密文包、解密输出、备份目标、密钥/清单文件写入等共用。
- **P0-03 签名私钥保护**：本地签名私钥改为 PKCS#8 加密 + Windows DPAPI 保管（每密钥随机 32 字节 secret）；区分未初始化/就绪/进程锁定/旧版未加密/缺失/损坏/保管库不可用；旧 PEM 必须显式迁移；缺失/损坏不自动轮换；轮换显式；核对不要求解锁签名私钥；主窗口可导出当前签名公钥。
- **P0-04 AA 已签名公开参数**：AA 初始化生成独立 RSA-PSS 签名身份；发送者先预置 AA 验签公钥再验证 `public-parameters.json`；清单绑定系统 ID、suite、params_id、schema 版本/内容摘要、公钥摘要、AA 签名者；旧 `pk.json+schema.json` 路径保留并标记“旧版未认证”。
- **P0-05 事务性输出/备份/恢复**：解密第二遍写 staging 后 no-clobber 发布；备份先复制受控范围、SQLite backup API 一致性快照、SHA-256 清单校验后切换；恢复 staging、范围/指纹/manifest/可选 msk 口令校验、切换后加载失败回滚；公开参数成组事务与异常启动恢复；旧无清单备份兼容。
- **P0-06 界面后台与关闭保护**：主窗口登记/核对/安全发送前核对后台化；后台任务未完成时阻止关闭窗口；ABE 后台队列与主窗口联动；Tk 仅主线程更新。
- **P0-07 诚实状态与审计**：区分“结构可解析”“签名格式”“身份已验证”“未信任”“验签失败”“旧版未签名”；密文包/公开参数导入导出、信任、发布、解密和分发历史记录非敏感事件；审计/历史保存状态独立警告。

### 1.2 FR-20 发送者身份与文件签名验证（P1-A）

- v2 加密清单内包含 RSA-PSS/SHA-256 发送者签名；签名对象绑定格式/清单版本、ABE suite/params_id、schema 内容摘要、包 ID、公开头摘要、ABE 密文 SHA-256、文件清单、公开显示名、时间、签名者公钥等。
- 可信发送者以本地 `trusted_signers(role='sender')` 显式登记；未知签名者默认拒绝，人工核对指纹后仅在非严格模式下可“仅本次以未曾信任状态继续”；已撤销/签名无效直接拒绝；随包公钥不自动可信。
- 严格签名模式持久化设置：拒绝 v1 旧版未签名和未信任签名者；默认模式保留旧 v1 兼容但显示未认证。
- 支持自定义公开显示名（仅 v2）：公开头显示该名称，原文件名保存在加密清单且被签名绑定；v1 不允许自定义。
- 旧 v1 包/接收者密钥/清单继续可读；提供 v2 发布和无签名 v1 显式兼容路径。

### 1.3 FR-21 登记/发布/领取/登记闭环（P1-A）

- 主窗口“安全发送…”：先校验当前文件摘要/登记签名，再预填 ABE 发布页和来源登记编号；发布前再次核对；历史引用来源登记。
- 领取成功后“验证并登记…”：重新校验解密文件摘要后交给主窗口本地登记服务签名登记，刷新主窗口列表；“打开文件位置”仅打开目录。
- 本地发件/收件历史 `distribution_history`：时间、方向、包 ID、业务状态、引用登记 ID、错误类别；不保存路径/属性值/正文。
- ABE 窗口由四页签扩展为六页签：属性权威、加密发布、领取解密、可信公钥、分发历史、设置/帮助。

### 1.4 兼容性与接口/数据变化（重要）

- **数据库**：`abe.sqlite` `user_version` 1→2，新增 `trusted_signers`、`distribution_history`；启动可重入迁移，旧数据保留。`app.db` 保持 user_version=1。旧 0.2.0 程序可能拒绝读取 v2 ABE 数据库，降级前请使用旧备份。
- **签名密钥**：0.2.0 未加密 PEM 不会被自动迁移；必须备份后执行 `keytool migrate-legacy --data-dir <DIR>`。旧真实 `data/`、旧 `demo-data/` 本次未改写。签名私钥/保管库绑定当前 Windows 用户和机器，不能只复制 `.pem` 或跨用户/机器直接恢复。
- **密文包**：v1 与 v2 双版本；v1 写入仍可在不提供 signer 的低层/CLI 路径显式使用；默认桌面发布通过本地签名身份生成 v2。未知版本、v1/v2 错配、未知算法/签名算法降级拒绝。
- **服务/数据类**：`AbeService.import_package`/`export_package` 返回 `PackageImportResult`/`PackageExportResult`（带审计保存字段）；`PublishResult`/`DecryptResult` 增加签名字段、公开/原文件名、来源登记、历史/审计状态；新增 `UntrustedSignerError`/`ABEPackageSignatureError` 等；`AbeAuthority.restore_from` 增加可选 `admin_password`；`AbeAuthority` 新增签名公钥/签名参数导出导入 API；`AbeService` 构造函数支持 `signer_provider`。
- **CLI**：`publish --signed --public-name`；`decrypt --allow-untrusted --require-signed`；新增 `trust-aa`、`trust-sender`、`trust-list`、`import-signed-public`、`export-signed-public`、`export-aa-public`；`keytool status/migrate-legacy/rotate/export-public`。
- **文件/环境**：无新增运行依赖（requirements 仅更新注释）；ABE DB、manifest/backup 格式增量见 [格式说明](abe-envelope-format.md)、[系统设计](abe-system-design.md) 和 ADR-0005～0008。

## 2. 当前测试与性能

```text
项目 venv:  python -m pytest -q
            272 passed in 75.37s

全新 venv:  安装 requirements.lock -> pip check -> pytest -q
            272 passed in 73.91s（0 failed、0 skipped）

ABE 5 次中位数: Setup 0.000493 s; KeyGen 0.004613 s; Encrypt 0.002178 s;
                Decrypt 0.000922 s; A2BE Decrypt 0.001109 s;
                10 MiB publish 0.123978 s; 10 MiB decrypt 0.139804 s;
                100 MiB Python peak 20.050 MiB (publish) / 12.101 MiB (decrypt)
原登记/核对业务层: 10 MiB 中位数 0.0343 s
```

- 测试构成：0.2.0 基线 221 项 + 0.3.0 新增 51 项 = 272 项。
- 性能方法/原始样本见 [性能 JSON](abe-performance-results.json) 与 [测试报告](abe-test-report.md) §11；0.2.0 原始样本保留在 [abe-performance-results-0.2.0.json](abe-performance-results-0.2.0.json)。

## 3. 已知限制与残余风险

- 无动态撤销、无全局发送者撤销/可信时间戳/PKI、无 CP-ABE/完整策略隐藏、无完整方案 CCA 声明、无在线多用户服务；P1-B/P2/P3 未实施。
- 旧 v1 包没有发送者认证。v2 发送者签名只能证明某把本地可信发送者公钥对应私钥签署了包，不能证明现实身份、签名时间或私钥未泄露。
- 首次信任 AA/发送者公钥靠独立渠道人工核对；本地撤销不会传播给其他接收者；错误信任会使来源判断失效。
- DPAPI 保管库依赖 Windows 用户，进程内锁定不等于跨重启锁；没有硬件密钥库/HSM；终端被攻破/管理员/侧信道不在防护范围。跨用户/机器签名密钥导出未实现。
- 备份清单是普通 SHA-256 完整性清单，不是抗恶意重算的认证；备份权限仍需受控。读路径未全部与写锁串行；强制终止可能留下临时文件；没有安全擦除保证。
- 0.3.0 新截图/汇报 PPT 尚未制作；现有 `docs/screenshots/`、`docs/ABE_安全分发_演示.pptx` 和本地旧 `demo-data/` 仍为 0.2.0，旧材料不能作为 0.3.0 新功能证据。
- 真实 Windows ACL、不同用户隔离、非开发人员用户手册实测、NFR-01 界面点击耗时、真实旧数据迁移后验证、最终 Git 提交/标签、SRS DOCX 合并仍未完成，见 [0.3.0 用户待办](../0.3.0_用户待办事项.md)。

## 4. 交付物索引

- [README](../README.md)、[0.3.0 用户待办](../0.3.0_用户待办事项.md)、[P0/P1-A 实施报告](abe-p0-p1a-implementation-report.md)
- [需求增补](abe-requirements-addendum.md)、[需求追踪矩阵](abe-requirements-traceability.md)、[验收检查表](abe-acceptance-checklist.md)、[缺陷清单](abe-defect-list.md)
- [密码设计](abe-crypto-design.md)、[系统设计](abe-system-design.md)、[格式说明](abe-envelope-format.md)、[威胁模型](abe-threat-model.md)
- [测试计划](abe-test-plan.md)、[测试报告](abe-test-report.md)、[性能 JSON](abe-performance-results.json)、[0.2.0 性能 JSON](abe-performance-results-0.2.0.json)
- [用户手册](abe-user-guide.md)、[演示脚本](abe-demo-script.md)、[ADR 索引](adr/README.md)
- 0.2.0 历史材料：`docs/ABE_安全分发_演示.pptx`、`docs/screenshots/`、[阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)

---

## 5. 历史版本：0.2.0（ABE 阶段 0–8）

0.2.0 于 2026-12-20 完成 FABESA 图 4 KP-ABE 阶段 0–8：图 4 Setup/KeyGen/Enc/Dec、A2BE 属性和条件适配、混合密文包/密钥文件、AA/接收者/独立发送者模式、审计/备份恢复、四页签 ABE 窗口/CLI、安全与性能测试、需求增补/设计/威胁模型/用户手册/演示数据/截图/PPT。历史测试为 **221 passed**（项目与干净 venv；0 failed、0 skipped），基准为 Setup 0.000481 s、KeyGen 0.004593 s、Encrypt 0.002111 s、Decrypt 0.000901 s、A2BE 0.000776 s、10 MiB 发布/解密 0.087043/0.070898 s、100 MiB 峰值 20.046/12.096 MiB。

0.2.0 的限制（无发送者签名、无 AA 签名参数、无 DPAPI 私钥保护、无路径/备份事务等）已在 0.3.0 做上述增补；其历史文档和演示材料保留，其中与 0.3.0 冲突的表述以本版本说明、README 和 P0/P1-A 实施报告为准。

**文档结束。** 正式提交/标签后请由项目负责人把实际 commit/tag 写入本说明。
