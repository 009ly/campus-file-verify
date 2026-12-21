# P0/P1-A 实施与验收报告（0.3.0）

| 项目 | 内容 |
|---|---|
| 报告日期 | 2026-12-21 |
| 审查基线 | `a3a0365`（0.2.0，工作树已通过 221 项测试） |
| 实现分支/状态 | `fix/p0-p1a`；**当前工作树未提交、未推送、未打标签**（最终 commit/tag 由项目负责人完成） |
| 实施范围 | P0-01～P0-07、P1-A（FR-20、FR-21）；不实施 P1-B/P2/P3；不修改汇报 PPT |
| 环境 | Windows 11 10.0.26200 x64；Python 3.12.3；项目 `.venv`；Tkinter 8.6；`cryptography==51.0.1`；`mclbn256==1.3.5`；`pytest==9.2.0` |
| 结果 | **272 passed、0 failed、0 skipped**（项目 `.venv`，75.37 秒）；全新 venv 按 `requirements.lock` 安装后 **272 passed**（73.91 秒），`pip check` 无冲突 |
| 相关文档 | [README](../README.md)、[0.3.0 用户待办](../0.3.0_用户待办事项.md)、[测试报告](abe-test-report.md) §11、[验收检查表](abe-acceptance-checklist.md)、[缺陷清单](abe-defect-list.md)、[ADR-0005～0008](adr/README.md) |

## 1. 目标与范围核对

- 已实现审查计划的 **P0-01～P0-07** 与 **P1-A（FR-20 发送者签名/可信联系人，FR-21 登记/发布/领取/登记闭环）**。
- 未实施 P1-B（文件版本、数字签收、离线凭据、文件工作台、审计完整性增强）、P2（CP-ABE/策略可视化）、P3（在线多用户）。
- 未修改 `docs/ABE_安全分发_演示.pptx`；未重新生成截图；未改动本地真实 `data/`、`demo-data/` 或真实密钥。
- 旧 v1 包、旧 v1 manifest、旧公开参数、旧备份和原有 221 项测试基线保持；为 0.3.0 的故意变化（六页签、ABE DB 版本 2、CLI 格式）更新了对应测试断言，原验证目标未删除。

## 2. 实施结果总览

```text
审查基线 a3a0365:  221 passed（项目 venv；0 skipped）
0.3.0 工作树:      272 passed（项目 venv，75.37s；0 failed、0 skipped）
干净 venv:         272 passed（73.91s）；pip check 通过；依赖版本集合未新增
```

- 新增 51 项测试：`tests/test_fileops.py` 7、`tests/test_key_protection.py` 6、`tests/test_keytool.py` 1、UI 新增 9、`tests/abe/test_path_policy.py` 5、`test_backup_hardening.py` 9、`test_transactions.py` 2、`test_signed_public_params.py` 3、`test_signed_distribution.py` 4、`test_package_signature.py` 2、CLI 新增 2、第二遍解密失败注入 1。
- 既有测试中更新了 0.2.0 有意变化相关断言：ABE 窗口页签数 4→6、包列表新增 auth 列、ABE DB user_version 1→2、未知 envelope 版本由 2 改为 3、CLI 默认包列显示 v1 未签名、旧 `os.replace` monkeypatch 改到 `fileops._commit_temporary`、原过窄/易变断言（原始 base64 属性子串）改为结构化检查。原功能语义测试（A/B/C 矩阵、篡改、备份/恢复、登记核对等）未弱化。
- 本轮新增源码和测试；没有新增运行依赖。详细变更清单见 §8。
- 额外端到端冒烟（临时目录，非 `demo-data/`）：运行更新后的 `scripts/prepare_abe_demo.py --output <临时目录>` 成功；发送者上下文 `trust_state=aa_signed`；接收者已有预置发送者信任；使用 A 密钥解密密文包返回签名状态 `trusted`、输出与原文件字节一致、`history_saved=True`、`audit_saved=True`。临时演示目录随后删除，未触及本地 `demo-data/`。

## 3. P0 逐项证据

> 测试名即最小可重复验证；每项在项目 venv 处理下的结果均为通过。完整命令见 §7。

| 编号 | 问题/要求 | 实现/源码位置 | 主要测试 | 结果/未解决风险 |
|---|---|---|---|---|
| P0-01 | 动态/显式分发目录未共享同一解析；允许数据/密钥/数据库/备份目录混用；只做字符串前缀判断 | `path_safety.py`、`abe/directories.py`、`authority.py`、`service.py`、`abe/cli.py`、`ui/*`；`validate_distribution_directory`、`validate_backup_destination`、`DistributionConfig` | `tests/abe/test_path_policy.py`（5）、`test_backup_hardening.py::test_known_backup_directory_is_rejected_as_distribution_directory`、符号链接/junction 组合项；Windows 大小写规范化测试 | 通过。真实 NTFS ACL/共享权限未人工验证（见 §11） |
| P0-02 | 发布/导入/输出存在“存在性检查+replace”竞争；覆盖失败残余临时文件 | `fileops.py`：`atomic_output`、`atomic_write_bytes`、`atomic_copy_file`、`_commit_temporary`、`file_lock`；`service.py`、`authority.py`、`abe/cli.py` 等调用点 | `tests/test_fileops.py`（7：目标存在拒绝、显式 overwrite、失败清理、提交失败保留旧目标、跨进程 no-clobber、跨进程锁）；发布/导入/解密覆盖拒绝回归 | 通过。在确认不支持 no-clobber 的文件系统上显式失败，不静默退回覆盖 |
| P0-03 | 旧私钥明文存储、缺失时自动换钥、启动不区分状态；升级会静默改变发送者身份 | `vault.py`（DPAPI/显式开发回退）、`keys.py`（`KeyManager`、`SigningKeyState`、`ensure_active_key`、`migrate_legacy_signing_key`、`rotate_signing_key`、`lock/unlock`、`export_active_public_key`）、`signing.py`、`keytool.py`、`ui/main_window.py` | `tests/test_key_protection.py`（6：加密/保管库、缺失不轮换且核对可用、缺失保管库、锁定/解锁、显式迁移、本地备份副本恢复）；`tests/test_keytool.py`（状态/导出/轮换需确认）；原私钥缺失/备份测试 | 通过。**P0-03 采用 OS 保管库/DPAPI 而非用户口令**：见 §4.1；迁移前旧明文副本、跨 Windows 用户/机器不可移植、进程内锁定等残余风险见 §4.1/§11 |
| P0-04 | 独立发送者只有未认证 `pk.json/schema.json`；无 AA 公开参数签名来源 | `abe/aa_signing.py`、`public_params.py`、`trust.py`、`authority.py`、`bootstrap.py`；`AASigningStore`、`build_manifest`、`parse_manifest`、`import_signed_public_parameters`、`export_signed_public_parameters`、`export_aa_signing_public_key` | `tests/abe/test_signed_public_params.py`（3：必须预置 AA 信任、篡改拒绝、已有系统拒绝）；UI `test_abe_window_imports_signed_public_parameters_after_trusting_aa`；CLI `test_cli_signed_public_parameter_export_trust_and_import` | 通过。AA 密钥信任仍靠独立渠道人工核对；无 PKI；读路径并发中间态见 §11 |
| P0-05 | 解密第二遍失败/恢复复制失败可能产生部分明文或半恢复；备份只是 copytree，公开参数两文件非事务 | `fileops.py`、`service.py`（staging 输出）、`authority.py`（staging 备份/恢复、参数加载回滚、可选 msk 口令）、`abe/backup.py`（范围/哈希清单/SQLite 快照）、`abe/transactions.py`（组提交/恢复）；恢复结果 `RestoreResult.msk_verified` | `tests/abe/test_backup_hardening.py`（9：清单/身份保留、未知文件拒绝、复制中断清理、错误口令、篡改不切换、切换后回滚、旧无清单备份、已知备份目录拒绝、DB v1 迁移）；`test_transactions.py`（2）；`test_service_integration.py::test_second_pass_write_failure_leaves_no_final_or_temp_output` | 通过。备份清单不是抗恶意重算的认证（见 §11）；读路径未全部加锁；强制终止可留下临时文件 |
| P0-06 | 主窗口登记/核对在 Tk 线程同步，长文件冻结；新建 ABE/主窗口后台模型未统一关闭保护 | `ui/main_window.py`（worker 队列、`_run_background`/`_poll_background`/`_finish_background`、`_on_close`、`_verify_and_send_selected`）、`ui/abe_window.py` 回调/关闭检查 | `tests/test_ui_smoke.py`：后台登记/核对、安全发送预填/阻止、主窗口后台关闭拒绝、ABE 完整后台流程、失败复位等 17 项 | 通过自动化。真实大文件 UI 响应、无取消、强制终止未承诺 |
| P0-07 | 列表把结构可解析说成有效；公开参数清单等动作未入审计；审计/历史失败可能误导 | `ui/abe_window.py`（auth 列、签名状态文本、`_warn_audit`）、`store.py`（事件/错误类别、可信公钥/历史表）、`service.py`（`PackageImportResult`/`PackageExportResult`、`history_saved` 等）、`authority.py`、`cli.py` | `tests/abe/test_signed_distribution.py`（审计/历史、未知/严格/撤销、公开显示名、v1 未签名）、UI 状态/审计警告、CLI 签名/列表测试；`test_package_transfer_write_failure_removes_temporary_file` 回归 | 通过。审计完整性链/防篡改日志属于 P1-B，未实施；状态仍依赖用户识别警告 |

## 4. P1-A 逐项证据与设计选择

### 4.1 P0-03 的显式偏离说明：OS 保管库 + 无用户口令

审查计划允许“审查过、成熟且可安全使用的 OS 密钥保管方案”，P0-03 选择：

- 私钥：`cryptography` PKCS#8 加密 PEM；每密钥随机 32 字节保管 secret；Windows `CryptProtectData`/`CryptUnprotectData` 保存/恢复密封 secret；不新增依赖。
- 状态：`NOT_INITIALIZED`、`READY`、`LOCKED`、`LEGACY_UNENCRYPTED`、`MISSING`、`CORRUPT`、`VAULT_UNAVAILABLE`。
- 已存在活动密钥时，缺失/损坏/保管库不可用不会生成新密钥；核对使用数据库中的可信公钥，不要求解锁签名私钥。
- 迁移：验证旧私钥与活动公钥指纹，原子替换，保留 OS 密封的旧私钥备份（`.legacy.bak`）；`keytool migrate-legacy --data-dir` 显式执行。
- 轮换：`keytool rotate --confirm`；旧密钥标记 retired，历史登记用旧公钥验证。
- 锁定：在当前进程内生效；重启后同一 Windows 用户由 OS 保管库自动解锁。**没有实现“每次启动用户口令解锁”**；这是为避免改变 FR-01～FR-07 调用语义，并受当前桌面单用户模型限制。
- 备份：同 Windows 用户/机器复制 `app.db` + `keys/`（含 `.vault.json`）可保留签名能力；跨 Windows 用户/机器不支持。旧明文 PEM 不会自动改写/删除，升级前必须先备份迁移。

### 4.2 FR-20 发送者签名（P1-A）

| 验收点 | 实现/证据 | 结果 |
|---|---|---|
| v2 签名对象完整、签名不出公开头 | `package_signature.py`：`signature_payload`、占位/最终化；JSON 规范对象含 header/ABE/schema/文件摘要、公开显示名、签名者公钥等；`test_package_signature.py`（2） | 通过 |
| 密文包格式 v2，和 v1 严格配对 | `envelope.py` 版本 1/2；`hybrid.py` manifest v1/v2、`schema_sha256`/`signature`；`test_v2_manifest_is_not_accepted_with_v1_header`、未知版本回归 | 通过 |
| 接收者本地信任与状态 | `store.py` `trusted_signers`；`service.py` trusted/untrusted/unsigned + 严格模式；`test_signed_distribution.py` unknown/strict/revoked/trusted | 通过 |
| 随包公钥不自动信任、未信任需人工确认 | `service.py`/`abe_window.py` 不自动写入可信表；UI 确认后仅本次 `untrusted`；`test_abe_window_untrusted_signer_prompts_and_retries_as_untrusted` | 通过 |
| 公开显示名仅 v2、原名、v1 兼容 | `hybrid.py`/`service.py`/UI 显示名；`test_custom_public_display_name_is_only_supported_for_signed_v2`；v1 头/清单一文件名校验 | 通过 |
| 严格模式持久化 | `settings.require_signed_packages`；`require_signed_packages()/set_require_signed_packages`；UI 复选框和 `test_abe_window_strict_mode_checkbox_persists_setting`；CLI `--require-signed` | 通过 |
| 签名错误/撤销不降级 | `UntrustedSignerError`、`ABEPackageSignatureError`；v1 与 v2 错误分类独立测试 | 通过 |

明确限制：签名不提供可信时间戳；不证明现实身份；无私钥泄露前/后的区分；本地撤销不传播；签名不把整个方案提升为 IND-CCA。

### 4.3 FR-21 登记/发布/领取闭环（P1-A）

| 验收点 | 实现/证据 | 结果 |
|---|---|---|
| 主窗口“安全发送”先核对再预填 | `ui/main_window.py::_verify_and_send_selected`、`_open_abe(prefill_source, source_registration_id)`；`test_main_window_secure_send_prefills_after_integrity_check`、`test_main_window_secure_send_blocks_changed_file` | 通过 |
| 来源登记校验，变更时阻止 | `AbeService.publish(source_registration_id=...)` 调 verify；UI 发布前再次验证；`test_signed_distribution.py` 来源登记引用测试 | 通过 |
| 解密后“验证并登记”与主窗口刷新 | `ui/abe_window.py` 回调 `verify_registration`/`register_receipt`/`on_registration_created`；UI 完整流程/登记回调用例 | 通过自动化；真实独立实测待负责人 |
| “打开文件位置” | `ui/abe_window.py` 打开目录，不执行文件 | 通过（资源管理器调用为系统行为） |
| 发件/收件历史 | `distribution_history` 最小字段；`AbeService._record_history`；UI 历史页 | 通过 |
| 公开显示名与原名 | 公开头显示名、加密清单原名；历史/审计不记录路径/属性值 | 通过 |
| 未认证旧包不自动变已认证 | 领取前状态和登记回调不改变发送者信任；旧版/未信任文案；UI/服务测试 | 通过 |

## 5. 数据、接口与兼容性

### 5.1 数据库

- `abe.sqlite` `user_version` 1→2：新增 `trusted_signers`、`distribution_history`；已有 `abe_systems`/`issued_keys`/`audit_events`/`settings` 数据保留。新增审计事件类型 `package_import`/`package_export`/`public_params_import`/`public_params_export`/`trust_import`；新增错误类别 `signature_invalid`/`signer_untrusted`/`signer_revoked`/`unsigned_package`。
- `app.db` 表结构/user_version 1 未改；登记/核对/日志服务保持。
- 0.2.0 程序读取 v2 ABE DB 可能因版本保护拒绝；降级请使用 0.2.0 兼容备份；没有自动降级脚本。

### 5.2 密文包/公开清单/密钥文件

- envelope header version 1/2；manifest version 1/2；未知/错配拒绝。v1 包仍在旧路径可读；低层和 CLI 无 signer 时可显式生成 v1 未签名包。
- `public-parameters.json` 为新增 AA 签名清单，不替换 `pk.json`/`schema.json` 旧格式；旧两文件导入状态为 `legacy_unsigned`。
- 签名私钥文件格式：顶层 `keys/signing-<id>.pem` 改为 PKCS#8 加密 PEM，并配 `.vault.json`；AA 签名身份使用独立 `aa-signing.pem/.pub.pem/.vault.json`。迁移会保留 `.legacy.bak`，不会自动改写旧数据目录。
- 备份新增 `backup-manifest.json`（受控范围 + SHA-256），旧无清单备份仍可恢复；备份不复制清单进恢复后的 ABE 目录（避免把备份元数据当运行数据）。
- 新写入路径：`fileops` 默认 no-clobber；`os.replace` 仅在显式 overwrite 使用。CLI/服务读取 v1 包并写入 v2 时按发布 signer 决定。

### 5.3 代码接口

- 新增 `fileops`、`path_safety`、`vault`、`signing`、`keytool`、`abe/aa_signing`、`public_params`、`package_signature`、`trust`、`backup`、`transactions`、`directories`。
- `AbeService.__init__` 增加 `signer_provider`；发布支持 `public_display_name`/`source_registration_id`；`import_package`/`export_package` 返回带 `audit_saved`/`audit_error` 的结果对象；`PublishResult`/`DecryptResult` 增加签名字段、历史字段、来源登记、公开/原文件名等；新增严格模式设置方法和信任方法。
- `AbeAuthority`：AA 签名身份初始化/导出、已签名公开参数导入导出、签名公开上下文加载、备份/恢复结果 `msk_verified`、`restore_from(..., admin_password=...)`、写锁/事务恢复；`CLI` 增加签名/信任/公开参数命令；`keytool` 新增。
- 入口：`bootstrap` 用本地密钥管理者提供 signer，并在启动时自动登记本机活动发送者公钥（不自动信任包内公钥；用户撤销后重启不重新添加）；`ui/main_window.py` 后台任务、签名公钥导出、安全发送、收件登记回调；`ui/abe_window.py` 六页签、信任/历史/严格模式/公开显示名、验证并登记。

## 6. 测试执行与性能

### 6.1 测试命令与结果

```powershell
# 项目 venv
.\.venv\Scripts\python.exe -m pytest -q
# 结果：272 passed in 75.37s（0 failed、0 skipped）

# 干净 venv：项目基础 Python 新建 venv，安装 requirements.lock
<new-venv>\Scripts\python.exe -m pip install -r requirements.lock
<new-venv>\Scripts\python.exe -m pip check
# 结果：No broken requirements found.
<new-venv>\Scripts\python.exe -m pytest -q
# 结果：272 passed in 73.91s
```

- 干净 venv 的 272 项结果在依赖安装完成后运行；依赖集合与 0.2.0 相同（仅 requirements 注释更新）。
- 测试中所有新增用例通过；0.2.0 的 221 项基线保留（含被更新的版本/UI/CLI 断言，原因记录在 §2）。
- 本轮没有修改真实 `data/`、`demo-data/`、PPT 或密钥；测试只使用 `tmp_path`/临时输出（性能脚本用临时目录/指定 JSON）。

### 6.2 性能重测

```powershell
.\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 --json docs\abe-performance-results.json
.\.venv\Scripts\python.exe scripts\benchmark_verification.py
```

- ABE 5 次中位数：Setup 0.000493 s、KeyGen 0.004613 s、Encrypt 0.002178 s、Decrypt 0.000922 s、A2BE Decrypt 0.001109 s；10 MiB 服务层发布 0.123978 s、解密 0.139804 s；100 MiB 流式文件 Python 堆峰值发布 20.050 MiB、解密 12.101 MiB（均达到目标）。
- 原登记/核对业务层：10 MiB 文件连续 5 次中位数 0.0343 秒（≤3 秒目标）；原始 SRS NFR-01 界面点击耗时仍需负责人在最终环境测量。
- 新性能 JSON：[abe-performance-results.json](abe-performance-results.json)（0.3.0）；0.2.0 基线保留在 [abe-performance-results-0.2.0.json](abe-performance-results-0.2.0.json)。本次没有单独测量签名/AA 验证的微基准；功能回归和上述目标测试覆盖 v2 路径。

## 7. 复现与验证方法

- 一键全量：`python -m pytest -q`。
- 新增失败注入/路径/密钥/备份测试可按文件名单独运行：
  - `python -m pytest tests/test_fileops.py tests/test_key_protection.py tests/test_keytool.py -q`
  - `python -m pytest tests/abe/test_path_policy.py tests/abe/test_backup_hardening.py tests/abe/test_transactions.py tests/abe/test_signed_public_params.py tests/abe/test_signed_distribution.py tests/abe/test_package_signature.py -q`
  - `python -m pytest tests/test_ui_smoke.py tests/abe/test_cli.py -q`
- 全新 venv 步骤见 §6.1；性能步骤见 §6.2。
- 签名密钥状态/迁移/轮换：`python -m campus_file_verify.keytool status|migrate-legacy|rotate|export-public --data-dir <DIR>`。
- 真实旧数据升级前先备份；本报告的任何测试都不会替代用户在真实 `data/` 上的迁移验证。

## 8. 变更文件清单

### 8.1 新增源码（12）

`campus_file_verify/fileops.py`、`path_safety.py`、`vault.py`、`signing.py`、`keytool.py`、`abe/aa_signing.py`、`abe/backup.py`、`abe/directories.py`、`abe/package_signature.py`、`abe/public_params.py`、`abe/transactions.py`、`abe/trust.py`。

### 8.2 修改源码

`__init__.py`、`config.py`、`crypto.py`、`database.py`、`errors.py`、`keys.py`、`bootstrap.py`、`abe/authority.py`、`abe/cli.py`、`abe/envelope.py`、`abe/errors.py`、`abe/hybrid.py`、`abe/keyfiles.py`、`abe/schema.py`、`abe/service.py`、`abe/store.py`、`ui/main_window.py`、`ui/abe_window.py`。

### 8.3 测试

新增：`tests/test_fileops.py`、`tests/test_key_protection.py`、`tests/test_keytool.py`、`tests/abe/test_path_policy.py`、`tests/abe/test_signed_public_params.py`、`tests/abe/test_signed_distribution.py`、`tests/abe/test_package_signature.py`、`tests/abe/test_backup_hardening.py`、`tests/abe/test_transactions.py`。
修改：`tests/test_ui_smoke.py`、`tests/abe/test_cli.py`、`tests/abe/test_hybrid_envelope.py`、`tests/abe/test_keyfiles_authority.py`、`tests/abe/test_service_integration.py`；新增第二遍失败注入和备份复制中断测试。

### 8.4 脚本/依赖/文档

- `scripts/prepare_abe_demo.py`：生成 AA 签名身份/验签公钥、签名公开参数、演示发送者公钥，并预置接收者发送者信任；密文包为 v2。
- `scripts/capture_abe_screenshots.py`：适配六页签设置页索引和主窗口后台核对等待；**未执行截图生成**。
- `requirements.txt`/`requirements.lock`：仅更新版本注释，未新增依赖。
- `README.md`、`docs/abe-requirements-addendum.md`、`abe-requirements-traceability.md`、`abe-system-design.md`、`abe-crypto-design.md`、`abe-envelope-format.md`、`abe-threat-model.md`、`abe-test-plan.md`、`abe-test-report.md`、`abe-defect-list.md`、`abe-user-guide.md`、`abe-demo-script.md`、`abe-acceptance-checklist.md`、`abe-release-notes.md`、`docs/adr/README.md`、`docs/adr/0004-...md`、新增 ADR-0005～0008、性能 JSON（0.3.0 + 0.2.0 基线）、本报告、根目录 `0.3.0_用户待办事项.md`。
- 未修改：`docs/ABE_安全分发_演示.pptx`、原始 SRS DOCX、用户真实 `data/`、本地旧 `demo-data/`、原 0.2.0 的既有截图。`docs/screenshots/` 仍是 0.2.0。

## 9. 人工/验收待办

完整清单见 [0.3.0 用户待办](../0.3.0_用户待办事项.md)，核心未完成：

1. 备份并显式迁移本机现有旧格式签名私钥；验证真实旧数据上的登记/发布/领取/登记；不把真实密钥/数据提交 Git。
2. 真实 Windows ACL、共享目录写权限、不同 Windows 用户隔离；DPAPI/备份跨用户/机器的部署限制确认。
3. 非开发人员按用户手册 §10 独立实测（六页签、信任/签名/安全发送/验证登记）；NFR-01 的界面点击耗时 5 次。
4. 0.3.0 新演示数据、截图和 PPT（负责人明确后续制作）；本次未改 PPT、未重拍截图。
5. 最终 Git 提交/标签/push（本次未做）、原 SRS DOCX 是否合并。
6. P1-B/P2/P3 未实施。

## 10. 未解决风险与诚实边界

- **OS 保管库**：DPAPI 绑定 Windows 用户/机器；同账户恶意进程/管理员/内存取证不在防护范围；进程内锁定不是跨重启锁；没有硬件密钥库。
- **v2 签名**：不提供可信时间戳、现实身份、全局撤销或私钥泄露前/后的区分；旧 v1 包仍无发送者认证；首次信任靠人工；撤销不传播。
- **备份**：`backup-manifest.json` 是普通 SHA-256 完整性清单，不是抗恶意重算的认证；恶意可重算者仍可修改备份；恢复仍需受控来源。备份不覆盖用户分发目录。
- **并发**：写操作/恢复有跨进程锁，但读路径未全部获取写锁；另一个进程在成组提交/恢复临界的读取可能看到短暂中间态；主界面为单用户串行操作。公开参数事务在下次启动会恢复。
- **强制终止/清理**：staging/临时文件可能残留，但没有可误认成功的最终明文/包；无安全擦除/SSD 历史清理承诺。
- **旧数据**：未自动迁移/删除旧 PEM；用户必须先备份；迁移前旧文件副本可能仍存在磁盘/备份，需要负责人处置。
- **能力范围**：BN254 约 100-bit；无 CP-ABE/完整策略隐藏/CCA 声明/动态撤销/在线服务；P1-B/P2/P3 未实现。
- **未人工验证**：真实 ACL、独立用户实测、真实旧数据迁移后验证、界面点击 NFR-01、旧机器/目标机性能、演示 PPT/截图更新。

## 11. 提交状态

- 当前处于 `fix/p0-p1a` 分支的工作树，基于 `a3a0365`；**未创建 commit、未 push、未打标签**（此状态也记录在验收检查表和用户待办）。项目负责人审阅 diff 后决定提交；提交前请勿包含真实密钥、真实 `data/` 或公开演示密钥库之外的用户文件。

---

**报告结束。** 自动化和文档结果复跑命令见 §6/§7；人工项与残余风险见 §9/§10。所有“通过”均指本报告所列环境/测试的自动化结果，不代表未列的人工验收已经完成。
