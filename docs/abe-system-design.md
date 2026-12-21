# ABE 安全分发系统设计

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.1（2026-12-21 增补 0.3.0 架构修订） |
| 日期 | 2026-12-20（基线）；2026-12-21（增补） |
| 适用代码 | `campus-file-verify` 0.3.0（2026-12-21 工作树；Git 提交/标签待项目负责人完成） |
| 相关文档 | [实现计划](abe-distribution-implementation-plan.md) §4、[密码设计](abe-crypto-design.md)、[格式说明](abe-envelope-format.md)、[实施报告](abe-p0-p1a-implementation-report.md) |

> **0.3.0 阅读说明**：本文件 §1～§10 是从 0.2.0 系统设计保留的基线；其中关于“四个页签”“无发送者认证”“备份直接 copytree”“公开参数无签名”等表述已被 0.3.0 修订。P0/P1-A 的模块、数据模型、签名与信任、原子提交/路径隔离/事务恢复、六页签界面和主窗口后台任务以 **§11 为准**。

## 1. 架构与角色

```text
                         ┌──────────────────────────────────────┐
                         │      本地桌面应用（Tkinter）          │
                         │  MainWindow ── "ABE 安全分发" 按钮     │
                         │                 │                    │
                         │          ┌──────▼──────┐             │
                         │          │  ABE 窗口    │             │
                         │          │ AA/发送/领取 │             │
                         │          │ /信任/历史/设置六页签 │         │
                         │          └──────┬──────┘             │
                         │                 │ 后台工作线程          │
                         │          ┌──────▼──────┐             │
                         │          │ AbeService  │             │
                         │          └──┬───────┬──┘             │
                         │             │       │                │
                         │      ┌──────▼──┐ ┌──▼──────────┐      │
                         │      │AbeAuthority│ │密码/包模块    │      │
                         │      │(AA 操作) │ │kpabe/hybrid/  │      │
                         │      │         │ │envelope/...   │      │
                         │      └──┬───┬──┘ └──────────────┘      │
                         └─────────┼───┼─────────────────────────┘
                                   │   │
                    ┌──────────────▼┐ ┌▼───────────────┐
                    │ ABE 本地数据   │ │ 共享分发目录    │
                    │ aa/abe.sqlite  │ │ *.cfvabe 密文包 │
                    │ pk/schema/msk  │ └────────────────┘
                    │ keys/*.cfvakey │
                    └────────────────┘
```

角色（与需求增补一致）：

- **属性权威（AA）**：初始化参数，维护属性字典，核验接收者属性，签发/重签发密钥，备份/恢复；持有 msk。
- **发送者**：只使用公开参数（可在独立数据目录导入 `pk.json` 和 `schema.json`）；选择文件、条件、分发目录，产生密文包。
- **接收者**：使用自己的口令保护 `.cfvakey` 和分发目录，在独立数据目录中领取；不需要 AA 状态库或 msk。
- **分发目录/共享存储**：不可信存储，只应存 `.cfvabe` 密文包和公开文件；首版通过文件交换或共享目录离线分发。
- 原有登记/核对角色与功能保持独立；ABE 不修改 `app.db` 的表结构。

## 2. 模块职责

| 模块 | 职责 | 关键对象/函数 |
|---|---|---|
| `config.AppPaths` | 数据目录、ABE 数据目录、分发目录、数据库/密钥路径 | `ensure()`、`abe_*` 路径属性 |
| `bootstrap` | 启动装配，构造原有数据库/RSA 服务和 ABE 子应用；把本机签名身份注入 `AbeService` | `Application`、`AbeApplication`、`build_application()` |
| `fileops` | 原子输出、no-clobber 提交、显式覆盖、跨进程文件锁 | `atomic_output`、`atomic_write_bytes`、`atomic_copy_file`、`file_lock` |
| `path_safety` | 路径规范化/双向包含策略 | `validate_distribution_directory`、`validate_backup_destination` |
| `keys` / `vault` / `signing` | 本地签名密钥状态、PKCS#8+DPAPI 保管、显式迁移/轮换、公钥导出、签名身份封装 | `KeyManager`、`SigningKeyState`、`RsaSigner` |
| `keytool` | 签名密钥状态/迁移/轮换/导出命令行 | `status`、`migrate-legacy`、`rotate`、`export-public` |
| `abe/pairing.py` | MCL/mclbn256 加载兼容层、BN254 群/配对、HashToG1、序列化、随机源 | `g1_generator`、`pairing`、`random_nonzero_scalar` |
| `abe/schema.py` | 属性字典、属性规范化、发送条件、ANY 语义 | `AttributeSchema`、`SenderCondition`、`SenderSelection` |
| `abe/msp.py` | 单调布尔公式到 Lewko-Waters MSP；重建系数 | `PolicyNode`/`AccessPolicy`、`coefficients_for_rows` |
| `abe/kpabe.py` | 图 4 Setup/KeyGen/Enc/Dec；A2BE 选择行解密 | `setup`、`keygen`、`encrypt`、`decrypt_with_selected_rows` |
| `abe/adaptation.py` | 接收者 `own OR ANY` 身份策略、维度分支、发送条件适配 | `build_recipient_policy`、`select_decryption_rows` |
| `abe/hybrid.py` | 随机 GT 消息、HKDF、AES-GCM 清单与分块、填充、AAD；v1/v2 清单结构校验 | `derive_hybrid_keys`、`plan_file`、`encrypt_file_chunks`、`validate_manifest` |
| `abe/envelope.py` | v1/v2 公开头白名单、二进制分节、ABE 分节序列化、原子写入 | `EnvelopeHeader`、`write_envelope`、`read_header` |
| `abe/package_signature.py` | v2 发送者签名对象、占位长度、签名与验签 | `build_signed_manifest_skeleton`、`finalize_signed_manifest`、`verify_package_signature` |
| `abe/keyfiles.py` | 公钥 JSON、msk/接收者密钥文件、scrypt+AES-GCM 保护 | `save_public_key`、`save_recipient_key` |
| `abe/aa_signing.py` | AA 独立公开参数签名身份，不属于 msk | `AASigningStore` |
| `abe/public_params.py` | AA 签名公开参数清单的构建/解析/验证 | `build_manifest`、`parse_manifest`、`PublicParametersManifest` |
| `abe/trust.py` | 可信签名公钥文件读取与登记 | `read_public_key_file`、`register_trusted_public_key` |
| `abe/backup.py` | 备份范围预检、哈希清单、SQLite backup API 快照 | `scan_backup_root`、`validate_backup_directory`、`snapshot_sqlite_database` |
| `abe/transactions.py` | 公开参数成组提交、失败回滚和崩溃恢复 | `commit_public_parameter_group`、`recover_pending_public_parameter_transactions` |
| `abe/directories.py` | ABE 有效分发目录、已知备份目录设置解析 | `DistributionConfig` |
| `abe/store.py` | `abe.sqlite` 表、设置、审计、签发记录、可信公钥、分发历史 | `AbeStore`、`AbeSystemRecord`、`TrustedSignerRecord`、`DistributionHistoryRecord` |
| `abe/authority.py` | AA 系统、msk 解锁、签发/重签发、公开参数（legacy/已签名）导入导出、备份恢复 | `AbeAuthority`、`AbePublicContext` |
| `abe/service.py` | 签名 v2 发布/列表/解密、可信联系人校验、历史与审计、包导入导出 | `AbeService`、`publish_package`、`decrypt_package` |
| `abe/cli.py` | 无界面 ABE 流程（含 --signed、trust、已签名公开参数） | `init`、`issue`、`publish`、`list`、`decrypt`、`trust-*` |
| `ui/abe_window.py` | 六页签 ABE 窗口（权威/发布/领取/可信公钥/分发历史/设置）、后台线程、进度、错误提示 | `AbeWindow` |
| `ui/main_window.py` | 原有登记/核对窗口、后台任务、安全发送、签名公钥导出、ABE 入口 | `MainWindow._open_abe()`、`_verify_and_send_selected()` |

## 3. 数据模型与存储

### 3.1 路径

`AppPaths(data_dir, abe_data_dir=None, distribution_dir=None)`：

- 默认 ABE 数据目录为 `<data_dir>/abe`；
- 默认分发目录为 `<data_dir>/distribution`；
- 可用构造参数或环境变量 `CAMPUS_FILE_VERIFY_ABE_DATA_DIR`、`CAMPUS_FILE_VERIFY_DIST_DIR` 覆盖；
- 顶层程序参数：`--data-dir`、`--abe-data-dir`、`--distribution-dir`。

默认不把分发目录放入 `abe_data_dir`，避免密钥/msk 被误放到公开共享目录；程序不自动创建分发目录（用户必须选择或创建现有目录）。0.3.0 起动态配置、显式参数、签发、备份、恢复、解密输出等入口统一经 `path_safety` / `abe/directories.py` 检查：分发目录不得与 ABE 数据、顶层签名密钥、数据库或已知备份目录双向包含，并按解析后的 Windows 大小写/符号链接/junction 结果比较。

### 3.2 文件

```text
<data_dir>/app.db                       原登记/核对 SQLite（user_version=1）
<data_dir>/keys/signing-<id>.pem        PKCS#8 加密签名私钥
<data_dir>/keys/signing-<id>.pub.pem    公钥
<data_dir>/keys/signing-<id>.vault.json Windows DPAPI 保管密钥
<data_dir>/keys/signing-<id>.pem.legacy.bak  显式迁移后的 OS 密封旧私钥备份
<data_dir>/.<abe目录名>.cfv-abe.lock    ABE 跨进程写锁文件
<abe_data_dir>/abe.sqlite               系统/签发/审计/可信公钥/历史/设置（user_version=2）
<abe_data_dir>/pk.json                  公钥参数（公开）
<abe_data_dir>/schema.json              属性字典（公开）
<abe_data_dir>/public-parameters.json   AA 签名公开参数清单（可选/推荐）
<abe_data_dir>/msk.enc                  AA 主私钥（仅 AA 数据目录）
<abe_data_dir>/aa-signing.{pem,pub.pem,vault.json}  独立 AA 签名身份（必要时生成）
<abe_data_dir>/keys/<key_id>.cfvakey    接收者密钥文件
<distribution_dir>/<package_id>.cfvabe  密文包（v1 或 v2 签名）
```

- 发送者模式数据目录可含 `pk.json`、`schema.json`、`public-parameters.json`、`abe.sqlite`、可信公钥等，没有 msk；仅公开参数即可加密，但只有经预置 AA 公钥验证的签名清单才标为 `aa_signed`，否则标为 `legacy_unsigned`。
- 接收者模式只需要 `.cfvakey` 和分发目录；v2 包另需本地可信发送者公钥。没有 ABE 系统/公开参数也可解密。
- AA 备份目录是 `abe_data_dir` 的受控 staging 快照，包含上述公开/密钥文件和可选 AA 签名身份；恢复只允许在未初始化、没有公开参数的目录中执行。

### 3.3 `abe.sqlite` 表

| 表 | 字段 | 说明 |
|---|---|---|
| `abe_systems` | `id`（固定 1）、`params_id`、`schema_version`、`pk_file`、`msk_file`、`created_at` | AA 系统登记；仅 AA 数据目录存在通常的系统行 |
| `issued_keys` | `key_id`、`recipient_id`、`params_id`、`schema_version`、`attributes_digest`、`issued_at`、`status` | 只保存属性摘要，不保存属性值或密钥分量；状态 `issued`/`superseded` |
| `audit_events` | `occurred_at`、`event_type`、`package_id`、`result_category`、`error_category` | 仅允许受控事件/结果/错误类别；不含正文、属性值、口令、签名私钥或路径；失败也记录类别 |
| `settings` | `key`、`value` | 本地设置：分发目录、已知备份目录、AA 系统 ID、严格签名模式等 |
| `trusted_signers` | `key_id`、`role`（aa/sender）、`label`、`public_key_pem`、`added_at`、`status` | 本地可信验签公钥与显式撤销；只保存公开 PEM，不保存私钥 |
| `distribution_history` | `occurred_at`、`direction`、`package_id`、`state`、`registration_id`、`error_category` | 本地发件/收件最小历史；不保存路径、文件名、属性值或正文 |

数据库用户版本为 2；启动时从 0/1 可重入升级并保留已有数据（新增两张表）。每次操作使用独立 SQLite 连接并在异常时回滚。ABE 状态库与原 `app.db` 的事务和外键互不混合。

## 4. 主要时序

### 4.1 AA 初始化与签发

```text
AA 窗口 ─▶ AbeAuthority.initialize(password, schema?)
          ├─ 检查无已有系统/文件
          ├─ kpabe.setup() → pk, msk
          ├─ 保存 schema.json、pk.json、msk.enc（口令加密）
          ├─ 写入 abe_systems
          └─ 审计 system_init
接收者签发：
AA 窗口 ─▶ AbeAuthority.issue_recipient_key(...)
          ├─ 解锁 msk（管理员口令）
          ├─ 校验接收者属性，构造 own OR ANY 身份策略
          ├─ kpabe.keygen() → SecretKey
          ├─ 生成 key_id，写加密 .cfvakey（导出路径）
          ├─ 写 issued_keys（仅属性摘要）
          └─ 审计 key_issue
```

### 4.2 发布

```text
发送者窗口 ─▶ AbeService.publish(file, condition, distribution_dir, signer?)
               ├─ 加载公开上下文（pk/schema；可为仅公开参数模式）
               ├─ 计算原始文件/公开显示名、文件摘要、填充计划（4 MiB 分块）
               ├─ kpabe.encrypt(pk, S, 随机 GT M)
               ├─ HKDF 派生 file_key/manifest_key
               ├─ 无签名：v1 清单；有签名：构造占位 v2 清单并确定加密清单长度
               ├─ 生成公开头（v1/v2）、计算公开头摘要
               ├─ v2 用 signer 对规范签名对象签名 → 最终清单 → AES-GCM 加密清单
               ├─ 临时包：公开头 + ABE密文 + 加密清单 + 文件分块
               ├─ fileops 无覆盖原子提交（目标存在即失败）
               ├─ 写发件历史（成功发布）与审计 publish；分别返回审计/历史保存状态
               └─ 若从“安全发送”进入，发布前再次验证来源登记当前内容
```

### 4.3 领取

```text
接收者窗口 ─▶ AbeService.decrypt(package, recipient_key, output)
               ├─ 读取并校验公开头/格式长度
               ├─ 校验 params_id / schema_version
               ├─ 解析 ABE 分节，按 own/ANY 分支选行并解密 M
               ├─ 用 M 派生密钥并认证清单；校验清单版本与公开头版本一致
               ├─ v2：验证加密清单内发送者 RSA-PSS 签名（绑定公开头/ABE摘要/清单）
               │    ├─ 可信联系人：verified；未知：默认拒绝，人工确认后仅本次 untrusted
               │    └─ 严格模式/已撤销：拒绝；不回退当成 v1
               ├─ v1：显式标注 unsigned 旧版；严格模式拒绝
               ├─ 第一遍认证所有文件块并校验原文件 SHA-256
               ├─ 第二遍写入输出同目录 staging；完成认证/fsync 后 no-clobber 发布
               └─ 写收件历史与审计 decrypt（成功/失败类别分别返回状态）
```

### 4.4 公钥/公开参数模式

```text
旧版：AA ──export_public_key/export_schema──▶ pk.json + schema.json
     发送者 ──import_public_parameters──▶ 本地 pk/schema（无 msk；trust_state=legacy_unsigned）
新版：AA ──export_aa_signing_public_key + export_signed_public_parameters──▶
          aa-signing.pub.pem + public-parameters.json
     发送者先 import_trusted_aa_public_key，再 import_signed_public_parameters
     → pk/schema/public-parameters（无 msk；trust_state=aa_signed）
```

发送者模式中 `AbeAuthority.load_public_context()` 从文件构造 `AbePublicContext(system=None)`，带 `trust_state`/`signer_key_id`；`AbeService.publish()` 与普通发布共用密码路径，并在可信签名身份可用时生成 v2 包。独立接收者只需自己的 `.cfvakey`；v2 包另需可信发送者公钥。

### 4.5 备份/恢复

- 备份：`AbeAuthority.backup_to(destination)` 使用写锁、受控文件清单、SQLite backup API 一致性快照、同卷 staging 和原子切换；包含 msk/pk/schema/公开清单、接收者密钥、AA 签名身份等；拒绝数据目录内部、非空目录、未知文件/链接。备份清单记录 SHA-256，用于完整性检查，不是签名认证。
- 恢复：只允许没有系统登记/公开参数模式的目标；先校验文件范围、清单哈希、数据库系统记录、pk/schema 指纹；可选管理员口令解锁 msk 验证参数指纹；在 staging 中校验后原子切换，切换后参数加载失败切回原目录并审计。
- 恢复不会覆盖 AA 系统或公开参数模式目录；任何失败必须保留目标原状态。写入/切换受跨进程文件锁保护。
- 公开参数导入采用 §11 的成组事务，不再直接两次 replace。

### 4.6 密文包导入/导出

- 导入：读取/校验源公开头和文件总长度；目标固定为 `<package_id>.cfvabe`；通过 `fileops` 临时文件 + fsync + no-clobber 原子入库；拒绝覆盖已有同包 ID 文件。
- 导出：校验源包后复制到用户选择的文件；拒绝覆盖；UI 默认文件名为 `<package_id>.cfvabe`。
- 同名源/目标（已经在分发目录中）按不复制返回；任何临时文件失败都会清理。0.3.0 起导入/导出记录 `package_import`/`package_export` 审计事件，并返回独立 `audit_saved`/`audit_error` 状态；失败审计类别也记录。

## 5. 线程与界面模型

- 主窗口负责原有登记/核对、安全发送前核对、签名公钥导出和打开 ABE 窗口；登记/核对/安全发送核对均使用与 ABE 相同的后台队列模型，Tk 只在主线程更新。主窗口关闭时若自身或 ABE 窗口仍有后台任务，会提示等待而不销毁控件。
- ABE 窗口是单后台工作线程模型：同一时间只允许一个耗时操作（发布/解密/签发/导入/备份等）；按钮在操作期间禁用，进度通过 `queue.Queue` 和 `Tk.after` 回到主线程。
- worker 不调用 Tk 控件；文件路径、条件、密钥口令等输入在主线程快照后传入 worker。MCL 调用不并发，从而避免在多个线程中初始化/使用同一后端。
- 加密/解密/列表/主窗口登记核对使用进度回调；失败和操作完成后主线程清理 busy 状态、恢复按钮、进度条归零。主窗口队列只传最终结果，ABE worker 的进度消息由主线程轮询，当前没有取消机制。
- 关闭 ABE 窗口时：若操作进行中拒绝关闭；否则清空管理员口令、密钥导入口令、接收者密钥引用等内存状态后销毁 Toplevel。关闭窗口不影响主窗口；主窗口关闭时检查 ABE 窗口 busy 状态。
- 页签内容使用纵向滚动条，适配多属性维度和较高 DPI；窗口默认 1280×900，0.3.0 为六页签。

## 6. 错误处理

异常层次：`AppError`（项目用户错误）→ `ABEError` → 具体 `ABEValidationError`/`ABEFileError`/`ABEAuthorityError`/`ABEEnvelopeError`/`ABEHybridError`/`ABEDecryptError` 等。

| 场景 | 处理 |
|---|---|
| 公开头/版本/参数不匹配 | 安全拒绝；不输出文件；不显示策略值；未知版本/算法不降级 |
| 属性不满足/密文损坏 | 业务层统一提示 `"无法解密，可能属性不满足或密文损坏。"` |
| v2 签名无效/未知/已撤销/严格模式 | 验签失败或撤销直接拒绝；未知可人工确认后仅本次 untrusted；严格模式拒绝未签名/未信任；不回退成 v1 |
| 密钥口令错误/篡改 | 密钥文件统一拒绝，不泄露明文或区分细节 |
| 签名私钥缺失/旧版未迁移/保险库不可用 | 对应 `SigningKeyState` 和可读错误；不自动生成新密钥，核对仍可用 |
| 目录不存在/写失败/磁盘失败/路径重叠 | 可读的 ABE 文件/权限/路径错误；staging 临时文件按所有权清理，不留下有效半包 |
| 明文输出/备份/恢复中断 | 最终目标不出现半成品；恢复失败保持原状态；staging/事务目录可在下次初始化恢复 |
| 审计/历史保存失败 | 主体操作状态保留，返回/显示独立 `audit_saved`、`history_saved` 和错误文本；不把审计失败当作主操作成功或失败 |
| UI 意外异常 | 主线程显示通用错误；异常堆栈仅输出到 stderr 供开发诊断，不把 traceback 展示给普通用户 |
| CLI 错误 | 返回非零退出码，stderr 简明错误信息 |

安全相关错误不包含明文文件、属性值、密钥分量、口令、msk；审计只保存类别和包 ID。

## 7. 性能设计

- 文件按 4 MiB 分块读写；SHA-256、HKDF、AES-GCM 和 ABE 数据处理都不一次性载入整个文件；
- 文件按 KB/MB 桶填充，减少精确大小泄漏；超过 64 MiB 文件按 64 MiB 向上取整；
- ABE 群运算经 `mclbn256`；文件加密/解密和 scrypt 使用 `cryptography` 的本地实现；
- 接收者/发送者独立数据目录不要求 AA 系统，减少不必要加载；列表仅读公开头，不解密包内容；
- 性能测量和原始样本见 [性能 JSON](abe-performance-results.json) 与 [测试报告](abe-test-report.md)。

## 8. 与现有系统集成

- `bootstrap.build_application()` 同时构造原 `Application` 服务和 `AbeApplication`；`Application.abe` 包含 `paths/store/authority/service`；启动时用本机签名身份为 `AbeService` 提供 `signer_provider`，并把本机发送者公钥自动登记为本地可信联系人（用户撤销后不在重启时重新信任）。
- `MainWindow` 右上角提供“ABE 安全分发”和“导出签名公钥…”；登记列表提供“安全发送…”，先核对再预填 ABE 发布。`MainWindow._open_abe()` 惰性导入/创建单实例六页签 ABE 窗口；ABE 收件登记成功会回调刷新主窗口列表。
- 原 `app.db` 的表结构未改动；原登记/核对/日志服务保留，0.3.0 增加本地签名密钥保护、后台任务和公开发送者公钥导出。ABE 扩展失败不影响原数据库事务。
- 依赖仍为 `cryptography`、`mclbn256` 和 `pytest`，没有引入 Flask/网络依赖；详见 `requirements.txt`、`requirements.lock` 和 `THIRD_PARTY_NOTICES.md`。

## 9. 部署与运行模式

| 模式 | 启动方式 | 数据目录要求 |
|---|---|---|
| AA | `python -m campus_file_verify --data-dir <dir> --distribution-dir <dist>` | 有 AA 系统（`abe_systems`、msk）和独立 AA 签名身份；有可用于导出/签名的本地签名密钥 |
| 发送者 | 同上，指定发送者数据目录 | 有签名公开参数清单（或旧版 pk/schema）、本地签名密钥、本地可信联系人；无 msk |
| 接收者 | 同上，指定接收者数据目录 | 密钥文件可在任意本地目录导入；v2 需本地可信发送者公钥；无需 ABE 系统 |
| 演示 | `python scripts/prepare_abe_demo.py --output <新目录>` 后打开各角色目录 | 演示数据含公开演示口令；脚本已适配 v2/信任流程，旧本地演示目录需重新生成或迁移 |

真实多用户时应使用不同 Windows 账户/设备，并设置 ABE 数据目录、签名密钥目录和备份的 ACL；共享分发目录只读/有限写入。课程中不同 `--data-dir` 只是功能演示，不构成操作系统级隔离。Windows DPAPI 签名密钥和 ABE 备份不能跨 Windows 用户/机器直接复制到新环境。

## 10. 已知设计限制

- 条件合取、无动态撤销、无完整策略隐藏、无在线服务；0.3.0 增加 v2 发送者签名但不提供可信时间戳、PKI/证书链或完整方案 CCA 声明；详见 [威胁模型](abe-threat-model.md)、[实施报告](abe-p0-p1a-implementation-report.md) 和 [密码设计](abe-crypto-design.md)；
- 属性字典版本有版本号但没有动态迁移/删除 UI；已签名公开参数清单需要人工预置 AA 公钥；
- 无后台操作取消；高 DPI 下长表格字段仍建议调整列宽/窗口；关闭后台任务未完成窗口会阻止关闭；
- 备份只覆盖 ABE 数据目录，不含用户选择的共享分发目录；分发目录内的密文包按用户需要另行备份，备份清单不是抗恶意篡改的签名认证；
- 本地签名密钥由 Windows DPAPI 按当前用户/机器保护，锁定是进程内状态，跨 Windows 用户/机器的签名密钥备份不可直接移植；真实 Windows ACL、独立用户手册实测和界面点击耗时仍为待负责人完成的人工验收。

## 11. 0.3.0 架构增量与修订摘要

### 11.1 信任边界和组件

```text
本机 OS 用户（Windows DPAPI）
   └─ 签名密钥保险库 ──▶ 本地 RSA 签名私钥（PKCS#8 加密） ──▶ 登记签名 / v2 包签名 / 公钥导出
本地可信公钥表 (abe.sqlite.trusted_signers)
   ├─ role=aa     ──▶ 验证 public-parameters.json 的 AA RSA-PSS 签名
   └─ role=sender ──▶ 验证 v2 加密清单中的发送者 RSA-PSS 签名
AA 独立 RSA 签名身份（abe/aa-signing.*） ──▶ 公开参数清单签名（不参与 ABE msk 运算）
```

- 本地签名密钥保护：`keys.py` 的 `KeyManager` 通过 `vault.py` 生成随机 32 字节保管密钥并保存在 Windows DPAPI；私钥静态文件是 PKCS#8 加密 PEM。私钥缺失/损坏不会触发自动轮换；迁移、轮换、导出公钥通过显式接口或 `keytool`。
- AA 签名密钥独立于 ABE `msk` 和接收者密钥；已签名公开参数清单必须由 `trusted_signers(role='aa')` 中预置的 AA 公钥验证。旧版 `pk.json+schema.json` 路径保留，状态为 `legacy_unsigned`。
- v2 发送者签名使用同一本地 RSA 签名身份；接收者必须在 `trusted_signers(role='sender')` 中已经信任该公钥。签名密钥/验签公钥不进入公开头，签名值/签名者真实身份只出现在加密清单中。

### 11.2 v2 数据与清单约束

- 公开头 `version` 只允许 1/2；v1 对应 v1 清单，v2 对应 v2 清单，解密时强制配对，拒绝版本混用、未知版本和算法降级。
- v2 清单在 v1 字段基础上增加 `schema_sha256` 和 `signature`（algorithm/key_id/public_key_pem/value）；签名对象和规范编码见 [格式说明](abe-envelope-format.md) 与 [ADR-0005](adr/0005-v2-sender-signature-and-trusted-contacts.md)。
- v2 允许公开显示名：公开头 `file_name` 是显示名，加密清单中的 `file_name` 是原文件名；二者都被签名覆盖。v1 要求公开头与清单文件名一致，且没有自定义显示名规则。
- 接收状态在 `DecryptResult`/界面中区分 `trusted`、`untrusted`、`unsigned`，以及无效/撤销错误类别；严格模式由 `settings.require_signed_packages` 显式启用。

### 11.3 写路径和恢复

| 目标 | 机制 | 失败/进程异常处理 |
|---|---|---|
| 文件写出/导入 | `fileops.atomic_output` / `atomic_copy_file`：同卷临时文件、flush/fsync、无覆盖提交 | 失败删本次临时文件；最终目标不被覆盖；进程被杀可能留下 `.tmp`，不是有效目标 |
| 分发/备份路径 | `path_safety` 规范化+双向包含判断；动态设置只在验证后写 SQLite | 拒绝时不持久化错误设置 |
| 公开参数 | `abe/transactions.py` 事务目录、旧文件备份、状态日志，失败回滚 | 下次初始化恢复未完成事务；不是简单的“两个 replace” |
| ABE 备份 | 受控文件范围清单 + SQLite backup API 快照 + staging + 文件锁 | 失败清理 staging、目标不出现；旧版无清单备份兼容读取 |
| ABE 恢复 | staging 中检查清单/文件范围/公钥/字典/系统/可选 msk，再原子切换并重新加载 | 切换后加载失败切回原数据目录；拒绝非空/未知目录 |
| 解密输出 | 先验证 ABE/清单/签名/文件块，再在同目录 staging 写出并 no-clobber 发布 | 任意步骤失败无最终明文；禁止写入分发目录/AA 数据/签名密钥目录 |

### 11.4 主窗口与 ABE 窗口

- 主窗口新增“安全发送…”“导出签名公钥…”，打开 ABE 时注入 `register_receipt`、`verify_registration` 和登记刷新回调；安全发送前核对与发布前复核均调用 `VerificationService.verify`。
- ABE 窗口六个页签：属性权威、加密发布、领取解密、可信公钥、分发历史、设置/帮助；新增可信公钥导入/撤销、已签名公开参数导入/导出、严格模式复选框、收件后“验证并登记/打开文件位置”。
- 主窗口登记/核对、安全发送前核对和 ABE 长任务都在后台线程；通过队列/`after` 回主线程。后台任务未结束时，窗口关闭请求会被阻止并提示等待。
- 本地信号：`signature_status`（trusted/untrusted/unsigned）、`SigningKeyState`、`AbePublicContext.trust_state`、发布/解密/导入导出的 `audit_saved/history_saved` 与错误文本，分别驱动界面警告，不把审计/历史失败误报成主操作成功或失败。

### 11.5 兼容性与迁移

- v1 密文包、接收者密钥、旧版公开参数继续可读；不提供签名密钥时低层/CLI 可生成 v1 未签名包，界面与列表会明确标为旧版未认证。
- `abe.sqlite` user_version 1 → 2（新增可信公钥、分发历史），`app.db` 保持 user_version 1；旧 ABE 备份若无 `backup-manifest.json` 仍可按已知文件范围恢复（0.2.0 备份不含 AA 签名身份，恢复后首次签名导出时生成）。
- 旧版未加密签名私钥必须显式迁移；本机旧数据目录和 `demo-data/` 未被本次实现自动改写。DPAPI 签名身份、ABE 备份和清单文件的跨账户/跨机器语义见 [ADR-0006](adr/0006-os-vault-signing-key-protection.md)。

---

**文档结束。** 代码/测试对应实现版本见首页；用户操作说明见 [abe-user-guide.md](abe-user-guide.md)，P0/P1-A 证据见 [实施报告](abe-p0-p1a-implementation-report.md)。
