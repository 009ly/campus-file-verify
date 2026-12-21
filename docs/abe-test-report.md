# ABE 安全分发测试报告

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.1（2026-12-21 增补 P0/P1-A 执行结果） |
| 日期 | 2026-12-20（0.2.0 基线）；2026-12-21（0.3.0 增补） |
| 适用代码 | `campus-file-verify` 0.3.0（2026-12-21 工作树；审查基线 `a3a0365`，独立分支 `fix/p0-p1a`，未提交/未推送） |
| 测试环境 | Windows 11 10.0.26200 x64；Python 3.12.3；Tkinter 8.6；SQLite 3；`cryptography==51.0.1`；`mclbn256==1.3.5`；`pytest==9.2.0` |
| 相关文档 | [测试计划](abe-test-plan.md)、[缺陷清单](abe-defect-list.md)、[验收检查表](abe-acceptance-checklist.md)、[需求追踪矩阵](abe-requirements-traceability.md)、[性能 JSON](abe-performance-results.json)、[P0/P1-A 实施报告](abe-p0-p1a-implementation-report.md) |

> **0.3.0 阅读说明**：§1～§10 保留 0.2.0 阶段 7–8 的历史执行记录；2026-12-21 的 P0/P1-A 测试、性能、未解决风险和最终结论见 **§11**。当前计数以 §11 为准。

## 1. 0.2.0 结论摘要（历史基线）

- **全量自动化测试 221 项通过**：原有功能 38 项；ABE 专项 181 项（`tests/abe` 175 项 + ABE 界面测试 6 项）；交付/复现测试 2 项。0 失败，0 跳过。
- **干净环境可复现**：在全新 venv 中按 `requirements.lock` 安装后，`pip check` 通过，全量测试 **221 项通过**。
- **性能目标全部达到**：图 4 原语、A2BE 适配解密、10 MiB 文件服务层发布/解密和 100 MiB 流式文件峰值内存均低于阶段 7 目标（详见 §5）。
- **阶段 7 共关闭 5 个缺陷**：requirements 中文编码导致 pip 安装失败、MCL 版本/加载健壮性测试缺口、FR-16 密文包导入导出缺失、ABE 页签内容裁剪、高 DPI 表格长字段显示。详见 §6 和 [缺陷清单](abe-defect-list.md)。
- **0.2.0 仍未完成的人工/负责人事项**：用户手册独立实测、真实 Windows ACL/共享权限检查、最终 Git 提交/标签、原 SRS DOCX 是否合并、实际课堂演示/录屏（若课程要求），以及原始 SRS NFR-01 的界面点击耗时测量。见 §8 和 [阶段 7–8 用户待办](../阶段7-8_用户待办事项.md)。

本报告的测试验证的是实现正确性和业务安全性质；FABESA 图 4 的 IND-CPA/密文匿名性证明来自论文，不由本项目测试重新证明。

## 2. 测试执行与可复现性

### 2.1 项目 venv

```powershell
.\.venv\Scripts\python.exe -m pytest -q
# 结果：221 passed in 37.14s
```

### 2.2 干净 venv 安装

测试步骤：使用项目 Python 创建临时干净 venv，执行 `pip install -r requirements.lock`，再执行 `pip check` 和 `pytest -q`。首次尝试暴露出 requirements 文件中文注释在中文 Windows 默认 cp936 下不可读的缺陷（ABE-D-001）；修复后结果：

```text
pip install -r requirements.lock   → 成功（安装锁定的 10 个包）
pip check                          → No broken requirements found.
pytest -q                          → 221 passed in 33.60s
```

干净 venv 只包含 `requirements.lock` 中的包；本机交互式 `.venv` 中另有此前环境的 Flask 等包，不属于项目依赖，ABE 测试不依赖它们。验证后临时 clean venv 已删除。

### 2.3 测试数量按文件

| 文件 | 数量 | 说明 |
|---|---:|---|
| `tests/abe/test_pairing.py` | 34 | 群/配对/HashToG1/序列化/随机源/MCL loader/版本/临时目录 |
| `tests/abe/test_kpabe.py` | 24 | 图 4 Setup/KeyGen/Enc/Dec、匹配/随机性/负例 |
| `tests/abe/test_msp.py` | 19 | 公式/MSP/重建系数/非法策略 |
| `tests/abe/test_schema.py` | 6 | 属性字典/规范化/条件校验 |
| `tests/abe/test_adaptation.py` | 21 | own OR ANY、A/B/C 矩阵、分支选择 |
| `tests/abe/test_hybrid_envelope.py` | 24 | HKDF/AES-GCM/清单/分块/填充/包结构/临时文件 |
| `tests/abe/test_keyfiles_authority.py` | 15 | 密钥文件、AA 初始化/签发/重签发、审计、备份恢复 |
| `tests/abe/test_service_integration.py` | 16 | 发布/列表/解密、矩阵、篡改、包导入导出、失败清理、重启 |
| `tests/abe/test_service_authority.py` | 9 | AA↔服务、仅接收者、仅发送者、重启、恢复、丢失 msk |
| `tests/abe/test_security_audit.py` | 4 | 跨密钥行拼接、错误统一、受限字段/审计/密钥文件泄漏扫描、资源边界 |
| `tests/abe/test_cli.py` | 3 | CLI 全流程、公开参数、发送者模式 |
| `tests/test_ui_smoke.py` | 8 | 原界面 2 项 + ABE 界面 6 项（含完整后台流程、导入导出、失败复位） |
| `tests/test_crypto.py` / `test_database.py` / `test_services.py` | 9 / 7 / 20 | 原有登记/核对/签名/数据库回归 |
| `tests/test_packaging.py` | 2 | requirements 编码/可读性回归 |
| **合计** | **221** | 原有 38 + ABE 专项 181 + 交付回归 2 |

## 3. 验收测试矩阵（计划 §7.8）

| 序号 | 验收项 | 结论 | 证据 |
|---:|---|---|---|
| 1 | AA 初始化并导出/导入公钥 | 通过 | `test_authority_initialize_and_persist`、公开参数导入测试、CLI 导出/导入测试 |
| 2 | 为 A/B/C 签发不同属性密钥 | 通过 | `test_authority_issues_independent_keys_and_records_no_secret_values`、A/B/C 服务矩阵 |
| 3 | 按 §2.5 三种条件发布同一文件 | 通过 | `test_abc_full_envelope_matrix`、演示数据三包同源文件 |
| 4 | 列表只显示允许字段 | 通过 | UI 列表列检查、安全公开面扫描、扫描时跳过损坏/临时文件 |
| 5 | A/B/C 解密矩阵与预期一致 | 通过 | `test_abc_full_envelope_matrix`、演示数据独立矩阵检查 |
| 6 | 修改公开头、ABE 密文、清单、文件块分别失败 | 通过 | `test_tampered_header_manifest_abe_and_file_chunks_are_rejected`、格式负例 |
| 7 | 重启后仍可解密 | 通过 | `test_restart_reloads_persisted_system_and_decrypts_package`、接收者独立目录测试 |
| 8 | 备份/恢复后可解密并继续签发 | 通过 | `test_backup_restore_then_decrypt_original_package`、丢失 msk 负例 |
| 9 | 原文件 SHA-256 不变、解密文件逐字节一致 | 通过 | 发布/解密往返、空/1 字节/10 MiB/中文内容用例 |
| 10 | 原项目测试与界面回归通过 | 通过 | 原 38 项全部通过；关闭 ABE 窗口后主窗口仍存在 |
| 11 | 性能测试达到目标 | 通过 | §5；[性能 JSON](abe-performance-results.json) |
| 12 | 文档与代码版本一致、用户手册独立实测 | **部分完成** | 文档已形成并一致；独立实测由项目负责人组织非开发人员执行，当前待填（OPEN-01） |

## 4. 安全测试与代码走查

| 编号 | 结果 | 证据/说明 |
|---|---|---|
| ST-ABE-01 无匹配属性不能解密 | 通过 | A/B/C 矩阵、缺 attribute 分支、错误接收者、丢失 msk 后已有密钥可解密 |
| ST-ABE-02 合谋/拼接密钥 | 通过（限定范围） | 测试中 B 缺培养阶段、C 缺专业，互换缺失维度密钥行后仍无法满足“本科+软件工程”；正式抗合谋性依赖论文证明，测试不是合谋不可能性的证明 |
| ST-ABE-03 公开信息泄漏 | 通过 | 公开头、完整包、审计库、接收者密钥文件对秘密属性值/文件内容/口令/msk 标量扫描；UI 列表字段检查 |
| ST-ABE-04 密钥保护 | 通过 | 错误口令/篡改/头载荷不匹配拒绝；接收者密钥文件不含 msk 标记/标量；分发目录只含 `.cfvabe` |
| ST-ABE-05 判定预言机 | 通过（文本一致性） | 属性不满足/密文篡改共享 `"无法解密，可能属性不满足或密文损坏。"`；未做恒时性保证，见威胁模型 |
| ST-ABE-06 解析健壮性 | 通过（定向测试） | 魔数/长度/头上限/分节/ABE 群元素/清单/分块校验；超大分节声明、路径式文件名拒绝 |
| ST-ABE-07 临时文件 | 通过 | 发布失败无临时包；导入/导出失败清理临时文件；解密失败无输出；`test_package_transfer_write_failure_removes_temporary_file` |
| ST-ABE-08 权限与备份 | 部分自动/人工待确认 | 备份恢复和目录分离通过；Windows ACL/共享目录只读未在自动化中模拟，列为 OPEN-02 |
| ST-ABE-09 代码走查 | 通过 | 生产代码使用 `secrets`；未发现 `eval/exec/pickle/subprocess/os.system`；无长硬编码十六进制密钥；MCL 版本 guard 已加；CLI/UI 不把 traceback 展示给用户（仅 stderr 诊断）；审计不存秘密。详见下方代码走查记录 |
| ST-ABE-10 依赖与许可 | 通过 | `requirements.lock` 精确版本；`pip check` 通过；`THIRD_PARTY_NOTICES.md` 记录 cryptography/mclbn256/MCL/pytest 及传递依赖；mclbn256 元数据许可为 MIT。发布前仍应复核上游许可 |

### 4.1 代码走查记录

检查范围：`campus_file_verify/` 生产代码（不含测试、构建脚本）。

- 随机数：生产代码仅使用 `secrets`（`pairing.random_scalar`/`random_nonzero_scalar`/`random_gt`、包 ID、salt、nonce、key_id）；测试通过 `DeterministicRandom` 注入随机源。
- 危险执行/序列化：未检索到 `eval(`、`exec(`、`pickle`、`subprocess`、`os.system`、`shell=True` 在产品代码中的使用。
- 长硬编码密钥：未检索到长度 ≥32 的十六进制字面量密钥。
- 密码原语：群/配对由 mclbn256/MCL 提供；AES-GCM、HKDF、scrypt、SHA-256、RSA-PSS 由 cryptography/标准库提供；未自行实现底层原语。图 4/MSP/A2BE/混合组合按论文和计划实现，且有测试覆盖。
- 版本/异常：MCL 运行时版本检查、ABE 套件/版本/参数/字典版本检查均存在；CLI 返回非零码；UI 将已识别错误显示为可读消息，意外异常只输出简略类型给用户并写 stderr。
- 日志：审计 `audit_events` 只写事件/结果/错误类别和包 ID；公开头/列表中无属性值、正文、口令、msk。`traceback.print_exc` 仅用于开发诊断，不写入数据库/审计，也未观察到包含秘密参数。
- 依赖检查：`pip check` 输出 `No broken requirements found.`

## 5. 性能测试结果（计划 §7.7）

测试脚本：`scripts/benchmark_abe.py`；每个计时指标连续运行 5 次，取中位数；原始 5 个样本保存在 [abe-performance-results.json](abe-performance-results.json)。

测试环境：

- 操作系统：Windows 11 10.0.26200 SP0，64 位；
- 处理器：Intel64 Family 6 Model 170 Stepping 4, GenuineIntel；
- Python 3.12.3（conda-forge 构建）；`cryptography==51.0.1`；`mclbn256==1.3.5`；`pytest==9.2.0`。

| 指标 | 规模 | 中位数 | 目标 | 结果 |
|---|---|---:|---:|---|
| ABE Setup | BN254 一次 | 0.000481 s | ≤ 0.5 s | 通过 |
| ABE KeyGen | 4 维、8 行接收者策略 | 0.004593 s | ≤ 0.2 s | 通过 |
| ABE Enc | 4 个属性维度 | 0.002111 s | ≤ 0.2 s | 通过 |
| ABE Dec（图 4 原语） | 相容密钥/密文 | 0.000901 s | ≤ 0.2 s | 通过 |
| ABE Dec（A2BE 适配路径） | 4 维、8 行策略 | 0.000776 s | ≤ 0.2 s | 通过 |
| 10 MiB 文件服务层发布/加密 | 含 ABE、HKDF、AES-GCM、审计 | 0.087043 s | ≤ 1.5 s | 通过 |
| 10 MiB 文件服务层解密 | 含 ABE、AES-GCM、两遍验证 | 0.070898 s | ≤ 1.5 s | 通过 |
| 100 MiB 文件发布 Python 峰值 | tracemalloc | 20.046 MiB | ≤ 64 MiB | 通过 |
| 100 MiB 文件解密 Python 峰值 | tracemalloc | 12.096 MiB | ≤ 64 MiB | 通过 |

说明：

- 100 MiB 文件经填充桶按 128 MiB 处理，包大小约 128.002 MiB；100 MiB 文件没有被一次性载入 Python 堆。
- 内存目标 64 MiB 是阶段 7 根据“不得一次性整文件载入”的要求确定；它指 `tracemalloc` 跟踪的 Python 分配峰值，不包含 native 库/解释器基线工作集。
- 10 MiB 服务层指标包含 `AbeService` 的上下文加载/审计，属于服务层可复现口径。
- UI 交互响应由 `test_abe_window_full_background_workflow` 在后台操作期间持续泵送 Tk 事件循环验证；未将其换算成数值延迟。演示时可直接观察窗口不冻结。
- 原始样本数、机器信息和时间戳见 JSON。测试运行时的 CPU 频率、缓存和系统负载会导致个位数毫秒到数十毫秒波动；本报告记录本次实测。

## 6. 缺陷与回归

阶段 7 关闭缺陷 5 个，详情见 [缺陷清单](abe-defect-list.md)：

| 编号 | 摘要 | 严重程度 | 状态 |
|---|---|---|---|
| ABE-D-001 | requirements 文件中文注释导致中文 Windows 下 pip 读取失败 | 高 | 已修复；干净 venv 安装验证 |
| ABE-D-002 | MCL loader 缺少重复加载/错误版本/缺失库测试及运行时版本校验 | 中 | 已修复；增加测试和版本 guard |
| ABE-D-003 | FR-16 要求密文包导入/导出但原服务/UI 未提供 | 高 | 已修复；服务/UI/测试通过 |
| ABE-D-004 | ABE 默认窗口下部分操作控件不可达、无页签滚动 | 高 | 已修复；滚动页签/窗口/按钮布局；截图和 UI 测试回归 |
| ABE-D-005 | 高 DPI 下公开列表长字段截断 | 低 | 已修复；窗口/列宽调整并重新截图 |

修复后的最终回归：项目 venv 221 项通过；干净 venv 221 项通过。未发现未解决的高/中严重度代码缺陷。开放事项（非代码失败）见 §8。

## 7. UI、演示数据与截图

- UI 测试：`tests/test_ui_smoke.py` 共 8 项（原界面 2 + ABE 6）；后台完整流程测试覆盖初始化→签发→发布→列表→导出包→解密→切换分发目录→导入包→自动刷新。
- 截图 6 张，使用 `demo-data/` 生成，位于 [docs/screenshots/](screenshots/)：
  - `00-main-window.png`：原主窗口 + ABE 入口按钮；
  - `01-authority.png`、`01b-authority-issued.png`：AA 页顶部与滚动后的签发记录；
  - `02-sender.png`：发送条件/公开名称预览/发布；
  - `03-recipient-list.png`：解锁 A、公开列表与包列表；
  - `04-settings.png`：公开参数、导出/备份/审计入口与已知限制。
- 演示数据：`demo-data/` 由 `scripts/prepare_abe_demo.py` 生成；含 A/B/C 密钥、3 个密文包、AA/发送者/接收者三种数据目录；矩阵经单独检查确认（A 可解条件 1/2，B 可解条件 1，C/条件 3 均失败）。
- 截图环境为当前测试机的 Windows 200% 缩放；实际演示时窗口可调整大小，页签可滚动。ABE 窗口默认 1280×900。

## 8. 未解决问题与遗留风险

| 编号/类别 | 说明 | 责任/处理 |
|---|---|---|
| OPEN-01 | 用户手册独立实测（非开发人员）尚未执行 | 项目负责人；见用户手册 §10 |
| OPEN-02 | Windows ACL、共享目录只读/写入权限未在真实多账户环境中自动化验证 | 项目负责人/部署环境；见威胁模型和缺陷清单 |
| OPEN-03 | Git commit/tag 未生成；报告中的代码基线为工作树 | 项目负责人提交并更新本报告 |
| OPEN-04 | 原 SRS DOCX 未修改；增补为独立文档，是否合并待定 | 项目负责人/课程要求 |
| OPEN-05 | 实际课堂演示、录屏（如课程要求）未完成 | 项目负责人按 [演示脚本](abe-demo-script.md) 执行 |
| OPEN-06 | 若最终演示机不同，性能数据需在目标机复测 | 项目负责人重新运行 `scripts/benchmark_abe.py` |
| OPEN-07 | 原始 SRS NFR-01 的界面点击耗时（点击“核对文件”到结果显示 ≤3 秒，连续 5 次）尚未在最终电脑记录 | 项目负责人按用户待办 B0 测量并附入项目报告；本报告的 ABE 性能与业务层基准不替代该口径 |
| 残余风险-1 | FABESA 安全证明未形式化复核；本项目测试不替代论文证明 | 文档声明；如需更强保证需同行复核/形式化工作 |
| 残余风险-2 | 公开受限属性名称、分节长度/填充桶、近似大小、时间和本机元数据会泄漏 | 已接受默认；见威胁模型 |
| 残余风险-3 | 无动态撤销、无发送者认证、无 CCA、BN254 约 100-bit | 已接受范围；见 ADR/威胁模型/用户手册 |
| 残余风险-4 | 错误文本统一但未做恒时处理；终端/OS 被攻破不在防护范围 | 安全边界声明 |
| 残余风险-5 | 高 DPI/长路径/Win32 表格显示可能需要调整列宽；原主窗口在大缩放/长路径下仍可能截断 | 非 ABE 功能失败；用户可调整列宽/窗口/横向滚动 |
| 残余风险-6 | 100 MiB 内存指标为 Python tracemalloc 峰值，不含 native 工作集 | 测试报告已披露 |

## 9. 文档一致性与复核

已同步：

- README：ABE 进度、运行/CLI、数据边界、已知限制、测试/性能命令、文档链接；
- 实现计划 §6.2：阶段 3–6 实施记录；本报告和交付文档覆盖阶段 7–8；
- 需求增补：FR-08～FR-19、NFR-04～NFR-08、公开/保密清单、范围和验收；
- 格式说明：当前字节级格式与密钥文件编码；
- 设计文档、威胁模型、用户手册、测试计划、缺陷清单、验收表、追踪矩阵；
- `requirements.lock` 与 `THIRD_PARTY_NOTICES.md` 已更新版本/说明；
- 演示数据、截图、演示脚本和 PPT 的版本以本项目 0.2.0 为准。

最终一致性复核：原 38 项测试、ABE 181 项、交付回归 2 项共 221 项通过；图 4/适配/格式/密钥文件描述与代码和测试一致；未把图 4 描述为 CP-ABE 或全策略隐藏。

## 10. 结论

阶段 7 的自动化测试、安全验证、性能测试、缺陷修复和回归已完成；阶段 8 的设计、格式、威胁模型、用户手册、测试计划/报告、需求增补、追踪矩阵、演示脚本、演示数据、截图和 PPT 已产出。**用户手册独立实测、真实 ACL/共享权限检查、最终 Git 提交/标签、SRS DOCX 合并与课堂演示/录屏需由项目负责人完成**；完成这些人工项后，可将 [验收检查表](abe-acceptance-checklist.md) 更新为最终签字版本。

---

## 11. 0.3.0/P0/P1-A 执行结果（2026-12-21）

### 11.1 当前结论

- **全量自动化测试 272 项通过**：0 失败，0 跳过。0.2.0 的 221 项基线保留，新增 51 项 P0/P1-A 测试；项目 `.venv` 全量运行 **75.37 秒**。
- **干净 venv 可复现**：全新 venv 按 `requirements.lock` 安装（依赖无新增），`pip check` 通过，全量测试 **272 项通过（73.91 秒）**。
- **v2 发送者签名、AA 已签名公开参数、路径/原子提交、私钥 DPAPI 保护、备份/恢复 staging 与事务恢复**均通过自动化验证；原有 v1 包、旧备份、旧公开参数和 app.db 兼容性用例通过。
- **性能重新测量**：ABE 原语、服务层 10 MiB 发布/解密和 100 MiB 流式内存均低于目标；原文件核对业务层中位数 0.0343 秒。详细 §11.4。
- **新增测试分布（51 项）**：`test_fileops.py` 7、`test_key_protection.py` 6、`test_keytool.py` 1、UI 新增 9、`tests/abe/test_path_policy.py` 5、`test_backup_hardening.py` 9、`test_transactions.py` 2、`test_signed_public_params.py` 3、`test_signed_distribution.py` 4、`test_package_signature.py` 2、CLI 新增 2、第二遍解密失败注入 1。
- **本轮仍未完成的人工项**：旧真实数据迁移、真实 Windows ACL/共享权限、独立用户手册实测、NFR-01 界面点击耗时、新截图/PPT、最终 Git 标签/原 SRS DOCX 合并。见 §11.6 和 [0.3.0 用户待办](../0.3.0_用户待办事项.md)。

### 11.2 复现命令

```powershell
# 项目 venv
.\.venv\Scripts\python.exe -m pytest -q
# 干净 venv（项目 Python 为新环境；安装 requirements.lock 后）
<python> -m venv <新venv>
<新venv>\Scripts\python.exe -m pip install -r requirements.lock
<新venv>\Scripts\python.exe -m pip check
<新venv>\Scripts\python.exe -m pytest -q
# 性能
.\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 --json docs\abe-performance-results.json
.\.venv\Scripts\python.exe scripts\benchmark_verification.py
```

### 11.3 新增/修改用例的结果

| 范围 | 测试文件/用例 | 结果 |
|---|---|---|
| P0-01 路径 | `tests/abe/test_path_policy.py` 5 项；`test_backup_hardening.py` 已知备份目录项 | 通过（Windows 大小写/符号链接/junction 组合路径验证成功，本机 0 跳过） |
| P0-02 原子提交/文件锁 | `tests/test_fileops.py` 7 项；原有覆盖拒绝/失败清理回归 | 通过（两进程 no-clobber 与锁互斥） |
| P0-03 私钥保护 | `tests/test_key_protection.py` 6 项；`tests/test_keytool.py` 1 项 | 通过（DPAPI 保护、状态、迁移/轮换、缺失不轮换、本地备份复制恢复） |
| P0-04 AA 签名 | `tests/abe/test_signed_public_params.py` 3 项；UI/CLI 信任与导入测试 | 通过 |
| P0-05 输出/备份/事务 | `test_service_integration.py` 第二遍失败注入 1；`test_backup_hardening.py` 9 项；`test_transactions.py` 2 项 | 通过（篡改、错误口令、复制中断、切换后回滚、v1 数据库迁移）；`test_service_integration.py` 既有用例继续通过 |
| P0-06 主窗口后台 | `tests/test_ui_smoke.py` 后台登记/核对/安全发送/关闭保护/签名公钥导出 | 通过 |
| P0-07 状态/审计/历史 | `test_signed_distribution.py`、`test_cli.py`、UI 严格模式/审计警告 | 通过（含包导入/导出失败审计） |
| FR-20 发送者签名 | `test_signed_distribution.py` 4 项；`test_package_signature.py` 2 项；UI 未信任/签名导入；CLI 签名发布 | 通过（v1/v2 兼容、签名绑定、未知/撤销/严格模式、公开显示名） |
| FR-21 登记闭环 | `test_signed_distribution.py` 来源登记/历史；UI 安全发送/验证登记/历史；CLI 签名流程 | 通过（自动化；独立手工实测待负责人） |
| 原有基线 | 0.2.0 的 221 项（其中 UI/版本断言按 0.3.0 新功能更新，但原验证目标保留） | 通过 |
| 演示脚本端到端冒烟 | `scripts/prepare_abe_demo.py --output <临时目录>` 后检查发送者 `aa_signed`、接收者预置发送者信任、A 领取状态 `trusted`、输出一致、历史/审计保存成功 | 通过（临时目录，未改 `demo-data/`） |

### 11.4 性能重测（2026-12-21）

- 环境：Windows 11 10.0.26200 x64、Python 3.12.3、`cryptography==51.0.1`、`mclbn256==1.3.5`、`pytest==9.2.0`，项目 `.venv`。
- ABE 5 次中位数：Setup 0.000493 s、KeyGen 0.004613 s、Encrypt 0.002178 s、Decrypt 0.000922 s、A2BE Decrypt 0.001109 s；10 MiB 服务层发布 0.123978 s、解密 0.139804 s；100 MiB 流式文件 Python 堆峰值发布 20.050 MiB、解密 12.101 MiB。全部低于目标。原始 5 个样本见 [abe-performance-results.json](abe-performance-results.json)；0.2.0 基线保留在 [abe-performance-results-0.2.0.json](abe-performance-results-0.2.0.json)。
- 原登记/核对基线：10 MiB 文件 5 次中位 0.0343 秒（业务服务 verify，不含 Tk 重绘），低于 3 秒目标。原始 SRS NFR-01 的界面点击口径仍未人工测量。
- 本轮没有新增运行依赖；`requirements.txt`/`requirements.lock` 仅更新版本注释，`pip check` 通过。

### 11.5 缺陷、回归与残余风险

- 本轮新增实现中发现并在交付前修正的问题包括：CLI 未接入签名/信任流程、初始化的公开参数恢复未加写锁、SQLite 快照错误清理、测试中的符号链接权限依赖等；最终无未关闭的自动化代码缺陷。未发现需要回滚 P0/P1-A 的阻断性问题。
- 已记录在威胁模型/实施报告中的残余风险：读路径未全部与写锁串行、强制终止后的临时文件、备份清单不是抗恶意重算的认证、DPAPI 绑定 Windows 用户/机器、进程内锁定不等于跨重启锁、v1 旧包仍无发送者认证、无全局撤销/时间戳/PKI。
- 代码审查发现应在 0.2.0 基线上保留的行为（路径归档、原登记/核对、历史验签、丢失 msk 后旧密钥仍可解密）均继续由原测试覆盖。
- 本轮接口/数据兼容性：`abe.sqlite` 1→2；`AbeService.import_package`/`export_package` 返回结果对象；`PublishResult`/`DecryptResult` 等增加字段；`AbeAuthority.restore_from` 增加可选 `admin_password`；顶层 `KeyManager` 签名密钥静态格式改为加密 PEM+DPAPI。详细说明见 [实施报告](abe-p0-p1a-implementation-report.md) §5。

### 11.6 0.3.0 未完成人工项

1. 现有真实 `data/` 与旧 `demo-data/` 的备份、旧签名密钥迁移和人工验证；本次没有修改这些目录。
2. 真实 Windows NTFS ACL、共享目录只读/受限写入和不同 Windows 用户隔离。
3. 非开发人员按用户手册独立实测、NFR-01 界面点击耗时。
4. 0.3.0 新界面截图、汇报 PPT（负责人明确后续制作）、课堂演示/录屏。
5. 最终 Git 提交/标签/push、原 SRS DOCX 合并（是否合并由负责人决定）。
6. P1-B/P2/P3（文件版本、签收、离线凭证、工作台、审计完整性、CP-ABE、在线服务）未实施。

## 12. 结论

0.2.0 阶段 7 的自动化/文档工作已在 §1～§10 记录；0.3.0 的 P0-01～P0-07、FR-20、FR-21 已完成自动化实现和回归（272 项通过，项目 venv 与干净 venv 均通过），P1-B/P2/P3 未进入本轮。完成 §11.6 的迁移、人工验收、截图/PPT 和 Git /SRS 收口后，可由项目负责人将 [验收检查表](abe-acceptance-checklist.md) 更新为最终签字版本。

---

**报告结束。** 本报告 0.2.0 部分执行日期为 2026-12-20，0.3.0 部分执行日期为 2026-12-21；原始性能样本可复跑命令复现。
