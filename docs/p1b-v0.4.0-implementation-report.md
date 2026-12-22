# 0.4.0 P1-B 优先功能实施记录

日期：2026-12-22  
分支：`feat/p1b-v0.4.0`（基于 0.3.0 检查点 `1bf3b1c`）  
范围：FR-23、FR-24、Windows 打包（用户优先项），并实现 FR-22、FR-25。**FR-26～FR-28 未实现，不声称完成。**  
人工验收没有代替执行：真实 Windows ACL 隔离、独立非开发人员测试、最终课堂演示/录屏仍由项目负责人完成。

## 1. 完成结果

| 项目 | 状态 | 主要证据 |
|---|---|---|
| FR-23 数字签收回执 | 已实现 | [receipts.py](../campus_file_verify/receipts.py)、[abe/service.py](../campus_file_verify/abe/service.py)、[abe/store.py](../campus_file_verify/abe/store.py)、[UI](../campus_file_verify/ui/abe_window.py)、回执测试 |
| FR-24 独立离线验证凭证 | 已实现 | [verification_credentials.py](../campus_file_verify/verification_credentials.py)、[credential_service.py](../campus_file_verify/credential_service.py)、[credential_cli.py](../campus_file_verify/credential_cli.py)、GUI 入口、打包 CLI |
| FR-22 文件版本/历史恢复 | 已实现 | [snapshots.py](../campus_file_verify/snapshots.py)、[documents.py](../campus_file_verify/documents.py)、[database.py](../campus_file_verify/database.py) v1→v2 迁移、版本/快照测试 |
| FR-25 统一文件工作台 | 已实现 | [workbench_window.py](../campus_file_verify/ui/workbench_window.py)、主窗口入口、UI 冒烟测试 |
| Windows 可执行程序 | 已构建并做复制后冒烟 | [build_windows.ps1](../scripts/build_windows.ps1)、[smoke_test_windows.ps1](../scripts/smoke_test_windows.ps1)，产物在 `dist/` |
| CI | 已添加工件流，未在 GitHub 远端实际运行 | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| FR-26～FR-28 | **未实现** | 不在本次优先范围，未写为已完成 |

功能提交：

- `47a8369` FR-23 数字签收回执与接收者信任
- `aa39213` FR-24 独立离线文件验证凭证
- `88a63ac` FR-22 文件版本快照与 FR-25 文件工作台
- 0.4.0 版本/文档/打包/CI 改动在后续提交中（见 Git 记录）

## 2. FR-23 数字签收回执

- 格式：`.cfvreceipt`，严格规范 JSON，签名域 `cfv-abe/v1/receipt`，RSA-PSS-SHA256；只接受 `received` 结果。
- 接收者在成功解密 v2 发送者签名包后主动生成；不自动交付。
- 回执不携带接收者公钥，只携带指纹；发送者需先在“可信公钥”导入接收者签收公钥，再导入回执。
- 导入核对：接收者角色公钥可信性、回执签名、本地发件记录/包 ID、发送者公钥指纹与文件摘要元数据。0.3.0 发件历史缺少新增两列时，界面会明确提示“元数据未核对”，不会伪造核对成功。
- 重复导入相同回执按重复处理；同一回执编号不同内容按冲突拒绝。
- 语义边界：不是阅读证明、不是可信时间戳、不公开接收者身份、不自动发送。
- ABE 数据库 `user_version` 2→3：新增 `recipient` 角色、`package_receipts` 表、历史核对列；迁移保留旧数据。

更详细的字段和表定义见 [格式变更](p1b-v0.4.0-format-changes.md)。

## 3. FR-24 独立离线验证凭证

- 格式：`.cfvverify`，严格规范 JSON，格式 `cfv-verification-credential`，版本 1，签名域 `cfv/v1/file-verification-credential`，RSA-PSS-SHA256。
- 绑定文件名、文件大小、SHA-256、声明创建时间、凭证编号和签名者公钥指纹；不嵌入签名公钥。
- 验证必须显式提供独立可信 RSA 公钥 PEM；先核对公钥指纹，再验签，再比较目标文件大小/SHA-256。
- 入口：主窗口“生成验证凭证…”/“验证凭证…”；命令行 `python -m campus_file_verify.credential_cli`；打包后的 `cfv-credential.exe`。
- 命令行提供 `issue`、`export-public-key`、`verify`；`verify` 不读取本地数据库或数据目录。
- 语义边界：凭证不证明签名者现实身份，不提供可信时间戳；签名有效但文件不一致时明确报告未通过。

## 4. FR-22 文件版本、历史快照与恢复

- 顶层 `app.db` `user_version` 1→2：新增 `documents`、`document_versions`；旧登记按规范化路径归并，说明为“0.3.0 历史登记”。
- 逻辑文件按路径自动归并；显式传入 `document_id` 时可将不同路径登记为同一逻辑文件的新版本。
- 每次新登记/恢复保存真实加密历史快照：AES-256-GCM 分块、内容寻址、随机 nonce 前缀、AAD 绑定头部和块索引；密钥由 OS 保管库保护。
- 版本验证同时核对快照解密/摘要和登记签名；缺少快照会如实报告；旧版本只有在原路径当前文件仍与历史摘要一致时才允许“补存当前文件快照”。
- 恢复只允许新目标路径，不覆盖已有文件；恢复后重新签名并形成新版本（来源 `restored`，记录来源版本）；失败时清理新目标。
- 历史版本发送先解密到受限 `data/tmp`，再以路径级来源校验预填 ABE 发布；临时副本在 ABE 窗口关闭/切换来源时清理。

## 5. FR-25 文件工作台

- 主窗口新增“文件工作台”，显示逻辑文件列表和版本历史（版本号、时间、完整 SHA-256、修改说明、登记编号、来源、快照状态）。
- 支持登记文件/新版本、验证版本、恢复为新版本、补存旧版本快照、为指定版本打开 ABE 安全发送。
- 长操作复用主窗口后台队列，Tk 界面只在主线程更新；工作台关闭保护复用主窗口 busy 状态。
- 自动化 Tk 冒烟验证了打开工作台、版本列表、登记新版本、恢复旧版本、历史版本发送与临时副本清理。

## 6. 打包、CI 与演示

- 构建工具：PyInstaller 6.22.3（`requirements-build.txt`，不加入运行/测试锁定文件）。
- 产物：
  - `dist/CampusFileVerify/CampusFileVerify.exe`（GUI，onedir）
  - `dist/cfv-credential/cfv-credential.exe`（凭证命令行，onedir）
- 打包包含 `mclbn256` 元数据，修复其 `importlib.metadata.version` 检查和动态导入问题；构建时显式收集 `mclbn256` 模块/子模块并复制元数据。
- 打包后默认数据目录是 exe 同级 `data/`，不写进 `_internal`。
- 新增克隆到临时目录后执行的冒烟：GUI `--init-only`、默认数据目录、凭证导出/签发、独立目录验证、篡改文件拒绝；冒烟捕获原始重定向 stdout/stderr 并严格按 UTF-8 解码。
- CLI 在解析参数前统一将 stdout/stderr 重配为 UTF-8；英文 Windows 的 CP1252 代码页下也可输出中文，窗口模式下安全跳过为 `None` 的流。
- 演示生成器现在生成：两版课程定稿及快照、离线凭证、接收者 A 解密文件、A 的签收回执并导入 AA 发送端。
- 一键脚本：`generate_demo.cmd` 输出独立的 `demo-data-v040/`，`run_aa_demo.cmd` / `run_sender_demo.cmd` / `run_receiver_demo.cmd` 优先启动打包 exe。旧 `demo-data/` 未被覆盖。
- GitHub Actions 工作流包含 Windows 测试、构建、冒烟和 artifact 上传；修复后的分支已推送，远端结果见该分支最新 Actions 记录。

## 7. 验证记录

执行日期：2026-12-22；项目虚拟环境 Python 3.12.3。

### 自动化测试

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

结果：**321 passed，0 failed，0 skipped，115.88 秒**。

覆盖新增：

- 快照加密/空文件/5 MiB 流式、篡改/截断/损坏、目标不覆盖、缺失保管库、摘要错误、重复快照复用；
- v1 登记库迁移并按路径归并、版本验证、恢复为新版本、目标存在/受保护目录拒绝、旧版本补存当前快照；
- 回执格式/严格解析/不携带公钥、回执签发/导入/重复/篡改/未知包/旧历史元数据标记、ABE 2→3 迁移；
- 凭证格式/公钥独立/篡改/错误公钥/丢失目标/跨目录、命令行签发与验证；
- 文件工作台、凭证按钮、历史版本发送/清理、登记/恢复 UI；
- 源码/打包默认数据目录；
- CLI UTF-8：CP1252 流重配、窗口模式 `None`/缓冲区回退、四个命令入口的英文 Windows 重定向帮助输出、凭证导出/错误路径的中文 stdout/stderr；
- 兼容性：v1/v2 密文、旧接收者密钥和旧信任/历史数据仍保留在测试中。

### 全新虚拟环境

在全新临时 venv 中执行：

```powershell
python -m pip install -r requirements.lock
python -m pip check
python -m pytest -q
```

结果：`pip check` 无损坏依赖；**321 passed，0 failed，0 skipped，121.41 秒**。临时 venv 与测试文件均在系统临时目录，不改动项目 `data/`。

### 性能回归（本次抽样）

- 10 MiB 文件连续 5 次业务层核对：中位 **0.0265 秒**（目标 ≤3 秒，包含读取、SHA-256、验签和日志写入，不含 Tk 重绘）。命令：`.\.venv\Scripts\python.exe scripts\benchmark_verification.py`。
- ABE 5 次中位数（Windows 11，Python 3.12.3）：
  - Setup 0.000529s，KeyGen 0.005435s，Encrypt 0.002352s，Decrypt 0.000882s，adaptation Decrypt 0.000711s；
  - 10 MiB 服务层发布 0.122577s、解密 0.142788s；
  - 100 MiB 流式文件 Python 堆峰值发布 20.050 MiB、解密 12.101 MiB。
  - 原始样本：[p1b-v0.4.0-abe-performance-results.json](p1b-v0.4.0-abe-performance-results.json)。
- 本次新增快照/凭证/回执功能未另设性能验收指标；其正确性、篡改检测和防覆盖由上述自动化测试覆盖。

### 打包冒烟

执行：

```powershell
.\scripts\build_windows.ps1 -Clean
.\scripts\smoke_test_windows.ps1
```

结果：在临时目录复制构建产物后通过；已验证 GUI 初始化、打包的 `mclbn256` 元数据、凭证导出/签发、独立目录验证、篡改文件拒绝和重定向输出的严格 UTF-8 解码。

### CLI UTF-8 / CP1252 回归（2026-12-22 修复）

- 失败现象：GitHub Actions 的 Windows 打包冒烟在英文 Windows（ANSI 代码页 CP1252）上执行 `cfv-credential.exe export-public-key` 时，`credential_cli.py` 的中文 `print` 抛出 `UnicodeEncodeError`。冻结/重定向进程的文本流没有按 UTF-8 初始化。
- 代码修复：新增 `campus_file_verify/cli_io.py`，在 `credential_cli.main`、`abe.cli.main`、`keytool.main` 和顶层 `__main__.main` 解析参数前调用 `configure_utf8_stdio()`。优先用流的 `reconfigure(encoding="utf-8", errors="replace")`；无 `reconfigure` 时回退包裹原 buffer；`None`/窗口模式和非标准流安全跳过。
- 测试新增：`tests/test_cli_encoding.py` 7 项，分别覆盖 CP1252 文本流重配、窗口/无 `reconfigure` 流回退、四个命令行入口在 `PYTHONIOENCODING=cp1252` + 重定向下的帮助输出、凭证导出成功输出和缺失凭证 stderr 输出。
- 冒烟增强：`scripts/smoke_test_windows.ps1` 通过重定向文件捕获原生 stdout/stderr，严格 UTF-8 解码并检查中文输出（含缺失凭证错误路径）；`scripts/build_windows.ps1` 和冒烟脚本新增可选 `-DistPath`/`-BuildPath`，便于在 GUI 正在人工演示时安全构建到备用目录。
- 本次修复本地结果：项目 venv **321 passed**、全新 venv **321 passed**、固定构建复制后冒烟通过；本机原始输出已用 CP1252 环境变量加重定向额外复核。远端 CI 结果见分支最新 Actions 记录。

`scripts/generate_demo.cmd` 已生成 `demo-data-v040/`（约 0.67 MiB），并用 `run_demo.ps1 -CheckOnly` 验证 AA/接收者角色路径和打包 exe 定位。旧 `demo-data/` 未改写。

## 8. 兼容与升级风险

- `app.db` 升级到 v2、`abe.sqlite` 升级到 v3 后，旧程序可能拒绝读取；升级前应完整备份数据目录和快照/保管库。 
- 0.3.0 旧登记没有历史快照，无法凭旧数据恢复历史内容；只保存了当前登记和摘要。必须按规则用仍与历史摘要一致的当前文件显式补存。
- 快照密钥、签名密钥都依赖当前 Windows 用户/机器的 OS 保管库；复制 `data/` 时遗漏 `snapshot-vault.json` 或 `snapshots/` 将无法恢复历史版本。 
- 历史版本发送时会在 `data/tmp` 短暂物化明文；正常关闭/切换来源会清理，强制终止/断电可能残留。 
- 回执和凭证都不提供可信时间戳、实时撤销、在线身份或来源真实性；首次信任仍依赖独立渠道人工核对公钥指纹。 
- 0.3.0 历史发件记录不含发送者公钥/文件摘要，旧回执的“元数据交叉核对”只能报告未完成。 
- 打包产物是 PyInstaller onedir（每个约 40 MB），尚需真实干净 Windows 机器/账户上的首次运行、SmartScreen/杀软提示和用户界面人工检查。
- GitHub Actions 工作流已随分支推送并自动运行；远端测试/打包日志和 artifact 以该分支最新 Actions 记录为准。

## 9. 未完成/人工事项（不得写成已完成）

- FR-26 审计日志完整性、FR-27 批量登记/核对、FR-28 概览统计：未实现。
- 真实 Windows ACL/共享目录隔离测试、独立非开发人员用户手册实测、最终课堂演示/录屏：由项目负责人执行；本次未代做。
- 0.2.0 截图、`docs/ABE_安全分发_演示.pptx`、原 SRS DOCX、`demo-data/`、`0.4.0_用户待办事项.md` 中列出的人工检查：未伪造验证结果。
- HTTP/在线服务、CP-ABE、动态撤销、可信时间戳、阅读证明等不在本次范围。

人工验收清单见 [p1b-v0.4.0-acceptance-checklist.md](p1b-v0.4.0-acceptance-checklist.md)；用户待办见 [0.4.0_用户待办事项.md](../0.4.0_用户待办事项.md)。
