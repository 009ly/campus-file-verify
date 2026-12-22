# campus-file-verify

**面向文件安全的管理与验证系统**——本地桌面首版。

系统面向课程作业、实验报告等“定稿”文件：登记时保存完整路径、SHA-256 摘要和数字签名；再次提交或使用文件前，按登记路径重新读取当前文件，分别核对内容完整性和数字签名，并保存每次核对的历史记录。

## 当前版本：0.4.0（P1-B 优先功能与 Windows 打包）

2026-12-22 在 0.3.0 检查点 `1bf3b1c` 的基础上，于分支 `feat/p1b-v0.4.0` 完成用户优先要求的 **FR-23 数字签收回执**、**FR-24 独立离线验证凭证**、**Windows 可执行程序打包**，并实现 **FR-22 文件版本与受保护历史快照**、**FR-25 统一文件工作台**。**FR-26～FR-28（审计日志完整性、批量登记/核对、概览统计）本次未实现，不声称完成。** 人工验收项仍由项目负责人完成，未伪造结果。

- **FR-22 文件版本**：同一规范化路径的多次登记自动成为同一逻辑文件的连续版本；每次登记/恢复都真实保存加密历史快照（AES-256-GCM 分块、内容寻址、OS 保管库保护的随机密钥）。支持查看版本号/时间/SHA-256/修改说明、验证历史快照与登记签名、显式“补存当前文件快照”旧版本、恢复为新版本（目标已存在时拒绝覆盖）以及从指定历史版本打开 ABE 安全发送。0.3.0 登记自动归并版本，但旧版本没有快照，需在当前文件仍与历史摘要一致时显式补存。
- **FR-23 数字签收回执**：新增严格规范 JSON 的 `.cfvreceipt`，使用接收者本地 RSA-PSS 密钥签名，绑定包 ID、原文件摘要、发送者/接收者公钥指纹、签收结果与回执编号；接收者主动生成、发送者独立导入核对并更新本地签收状态。回执不携带接收者公钥、不自动发送、不证明已阅读或可信时间戳，也不默认公开接收者身份。
- **FR-24 独立离线验证凭证**：新增严格规范 JSON 的 `.cfvverify`，绑定文件名、大小、SHA-256、声明创建时间与签名者公钥指纹，使用 RSA-PSS 签名但不携带签名公钥。验证端必须独立提供可信公钥；提供 GUI 与命令行验证，可脱离本地数据目录和数据库。受信公钥与文件/签名校验分开报告。
- **FR-25 文件工作台**：主窗口新增“文件工作台”，左侧逻辑文件、右侧版本历史；支持登记文件/新版本、验证所选版本、恢复为新版本、补存旧版本快照、为指定版本打开 ABE 发布，并显示所注册路径、公钥指纹、修改说明和快照可用性。长操作复用主窗口后台队列并带关闭保护。
- **Windows 打包与演示**：`scripts/build_windows.ps1` 用 PyInstaller 生成 `dist/CampusFileVerify/CampusFileVerify.exe`（GUI）和 `dist/cfv-credential/cfv-credential.exe`（独立凭证命令行），打包包含 `mclbn256` 元数据与原生库；CLI 在解析参数前把 stdout/stderr 统一为 UTF-8，兼容英文 Windows/CP1252 与重定向输出；`scripts/smoke_test_windows.ps1` 在复制到临时目录的干净副本上验证初始化、凭证独立校验和重定向输出的严格 UTF-8 解码。提供 `scripts/generate_demo.cmd`、`scripts/run_aa_demo.cmd`、`scripts/run_sender_demo.cmd`、`scripts/run_receiver_demo.cmd` 一键演示脚本。GitHub Actions 配置在 `.github/workflows/ci.yml`。
- **数据兼容与迁移**：`app.db` 从 `user_version=1` 自动升级到 **2**，保留 0.3.0 登记/密钥/核对日志，并按路径归并出逻辑文件版本；`abe.sqlite` 从 2 升级到 **3**，保留既有信任、系统、历史数据并增加 `recipient` 信任角色、回执表和发送者/文件摘要列。旧 v1/v2 密文包、旧签名和接收者密钥仍按原流程可用。升级前仍建议备份；0.4.0 数据库不应由旧程序直接读取。
- **测试与证据**：自动化测试、打包冒烟、升级与安全回归见 [0.4.0 P1-B 实施记录](docs/p1b-v0.4.0-implementation-report.md)；人工操作项见 [0.4.0 用户待办](0.4.0_用户待办事项.md)。本次未修改汇报 PPT，未代做真实 Windows ACL 隔离、独立非开发人员测试或最终课堂演示/录屏。

## 历史：0.3.0（P0/P1-A 业务融合）

2026-12-21 在审查基线 `a3a0365` 的独立分支 `fix/p0-p1a` 上完成《源码审查与下一阶段修改计划》的 **P0-01～P0-07** 与 **P1-A（FR-20、FR-21）**：先修复路径、原子提交、私钥保护、公开参数信任链、事务性备份/解密和界面后台任务，再做发送者签名与登记/发布/领取闭环。未实施 P1-B、P2、P3，未修改汇报 PPT。

- **P0 安全与可靠性**：统一的有效分发目录解析和路径隔离；默认 no-clobber 的原子文件提交；签名私钥 PKCS#8 加密 + Windows DPAPI 保管、状态诊断、显式迁移与轮换；AA 独立签名公钥和已签名公开参数清单；解密/恢复 staging、SQLite 一致性快照和公开参数成组事务；主窗口后台任务及关闭保护；状态/审计措辞修正与密文包导入导出审计。
- **FR-20 发送者身份**：v2 密文包把发送者 RSA-PSS 签名放入**加密清单**，签名对象绑定公开头摘要、ABE 密文摘要、参数指纹、属性字典版本与内容摘要、文件摘要、公开显示名、包 ID、签名者公钥等；接收者本地登记可信联系人；默认拒绝未知/撤销的签名者，人工确认后仅以“未曾信任”状态继续；可选严格模式；支持自定义公开显示名，原文件名仅保存在加密清单。
- **FR-21 业务闭环**：从已选登记记录“安全发送”（先核对当前文件完整性，再预填 ABE 发布，发布前再次核对），解密后“验证并登记”“打开文件位置”，本地发件/收件历史。
- **兼容性**：旧 v1 密文包、旧 v1 manifest 和接收者密钥仍可读；低层/CLI 不提供签名密钥时仍可显式生成 v1 未签名包，但列表和界面会明确标为未认证。旧 pk/schema 公开参数仍可导入并显示为“旧版未认证”。
- **证据**：逐项源码位置、测试、环境、结果和未解决风险见 [P0/P1-A 实施与验收报告](docs/abe-p0-p1a-implementation-report.md)。
- **当前测试**：项目 venv **272 passed，0 failed，0 skipped**（75.37 秒）；全新 venv 按 `requirements.lock` 安装后 `pip check` 通过，**272 passed**（73.91 秒）。新增测试与原有 221 项一起验证。当前 ABE 性能原始样本见 [abe-performance-results.json](docs/abe-performance-results.json)，0.2.0 基线保留在 [abe-performance-results-0.2.0.json](docs/abe-performance-results-0.2.0.json)。
- **升级注意**：0.2.0 数据目录中的旧版未加密签名私钥不会被自动改写。升级后核对和历史验签仍可使用，但登记/签名发布前需要一次显式迁移（先备份）：
  `python -m campus_file_verify.keytool migrate-legacy --data-dir <DIR>`。本地 `data/` 和 `demo-data/` 未被本次开发覆盖；汇报 PPT 由项目负责人后续更新。
- **人工待办**：见 [0.3.0 用户待办](0.3.0_用户待办事项.md)；0.2.0 阶段 7–8 的原人工项见 [阶段 7–8 用户待办](阶段7-8_用户待办事项.md)。

## 历史：0.2.0 ABE 阶段 0–8

- **阶段 0**：项目负责人已接受默认设定，决策记录见 [ADR 索引](docs/adr/README.md)；依赖锁定见 [requirements.lock](requirements.lock)；对照 SRS 的修改意见见 [FABESA_需求修改说明.md](../FABESA_需求修改说明.md)。
- **阶段 1**：`campus_file_verify/abe/pairing.py` 封装 mclbn256/BN254 配对、HashToG1、严格序列化和可注入随机源；`schema.py` 实现属性编码、归一化与属性字典。
- **阶段 2**：`campus_file_verify/abe/msp.py` 实现 Lewko-Waters MSP 和重建系数求解；`kpabe.py` 实现图 4 的 Setup/KeyGen/Enc/Dec。
- **阶段 3**：`adaptation.py` 实现接收者 `own OR ANY` 策略、发送条件到属性集合 S 的映射、受限属性名称与解密分支选择（A/B/C 矩阵和缺属性用例）。
- **阶段 4**：`hybrid.py`、`envelope.py` 实现随机 GT 消息、HKDF-SHA256、AES-256-GCM 清单与 4 MiB 流式文件分块、分桶填充、头部摘要 AAD、原子发布；`cli.py` 提供无界面最小流程；格式说明见 [docs/abe-envelope-format.md](docs/abe-envelope-format.md)。
- **阶段 5**：`keyfiles.py` 实现公开参数与 scrypt/AES-256-GCM 保护的 msk、接收者密钥文件；`store.py`、`authority.py` 实现 AA 初始化、接收者签发/重签发、元数据登记、审计和备份恢复。
- **阶段 6**：`service.py` 实现发布/列表/解密业务服务和审计结果提示；`ui/abe_window.py` 与主窗口集成实现 ABE 窗口和后台工作线程（0.2.0 为四个页签；0.3.0 起为六个）；公开参数可用于独立发送者数据目录，接收者数据目录无需 AA 系统。
- **阶段 7**：补充密文包导入/导出、安全测试（合谋行拼接、公开面/审计/密钥泄漏扫描、统一错误、解析边界）、MCL loader/版本测试、requirements 编码回归、重启/恢复/丢失 msk 测试；性能基准 5 次采样，全部达标；关闭 5 个缺陷。报告见 [测试报告](docs/abe-test-report.md)、[缺陷清单](docs/abe-defect-list.md)、[性能 JSON](docs/abe-performance-results-0.2.0.json)。
- **阶段 8**：产出 [需求增补](docs/abe-requirements-addendum.md)、[需求追踪矩阵](docs/abe-requirements-traceability.md)、[密码设计](docs/abe-crypto-design.md)、[系统设计](docs/abe-system-design.md)、[威胁模型](docs/abe-threat-model.md)、[用户手册](docs/abe-user-guide.md)、[演示脚本](docs/abe-demo-script.md)、演示数据/6 张截图/PPT、[验收检查表](docs/abe-acceptance-checklist.md)。
- 0.2.0 基线测试：**221 项通过**（原有 38 项 + ABE 专项 181 项 + requirements 交付回归 2 项；0 失败、0 跳过），在当时的干净 venv 中按 `requirements.lock` 安装后同样通过。0.3.0 保留并扩展现有测试；当前结果以 [实施报告](docs/abe-p0-p1a-implementation-report.md) 为准。

## 界面预览

![主窗口预览](docs/ui-preview.png)

图中为截图驱动使用 `demo-data/` 生成的演示状态（右上角可见“ABE 安全分发”入口）：已登记两份文件，选中“实验报告-定稿.txt”并完成一次核对，结果显示内容一致、签名通过。正常首次启动会在 `data/` 下创建本地数据库和签名密钥；`demo-data/` 由 `scripts/prepare_abe_demo.py` 单独生成，不写入用户的 `data/`。`demo-data/` 含公开演示口令、演示密钥和本地演示数据库，默认不纳入源码 Git 仓库，可在本地按演示脚本生成到新目录。

ABE 窗口截图：[属性权威](docs/screenshots/01-authority.png)、[已签发密钥](docs/screenshots/01b-authority-issued.png)、[加密发布](docs/screenshots/02-sender.png)、[领取解密](docs/screenshots/03-recipient-list.png)、[设置/帮助](docs/screenshots/04-settings.png)。这些截图来自 0.2.0，尚未包含 0.3.0 新增的“可信公钥”“分发历史”页签，也未包含 0.4.0 的接收者签收公钥、回执导入/生成入口和文件工作台；截图和汇报 PPT 由项目负责人在后续统一更新。窗口在 Windows 200% 缩放下生成，可调整大小、页签可滚动。

## 实现依据与首版范围

本仓库严格以以下两份文件为权威依据：

- [project_plan.md](../project_plan.md)：项目目标、分层与模块化设计、安全要求、测试计划及后续扩展方向。
- [黄钰滢-软件需求规格说明书.docx](../docs/黄钰滢-软件需求规格说明书.docx)：需求编号、业务规则、界面要点、异常处理和验收条件。

两份文件在技术路线上存在差异：项目计划最初提出 Web 应用与 Streamlit；需求规格说明书最新版明确首版为 **Windows 本地桌面、Tkinter、SQLite、密码算法库**，且范围内不含云端、多用户协作、独立管理员和教学平台对接。本项目遵循最新 SRS 的首版范围，同时采用项目计划中的分层、模块复用、密钥保护、事务和测试要求。

2026-12-17，项目负责人接受了 [ABE 安全分发实现计划](docs/abe-distribution-implementation-plan.md) §11 的默认设定（[ADR](docs/adr/README.md)）。ABE 扩展的 SRS 修改意见见 [FABESA_需求修改说明.md](../FABESA_需求修改说明.md) 和最终 [需求增补](docs/abe-requirements-addendum.md)，这些尚未回写原始 SRS DOCX（由项目负责人决定是否合并）；原有 FR-01～FR-07 仍按最新版 SRS 实现，新增实现按已接受的默认设定和实现计划阶段 0–8 完成。

因此，首版已实现：

- 定稿登记、SHA-256 摘要与数字签名；
- 登记列表、同一文件名的不同路径区分、完整路径展示；
- 内容比对、可信公钥验签、结果分栏与异常说明；
- 核对日志、异常原因和历史查询；
- FABESA 图 4 KP-ABE 安全分发扩展（FR-08～FR-19）：属性权威、接收者密钥、混合密文包、公开列表、属性条件解密、审计和备份恢复；
- 0.3.0 增补：v2 发送者签名、可信联系人、严格签名模式、安全发送/领取/登记闭环；
- 0.4.0 增补：文件版本与受保护历史快照、数字签收回执、独立离线验证凭证、文件工作台、Windows 可执行程序和 CI；
- 分层结构、异常处理、pytest 自动化测试和性能验证脚本。

项目计划中的多用户登录与角色权限、文件上传/下载/删除、分类查询、统计图表、Web 界面等属于后续迭代，本次初步构建暂未实现。它们可以在不破坏现有数据结构的前提下，沿用现有业务服务层扩展。

> 仓库内 `docs/requirement.md` 和 `docs/preject-plan.md` 是 2026-11-11 的早期草稿，描述的是“教师定向发布、学生受控下载”的另一条路线，与最新 SRS 不一致；文件开头已标注为历史记录，不作为本次实现依据。

## 已实现功能

| 编号 | 功能 | 实现要点 |
|---|---|---|
| FR-01 | 登记定稿并签名 | 选择本地文件；读取完整原始字节计算 SHA-256；使用本地私钥生成数字签名；以事务保存登记编号、文件名、完整路径、登记时间、摘要、签名、算法和公钥标识。读取、签名或保存失败时不产生残缺登记记录。 |
| FR-02 | 浏览与选择登记记录 | 列表显示登记编号、文件名、完整路径、登记时间；两条同名文件按登记编号和路径分别保存；空列表和未选择记录均有提示。 |
| FR-03 | 文件内容比对 | 按登记路径重新读取当前文件，比较当前 SHA-256 与登记摘要，显示“一致”或“已变化”；文件缺失或不可读时显示“未执行”。 |
| FR-04 | 数字签名验证 | 根据登记记录关联的公钥标识查找可信公钥，使用登记时保存的签名验证当前文件摘要，显示“通过”“失败”或“未执行”。错误公钥、修改后的内容、损坏的签名均有明确结果。 |
| FR-05 | 核对结果与异常提示 | 内容校验和验签结果分栏显示；文件不可读时两项均为“未执行”并给出原因；仅公钥不可用时保留内容校验结果；日志保存失败时保留结果并提示“本次记录未保存”。 |
| FR-06 | 保存核对日志 | 每次核对（包括失败尝试）追加登记编号、核对时间、内容结果、验签结果、异常原因和耗时；不保存文件正文、私钥或密码。 |
| FR-07 | 查询核对历史 | 选中登记记录后按登记编号查询，按核对时间从近到远显示，只展示当前文件的记录；无记录时提示“暂无核对记录”；窗口仅提供查询，不提供修改入口。 |

### ABE 安全分发扩展（FR-08～FR-19）

- **FR-08 初始化与参数发布**：AA 生成 BN254 参数、公钥、主私钥和属性字典；公钥与属性字典可导出，也可在无 msk 的发送者数据目录导入；主私钥受管理员口令和 scrypt+AES-GCM 保护。
- **FR-09 接收者登记与密钥签发**：AA 按伪标识和已核验属性签发独立接收者密钥；支持重签发，旧密钥不被动态撤销。
- **FR-10 密钥管理与解锁**：接收者密钥文件受口令保护；错误口令或篡改密钥文件被拒绝；解密后仅在内存中使用。
- **FR-11 发送条件配置**：每个属性维度选择具体值或“不限”；界面预览只显示受限属性名称，不显示属性值。
- **FR-12 加密发布**：随机 GT 消息经 HKDF 派生文件/清单密钥，文件和加密清单由 AES-256-GCM 保护，密文包原子发布到分发目录。
- **FR-13 公开列表**：只显示包标识、公开文件名和受限属性名称，不显示大小、时间、摘要、属性值、发送者等。
- **FR-14 解密领取**：接收者使用自己的密钥在独立数据目录中解密；不合条件、密文损坏或参数不匹配时不能取得文件，提示统一。
- **FR-15 完整性、版本与异常处理**：范围、分节、头禁止字段、ABE 密文、清单、分块、参数指纹和版本均校验；输出采用“先验证、后落盘”。
- **FR-16 分发目录与包管理**：仅扫描 `.cfvabe`；领取页提供“导入密文包…”与“导出所选…”（校验后原子复制、不覆盖）；临时文件不视为密文包；目标已存在时不覆盖；目录或权限错误有明确提示。
- **FR-17 本地审计**：记录初始化、签发、发布、列表、解密等事件类别和包 ID、结果类别；不保存文件内容、属性值、口令或密钥；界面只读。
- **FR-18 与现有功能集成**：主窗口新增“ABE 安全分发”入口；ABE 窗口独立，原 `app.db` 和 FR-01～FR-07 流程未改变。
- **FR-19 备份恢复**：msk、pk、属性字典、数据库和接收者密钥可整体备份；恢复后可继续解密既有密文并签发新密钥。

### 0.3.0 增补（FR-20、FR-21；审查建议编号）

- **FR-20 发送者身份与文件签名验证**：v2 加密清单内包含发送者 RSA-PSS/SHA-256 签名，签名对象绑定规范 domain/version、suite、params_id、schema 版本与内容摘要、package_id、文件摘要、文件名/公开显示名、大小、时间、公开头摘要、ABE 密文摘要和签名者公钥。接收者用本地预置的发送者公钥验证；支持“已验证身份 / 签名有效但公钥未信任 / 验签失败 / 未签名旧版”状态、显式可信联系人和严格模式。未知/撤销签名者默认拒绝，未知签名者仅在人工核对指纹后可按“未曾信任”状态继续。签名不提供可信时间戳。
- **FR-21 本地登记与 ABE 发布闭环**：主窗口从选定登记记录发起“安全发送”，先核对文件内容和签名，再把文件和来源登记编号预填到 ABE 发布页，发布前再次复核；接收者解密后可“验证并登记”或“打开文件位置”；本地 `distribution_history` 记录包 ID、方向、业务状态和真实登记引用；支持可选公开显示名，填写后原文件名仅保存在加密清单。旧版未签名包/未信任发送者不会被界面自动标成已认证来源。

### 0.4.0 增补（FR-22～FR-25 与 Windows 打包）

- **FR-22 文件版本管理与历史恢复**：逻辑文件与具体登记版本分离；支持同一路径自动归并版本，也支持显式把一个新路径登记为同一逻辑文件的新版本。每个版本关联登记记录、版本号、创建时间、SHA-256、修改说明和恢复来源；历史内容保存为真实加密快照而不是仅保存摘要。版本验证同时核对快照完整性和登记签名；恢复只写入不存在的新目标，成功后自动登记为同一逻辑文件的新版本；旧 0.3.0 版本只有在原路径当前内容仍与历史摘要一致时才允许显式补存快照。指定历史版本“安全发送”时先解密到受限临时文件，ABE 预填并进行路径级来源复核，临时文件在 ABE 窗口关闭/切换来源时清理。
- **FR-23 数字签收回执**：`.cfvreceipt` 为严格规范 JSON，包含包 ID、原文件 SHA-256、发送者公钥指纹、接收者签收公钥指纹、签收结果、回执编号、声明时间和 RSA-PSS 签名；结果只接受 `received`，签名域与版本显式绑定。接收者仅在成功解密 v2 签名包后主动生成；“可信公钥”页支持导入接收者签收公钥，“分发历史”页支持导入/验证回执并显示本地签收状态。发送者核对本地发件记录、接收者信任状态和签名；重复导入相同回执不重复计数，同回执编号不同内容拒绝。回执不携带接收者公钥、不自动交付、不代表已阅读或可信时间戳。
- **FR-24 独立离线验证凭证**：`.cfvverify` 为严格规范 JSON，绑定文件名、大小、SHA-256、声明创建时间、凭证编号和签名者公钥指纹；RSA-PSS 签名不包含签名者公钥。主窗口和独立命令行（`python -m campus_file_verify.credential_cli` 或打包的 `cfv-credential.exe`）均可签发；验证必须独立提供公钥 PEM 并核对指纹，凭证签名、公钥信任和目标文件大小/摘要分别报告。证书/凭证不依赖数据库即可验证，也不提供可信时间戳。
- **FR-25 统一文件工作台**：主窗口右上角打开文件工作台，按逻辑文件浏览版本历史，支持登记文件/新版本、验证版本、恢复版本、补存旧版本快照、打开指定版本的 ABE 安全发送；显示原登记路径、公钥标识、修改说明和快照状态。工作台操作复用主窗口后台任务和关闭保护，避免 Tk 跨线程访问。
- **Windows 打包、CI 与演示**：新增 PyInstaller 打包脚本、独立凭证命令行、复制到临时目录后的打包冒烟脚本、GitHub Actions Windows CI（测试 + 构建 + 冒烟 + artifact）和 `generate_demo` / `run_*_demo` 一键脚本。演示数据生成器现在同时生成两版课程定稿及快照、离线验证凭证、接收者 A 的解密文件和已导入 AA 发送端的回执。

## 实现中的关键规则

- **原文只读**：登记和核对都只以只读方式打开原文件，不复制、不改写、不移动用户文件。
- **签名对应文件内容**：摘要按完整字节计算；数字签名对应当前文件内容的 SHA-256 摘要，验签时使用本次读取的摘要，而不是登记时保存的摘要。
- **可信公钥**：登记记录通过 `key_id` 关联数据库中的可信公钥；`key_id` 是公钥 DER 编码的 SHA-256 指纹。界面不会静默接受任意新公钥。
- **失败不误报**：签名失败或数据库写入失败时登记不生效；核对日志写入失败时不覆盖已得到的核对结果。密文包导入/导出、ABE 审计和分发历史的保存状态与主操作结果分开返回，界面会如实警告。
- **默认不覆盖**：密文包、解密输出、备用备份、公开参数和公共密钥导出等默认使用原子 no-clobber 提交；只有显式传入覆盖授权（如迁移、轮换或用户确认替换）才允许覆盖。临时文件或半成品不会被当作有效结果。
- **显式信任与诚实状态**：列表中的“.cfvabe 结构可解析”不等于已认证；v2 包只有在写出明文前验证发送者签名和本地信任状态后才显示“已验证身份”；v1 未签名包、未信任签名者和签名验证失败分别显示，不自动降级或升级。
- **路径隔离**：分发目录与本地密钥/AA 数据/数据库/备份目录不能双向包含；解析符号链接、junction 和 Windows 大小写后比较，非法设置不会持久化。
- **路径失效可追溯**：原文件被移动、改名、删除或原路径变为文件夹时，核对会写入一条“未执行”的日志并记录原因。
- **真实历史快照**：版本不是只保存摘要或路径引用；每次登记/恢复都保存加密快照。快照按内容摘要寻址，容器头部声明格式/版本/分块大小/随机 nonce 前缀/明文长度，块索引绑定 AAD；文件长度、GCM 标签、解密后摘要任一不符都拒绝。只保存摘要不能恢复历史文件，本项目不做这种误导性实现。
- **恢复即新版本**：恢复历史版本只允许写入不存在的新目标，成功后由登记服务重新签名并形成新版本；不覆盖原文件、不修改既有登记、不改写旧版本。旧版本没有快照时只能显式补存与历史摘要一致的当前文件，不自动把当前内容冒充历史内容。
- **回执的边界**：接收者签收回执是“接收者使用其本地密钥对成功解密结果作出的声明”，不是阅读证明、不是可信时间戳、不是发送者身份认证，也不默认公开接收者身份；发送者的 v2 签名认证由原有信任流程负责。回执必须由发送者通过独立途径取得、显式导入，不自动发送。
- **凭证的边界**：验证凭证只绑定文件元数据与签名者指纹，不携带公钥，因此拿到凭证本身不建立信任；验证者必须从独立可信渠道取得公钥并核对指纹。凭证签名通过但文件大小/摘要不符时必须报告“未通过”，不能把签名有效等同于目标文件正确。凭证创建时间是声明值，不是可信时间戳。
- **受限临时物化**：历史版本发送前只解密到 `data/tmp/` 下的受限随机文件，供 ABE 发布读取；ABE 窗口关闭或切换来源时清理。异常强杀可能留下临时明文，需在关闭后检查/清理，详见实施记录风险项。
- **升级不静默降级**：0.4.0 升级 `app.db`/`abe.sqlite` 版本后，旧程序可能拒绝读取；升级前应先备份数据目录。程序不自动改写旧版未加密签名私钥或旧分发包。

## 技术栈与结构

| 层 | 实现 |
|---|---|
| 表示层 | Tkinter/ttk 桌面界面，中文字体自适应，结果颜色区分“通过/一致”“失败/已变化”“未执行” |
| 业务层 | `campus_file_verify.services`：登记/核对服务；`documents.py`：版本、快照验证与恢复；`credential_service.py`：凭证签发/验证；策略与执行结果均可在无界面情况下调用 |
| 数据访问层 | `campus_file_verify.database`：SQLite 参数化查询、每次连接启用外键、事务提交/回滚、v1→v2 路径归并迁移；`abe/store.py`：ABE 状态库与 v2→v3 回执迁移 |
| 密码与密钥 | `campus_file_verify.crypto`、`keys`、`vault`：SHA-256、RSA-PSS、PKCS#8 加密、PEM、密钥指纹；Windows DPAPI OS 保管库（开发环境明确标注为文件回退）；`snapshots.py`：AES-256-GCM 分块历史快照；`receipts.py`/`verification_credentials.py`：规范 JSON 与 RSA-PSS 签名格式 |
| 可靠性与路径安全 | `campus_file_verify.fileops`（原子输出/no-clobber/跨进程文件锁）、`path_safety`（分发/备份路径隔离）、`config`（路径配置、打包后可执行程序默认数据目录）、`abe/backup.py`（范围清单、SQLite 快照）、`abe/transactions.py`（公开参数成组事务与恢复） |
| ABE 扩展 | `campus_file_verify.abe`：配对/属性字典/MSP/图 4 KP-ABE、条件适配、混合密文包 v1/v2、发送者签名与可信联系人、AA 独立签名与已签名公开参数、接收者密钥文件、AA 存储/审计/分发历史、回执与发送者/接收者信任、业务服务、CLI；`ui/abe_window.py` 为六页签独立 ABE 窗口 |
| 文件生命周期与界面 | `campus_file_verify.pathkeys.py`、`snapshots.py`、`documents.py`；`ui/workbench_window.py` 统一工作台；`ui/main_window.py` 的凭证签发/验证与发送入口 |
| 打包与交付 | `scripts/build_windows.ps1`、`smoke_test_windows.ps1`、`scripts/prepare_abe_demo.py`、一键 `.cmd` 脚本、`.github/workflows/ci.yml`；`credential_app.py` 为独立凭证命令行入口 |
| 运行配置 | `campus_file_verify.config`：数据目录、数据库路径、密钥目录、快照/临时目录、ABE 数据与分发目录；打包后默认数据目录位于 exe 同级的 `data/` |
| 启动装配 | `campus_file_verify.bootstrap`、`campus_file_verify.__main__`；启动时一并构造 ABE 状态库、快照/版本服务、凭证服务和后台操作基础设施 |

技术环境：

- Python 3.12.3
- Tkinter 8.6（Windows 版 Python 自带）
- SQLite 3（Python 标准库）
- cryptography 51.0.1（SHA-256、RSA-PSS、签名验签、PEM 编解码、AES-GCM、HKDF、scrypt）
- mclbn256 1.3.5（BN254 配对，ABE 图 4 的群运算与配对后端）
- pytest 9.2.0
- 目标运行环境为 64 位 Windows 11，支持离线使用
- 精确依赖锁定：`requirements.lock`

## 快速开始

项目已包含配置好的 `.venv`。在项目目录 `campus-file-verify` 下执行：

```powershell
# 安装/确认依赖（当前虚拟环境通常已安装）
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# 需要完全复现当前环境时使用锁定文件
.\.venv\Scripts\python.exe -m pip install -r requirements.lock

# 启动桌面程序
.\.venv\Scripts\python.exe -m campus_file_verify
```

也可以用 `python app.py` 启动，或激活虚拟环境后执行 `python -m campus_file_verify`。

首次启动会自动：

1. 创建本地数据目录（默认是 `campus-file-verify/data/`）；
2. 创建 SQLite 数据库 `data/app.db`；
3. 生成用于本机签名的 RSA 2048 位密钥对，并把公钥登记为可信公钥；
4. 创建 ABE 数据目录 `data/abe/` 和本地 ABE 状态库 `data/abe/abe.sqlite`（首次打开 ABE 窗口后仍需由 AA 显式初始化系统；分发目录需要用户选择或提前创建）。

只需要初始化、不打开界面时：

```powershell
.\.venv\Scripts\python.exe -m campus_file_verify --init-only
```

自定义数据目录：

```powershell
.\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\campus-file-verify-data
# 或
$env:CAMPUS_FILE_VERIFY_DATA_DIR = "D:\campus-file-verify-data"
.\.venv\Scripts\python.exe -m campus_file_verify

# ABE 数据目录/分发目录可单独指定；环境变量分别为
# CAMPUS_FILE_VERIFY_ABE_DATA_DIR 和 CAMPUS_FILE_VERIFY_DIST_DIR
.\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-aa `
  --abe-data-dir D:\abe-aa\abe --distribution-dir D:\share\dist
```

若在其他机器上从零配置环境：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m campus_file_verify
```

### Windows 可执行程序与一键演示

可执行程序使用 PyInstaller 6.22.3 构建（构建依赖单独列出，不改变运行依赖）：

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\scripts\build_windows.ps1 -Clean
# 产物：
#   dist\CampusFileVerify\CampusFileVerify.exe
#   dist\cfv-credential\cfv-credential.exe
.\scripts\smoke_test_windows.ps1
```

- GUI 程序未传 `--data-dir` 时，默认在本机 exe 同级的 `data\` 创建/使用数据，不会写入 PyInstaller 的 `_internal` 解包目录。
- 打包后的独立凭证命令行不需要 GUI 或项目数据目录即可验证（签发/导出公钥时才需要 `--data-dir`）：

```powershell
.\dist\cfv-credential\cfv-credential.exe export-public-key --data-dir D:\cfv-data --out D:\share\signer.pub.pem
.\dist\cfv-credential\cfv-credential.exe issue --data-dir D:\cfv-data --file D:\docs\report.txt --out D:\share\report.cfvverify
.\dist\cfv-credential\cfv-credential.exe verify --credential D:\share\report.cfvverify --file D:\docs\report.txt --trusted-public-key D:\share\signer.pub.pem
```

- 一键生成/启动演示数据（脚本优先使用已构建的 exe；生成脚本仍使用项目 Python 和 `scripts/prepare_abe_demo.py`）：

```powershell
.\scripts\generate_demo.cmd
.\scripts\run_aa_demo.cmd
.\scripts\run_sender_demo.cmd
.\scripts\run_receiver_demo.cmd
```

`generate_demo.cmd` 输出到独立的 `demo-data-v040\`（不覆盖旧 `demo-data\`），目录非空时拒绝覆盖；需要重新生成时请先移走旧目录或改用 `.\.venv\Scripts\python.exe scripts\prepare_abe_demo.py --output <新目录>`（直接运行生成器时默认输出仍是 `demo-data\`）。演示启动脚本使用 `demo-data-v040\` 下对应角色的数据目录和分发目录；如果使用自定义演示目录，请直接以 `--data-dir`/`--distribution-dir` 启动程序。

> Linux/macOS 如需运行，需要系统提供 Tk（例如 Debian/Ubuntu 的 `python3-tk`）。本项目的验收目标环境为 Windows 11。

## 使用说明

1. 点击“选择文件…”选中一份已确认的定稿文件，点击“登记并签名”。成功后列表出现新记录，界面会提示登记编号和 SHA-256。
2. 在登记列表中按“登记编号 + 文件名 + 完整路径”选择记录。点击“登记详情”可查看完整摘要、签名、签名算法、可信公钥标识和公钥 PEM。
3. 点击“核对文件”。系统按登记路径读取当前文件：
   - 内容校验：`一致` / `已变化` / `未执行`
   - 签名验证：`通过` / `失败` / `未执行`
   - 界面同时给出文字说明、核对时间和耗时。
4. 点击“查看历史”，按时间倒序查看该文件的历次核对结果。历史窗口支持“刷新”，不提供修改已有结果的入口。
5. 每次核对后列表中的登记记录本身不会变化，但数据库会新增一条核对日志。

### 结果与异常说明

| 场景 | 内容校验 | 签名验证 | 日志与提示 |
|---|---|---|---|
| 原文件未改动 | 一致 | 通过 | 保存日志 |
| 文件内容被修改（包括只改一个字节） | 已变化 | 失败 | 保存日志，显示不一致原因 |
| 登记路径下的文件缺失/不可读/变成文件夹 | 未执行 | 未执行 | 保存日志，记录文件异常原因 |
| 文件可读但可信公钥缺失或格式无效 | 保留真实结果 | 未执行 | 保存日志，记录公钥问题 |
| 可信公钥与登记的 `key_id` 指纹不符 | 保留真实结果 | 未执行 | 保存日志，记录可信公钥不一致 |
| 登记的签名字段损坏 | 保留真实结果 | 失败 | 保存日志，记录签名数据无效 |
| 日志写入数据库失败 | 保留界面结果 | 保留界面结果 | 提示“本次记录未保存”，不清空结果 |
| 登记读取/签名/保存失败 | — | — | 不产生登记记录，提示失败原因 |

界面中的“未执行”表示该检查无法执行，不等同于“失败”；“失败”表示已经执行验签但签名无效。

### 文件版本、历史恢复与验证凭证

- 主窗口“登记并签名”现在同时保存加密历史快照并归入逻辑文件版本（同一规范化路径自动成为新版本）。主窗口右上角“文件工作台”提供完整版本视图：左侧逻辑文件、右侧版本历史，可登记文件/新版本、验证版本、恢复为新版本、补存旧版本快照，或为所选版本打开 ABE 安全发送。
- 版本验证核对“历史快照能否解密且摘要与登记一致”和“登记签名是否有效”两件事；缺少历史快照时会如实显示未保存，不用摘要冒充内容。恢复目标必须是当前不存在的新文件；成功后形成同一逻辑文件的新版本，不改写原文件或旧版本。0.3.0 旧版本若没有快照，只有在原路径当前文件仍与历史摘要一致时，才允许显式补存。
- 主窗口“生成验证凭证…”为所选源文件签发 `.cfvverify`；“验证凭证…”要求分别选择凭证、目标文件和独立可信签名公钥。凭证文件本身不携带公钥，且验证结果会分别显示公钥指纹/凭证签名是否通过、文件大小和摘要是否一致。签发/验证凭证不影响登记记录，也不改变原文件。

## ABE 安全分发使用说明

主窗口右上角的“ABE 安全分发”按钮打开独立窗口（默认 1280×900）。0.3.0 窗口有“属性权威”“加密发布”“领取解密”“可信公钥”“分发历史”“设置/帮助”六个页签，页签内容带纵向滚动条；口令输入框隐藏输入，ABE 的加密、解密、签发、备份恢复和验证在后台线程执行，主窗口的登记、核对和安全发送前核对也在后台线程执行。所有角色可以用同一台电脑上的不同 `--data-dir` 目录模拟；正式隔离应使用不同 Windows 账户或设备。

### 界面操作流程

1. **属性权威（AA）初始化**：在“属性权威”页输入管理员口令；默认使用内置四维演示属性字典（学校、学院、培养阶段、专业），也可先选择属性字典 JSON 文件。初始化会同时生成独立的 AA 公开参数签名身份（与 ABE `msk` 分开保存）。页面显示公钥参数指纹、属性字典版本和 AA 验签公钥指纹。
2. **公开参数来源认证**：在“可信公钥”页，AA 可点击“导出本机 AA 验签公钥…”和“导出已签名公开参数…”。发送者先通过独立可信渠道核对公钥指纹，再点击“导入 AA 验签公钥…”，然后点击“导入已签名公开参数…”。程序用预置 AA 公钥验证清单中的系统 ID、suite、params_id、schema 版本及内容摘要、公钥和清单签名。未登记 AA 公钥时，签名清单会被拒绝。旧版 `pk.json + schema.json` 仍可在“设置/帮助”页导入，但会明确显示“旧版未认证”。
3. **发送者身份公钥**：主窗口右上角“导出签名公钥…”导出当前本地签名公钥（也是登记签名所用的同一把 RSA 公钥）。发送者通过独立可信渠道把它交付给接收者；接收者在“可信公钥”页“导入发送者公钥…”，核对指纹后才用于 v2 密文包验签。
4. **签发接收者密钥**：在“属性权威”页填写接收者伪标识，核对并选择每个维度的属性值（也可留空，表示该维度只签发 ANY 分支），设置密钥文件导入口令，点击“选择导出文件并签发接收者密钥…”。密钥文件保存到分发目录之外。
5. **发送者加密发布**：在“加密发布”页选择文件；可填写公开显示名（留空则使用原文件名；填写后原文件名仅存于加密清单）；为每个属性维度选择具体值或“不限”；预览区只显示将公开的受限属性名称；选择共享分发目录后点击“加密发布”。本机签名密钥可用时生成 v2 发送者签名包；若从主窗口“安全发送…”进入，还会预填来源登记并在发布前再次核对文件完整性和签名。
6. **接收者领取**：在“领取解密”页选择分发目录，导入自己的 `.cfvakey` 并解锁；刷新公开列表（显示包标识、公开文件名、签名格式和受限属性名称）。选择密文包后点击“解密领取并保存…”。v2 包在写出明文前验证发送者签名：已信任联系人显示“已验证身份”；未知或已撤销签名者默认拒绝，未知签名者经人工核对指纹后可仅本次以“未曾信任”状态继续；旧 v1 包显示“未签名旧版，未认证发送者”。勾选“严格签名模式”会拒绝旧版未签名包和未信任签名者。解密失败统一提示，不覆盖已有文件。
7. **解密后动作**：“验证并登记…”会重新计算解密文件摘要，确认与解密结果一致后交给主窗口本地登记服务签名登记，并刷新主窗口列表；“打开文件位置”打开系统文件管理器。收件登记由接收者自己的本地密钥签名，不改变发送者信任状态。
8. **可信公钥、历史和维护**：“可信公钥”页列出 AA 验签公钥、发送者联系人和接收者签收公钥，可显式撤销信任；“分发历史”页显示本地发件/收件记录（包 ID、方向、业务状态、引用登记编号，不保存路径或属性值），并支持导入/查看验证过的签收回执；“设置/帮助”页支持旧版公开参数导入、导出兼容文件、备份/恢复、只读审计和安全提醒。
9. **数字签收回执**：成功解密带 v2 发送者签名的包后，“领取解密”页可点击“生成签收回执…”（接收者主动操作，不自动发送）；发送者在“可信公钥”页导入接收者签收公钥，再在“分发历史”页导入 `.cfvreceipt`。发送者只有同时通过接收者公钥指纹、回执签名、本地发件历史与包元数据核对才标为已验证签收。回执不携带接收者公钥，不代表已阅读、可信时间或自动交付；旧版发件历史缺少发送者公钥/文件摘要字段时会明确提示无法完成元数据交叉核对。

### 独立发送者与独立接收者

- **发送者数据目录**不需要 msk，也不需要预先拥有属性权威系统。推荐流程：AA 导出 AA 验签公钥和签名公开参数清单；发送者在“可信公钥”导入 AA 公钥并核对指纹，再导入签名清单；主窗口生成/导出本机签名公钥；接收者再导入该发送者公钥。未导入签名清单的旧流程仍可用，但状态会标记为旧版未认证。
- **接收者数据目录**不需要公开参数或 AA 系统即可导入密钥和解密。解密 v2 包时在“可信公钥”导入发送者签名公钥；如果仅解密旧 v1 包，仍按未签名旧版处理并明确警告。接收者自己的本地签名密钥只用于“验证并登记”，与发送者身份公钥分别管理。
- 不同角色用不同目录时，推荐分别用 `--data-dir` 指定，并让分发目录只读或受限写入。课程演示可这样启动：

  ```powershell
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-aa
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-sender
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-receiver
  ```

  演示数据生成脚本会为 AA 创建签名身份，为发送者创建签名公钥，并让接收者预置该发送者公钥为可信；真实部署请通过独立可信渠道核对指纹后手工导入。分发目录不能放入 msk、接收者密钥或口令。

### 命令行最小流程

ABE 命令行不依赖 Tkinter，入口为 `python -m campus_file_verify.abe.cli`；签名密钥维护入口为 `python -m campus_file_verify.keytool`；各命令支持 `-h`。下面的路径需按本机情况替换，分发目录需提前创建：

```powershell
# AA 初始化、签发接收者密钥、导出声明的信任材料
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli init --data-dir D:\abe-aa --password admin-pass
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli issue --data-dir D:\abe-aa `
  --recipient A --attr 学校=JNU --attr 学院=计算机学院 --attr 培养阶段=研究生 --attr 专业=密码学 `
  --out D:\keys\A.cfvakey --admin-password admin-pass --export-password a-pass
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli export-aa-public --data-dir D:\abe-aa --out D:\share\aa-signing.pub.pem
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli export-signed-public --data-dir D:\abe-aa --out D:\share\public-parameters.json
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli export-public --data-dir D:\abe-aa `
  --pk-out D:\share\pk.json --schema-out D:\share\schema.json

# 发送者目录：导入 AA 验签公钥、核对后导入已签名清单（旧版可改用 import-public）
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli trust-aa --data-dir D:\abe-sender `
  --public-key D:\share\aa-signing.pub.pem --label "课程 AA"
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli import-signed-public --data-dir D:\abe-sender `
  --manifest D:\share\public-parameters.json
# --signed 会用该数据目录的本地签名密钥生成 v2 包；不提供 --signed 仍是显式旧版未签名包
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli publish --data-dir D:\abe-sender `
  --file D:\docs\report.txt --condition 学院=计算机学院 --distribution-dir D:\share\dist --signed

# 接收者：导出并交付发送者公钥；在接收者目录导入为可信联系人后解密
.\.venv\Scripts\python.exe -m campus_file_verify.keytool export-public --data-dir D:\abe-sender --out D:\share\sender-signing.pub.pem
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli trust-sender --data-dir D:\abe-receiver `
  --public-key D:\share\sender-signing.pub.pem --label "课程发送者"
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli list --distribution-dir D:\share\dist
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli decrypt --data-dir D:\abe-receiver `
  --package D:\share\dist\<包ID>.cfvabe --key-file D:\keys\A.cfvakey --password a-pass `
  --out D:\received\report.txt
```

命令行口令可省略，由终端隐藏输入询问；直接写在命令行中可能进入 shell 历史和进程列表，正式使用时请优先交互输入。`decrypt` 可用 `--allow-untrusted`（人工确认后仅本次以未曾信任状态继续）和 `--require-signed`（仅本次严格模式）；`list` 会显示 v2/v1 签名格式。密文包格式细节见 [docs/abe-envelope-format.md](docs/abe-envelope-format.md)。

## 数据、密钥与安全

本地数据默认位于 `campus-file-verify/data/`，已被 `.gitignore` 排除：

```text
data/
├─ app.db                                  # 登记/版本/核对数据库（0.4.0 user_version=2）
├─ .abe.cfv-abe.lock                       # ABE 写操作的跨进程锁文件（非密钥；随 ABE 目录名变化）
├─ keys/
│  ├─ signing-<key_id>.pem                 # PKCS#8 加密的本地签名私钥
│  ├─ signing-<key_id>.pub.pem             # 对应公钥
│  ├─ signing-<key_id>.vault.json          # Windows DPAPI 封装的随机保管密钥
│  ├─ signing-<key_id>.pem.legacy.bak      # 显式迁移后保留的 OS 密封旧私钥备份（可选）
│  └─ snapshot-vault.json                  # 历史快照 AES 密钥的 OS 保管库（首次保存快照时创建）
├─ snapshots/<摘要前两位>/<摘要>.cfvsnap    # 受保护历史快照（AES-256-GCM 分块、内容寻址）
├─ tmp/                                    # 历史版本发送前的受限临时物化目录（正常关闭/切换来源清理）
├─ abe/                                    # ABE 数据目录
│  ├─ abe.sqlite                           # ABE 状态、可信公钥、分发历史/回执、审计、设置（0.4.0 user_version=3）
│  ├─ pk.json                              # 公开公钥（可导出）
│  ├─ schema.json                          # 属性字典（可导出）
│  ├─ public-parameters.json               # AA 签名的公开参数清单（发送者模式可选/新版推荐）
│  ├─ msk.enc                              # 口令保护的 AA 主私钥（仅 AA 数据目录）
│  ├─ aa-signing.pem                       # AA 独立公开参数签名私钥（PKCS#8 加密）
│  ├─ aa-signing.pub.pem                   # AA 独立签名公钥
│  ├─ aa-signing.vault.json                # AA 签名密钥的 OS 保管库
│  └─ keys/<key_id>.cfvakey                # 口令保护的接收者密钥文件
└─ distribution/                           # 默认分发目录（需创建或另选；只放 .cfvabe）
```

- `app.db` 包含 `key_records`、`registrations`、`verification_logs`，以及 0.4.0 的 `documents`、`document_versions` 表及其约束、索引，与 ABE 状态库完全分离；只保存业务元数据、登记摘要、签名、公钥、核对日志、逻辑文件与版本关系，**不保存文件正文、私钥或密码**。历史内容只保存在独立加密快照文件中。
- 0.4.0 启动时会把 0.3.0 的登记按规范化路径（Windows 忽略大小写，解析符号链接/junction）归并到逻辑文件；每个旧登记得到一个版本记录，说明为“0.3.0 历史登记”。旧版本没有历史快照，必须按“真实历史快照”规则显式补存；不会用当前文件自动伪造历史内容。`app.db` 为 `user_version=2`。
- 本地签名私钥静态存储为 PKCS#8 加密 PEM，保管口令是逐密钥随机的 32 字节 secret，使用 Windows DPAPI（CryptProtectData，当前 Windows 用户范围）封装；静态私钥文件不能无保管密钥直接加载。非 Windows 平台只有明确标注的开发/测试文件回退，不作为生产边界。
- 当前活动签名公钥显示在主窗口右上角；完整标识和公钥可在“登记详情”查看。主窗口右上角可显式导出当前发送者/登记签名公钥。
- 启动时区分未初始化、已锁定、旧版未加密（需迁移）、私钥缺失、损坏和 OS 保管库不可用。已有活动密钥后，缺失/损坏私钥**不会自动生成新密钥或覆盖旧密钥**；登记/签名会给出原因，核对仍只用数据库公钥，不要求解锁签名私钥。显式轮换使用 `keytool rotate --confirm`，旧密钥保留并由历史登记继续验证。
- 旧版未加密 PEM 不会被静默删除或改写：先运行 `python -m campus_file_verify.keytool migrate-legacy --data-dir <DIR>`。迁移会先验证旧私钥与活动公钥指纹一致、用 OS 保管库密封保存旧备份，再原子替换为加密 PEM；未迁移前只允许核对，不允许签名。
- 备份原登记数据：先退出程序，在**同一 Windows 用户和计算机**上复制 `data/app.db`、`data/keys/`（包括 `.pem`、`.pub.pem`、`.vault.json` 和 `snapshot-vault.json`）、`data/snapshots/`。历史版本和快照密钥缺一不可；DPAPI 保管库不跨 Windows 用户或机器便携；跨机器迁移需要另行设计口令保护的导出流程，当前未实现。不要只复制 `.pem` 而遗漏 `.vault.json`，也不要只复制数据库而遗漏快照。
- 签名算法为 RSA-PSS（MGF1 + SHA-256，盐长度 32 字节），签名对象是文件 SHA-256 摘要；文本编码和换行转换不会参与计算，因为文件按原始字节读取。

ABE 扩展的数据与信任边界：

- `abe/msk.enc` 和接收者 `.cfvakey` 都使用 scrypt（N=2^15、r=8、p=1）+ AES-256-GCM 口令保护；文件头的类型、参数指纹、属性字典版本、KDF 参数和 nonce 均作为 AAD 的一部分。文件内不保存明文密钥分量。
- AA 公开参数签名身份独立于 ABE `msk`：`aa-signing.pem/.pub.pem/.vault.json` 不参与 KP-ABE 密钥签发或接收者密钥运算，只用于在版本化清单中绑定并认证公开参数与属性字典内容。清单由发送者数据目录中预置的 AA 验签公钥验证；清单自带的签名公钥不能作为唯一信任来源。
- `abe.sqlite` 保存系统参数指纹、属性字典版本、接收者伪标识、属性摘要（SHA-256）、签发时间和状态、审计事件、可信签名公钥（含公开公钥 PEM）、本地分发历史（包 ID、方向、状态、引用登记 ID，以及为回执核对新增的发送者公钥标识和文件摘要）和已验证接收者签收回执；**不保存属性值、文件内容、签名私钥/msk、口令或分发文件路径**。属性摘要仍是无密钥 SHA-256，不能替代对 AA 数据库泄露的匿名性保护。
- 发送者模式的数据目录包含 `pk.json`、`schema.json`、可选 `public-parameters.json`、本地 SQLite 状态和本地可信公钥，**没有 `msk.enc`**，不能签发接收者密钥。旧版 `pk.json+schema.json` 导入后状态为“仅公开参数（旧版未认证）”；经预置 AA 公钥验证的签名清单状态为“仅公开参数（已签名验证）”。
- 接收者密钥文件是自包含的：可在没有 AA 状态库、没有 `msk.enc`、也没有公开参数文件的其他数据目录中导入并解密；接收者只需要自己的密钥文件、发送者信任公钥（v2 签名验证）和分发目录，解密输出由接收者明确选择。
- 分发目录只保存 `.cfvabe` 密文包；不得与 ABE 数据目录、本地签名密钥目录、数据库或备份目录重叠。程序在动态设置、显式参数、签发、备份、恢复和解密输出等入口使用同一路径策略，处理大小写、符号链接/junction 并双向检查包含关系。
- v1 密文包公开头包含公开文件名、受限属性名称和必要协议字段；v2 包还会在加密清单内包含发送者签名（RSA-PSS/SHA-256）和（自定义公开显示名时的）原文件名，公开头不出现发送者真实身份、签名或其他私钥信息。发送者签名绑定公开头摘要、ABE 密文摘要、参数/字典标识、包 ID、文件摘要和签名公钥；签名不提供可信时间戳。
- 分发目录默认是 `data/distribution/`，程序不会自动创建；可在 ABE 窗口选择已有目录，或命令行中用 `--distribution-dir` 指定。
- ABE 备份通过 AA 窗口“备份 ABE 数据…”或 `AbeAuthority.backup_to()` 完成：先对 `abe.sqlite` 使用 SQLite backup API 生成一致性快照，在目标同卷 staging 中校验文件范围、哈希清单、公钥/字典/系统登记后原子切换；AA 签名密钥、公开参数清单、接收者密钥也纳入范围。恢复先验证备份和可选管理员口令下的 `msk`，再在 staging 中验证、切换；切换后参数加载失败会切回原目录。正常失败不会留下半恢复数据。
- 备份清单使用普通 SHA-256 文件清单，用于发现截断/损坏和不完整范围，**不是抵抗恶意篡改的签名认证**；备份目录仍需放在受操作系统权限保护的位置。运行期写操作使用短时跨进程文件锁，SQLite 写入自身有事务和外键约束。

## 数据库概要

| 表 | 关键字段 | 约束/用途 |
|---|---|---|
| `key_records` | `key_id`（主键）、`algorithm`、`public_key_pem`、`status`、`created_at` | 只有一条 `active` 公钥；旧公钥标记为 `retired`，保留供历史记录验签 |
| `registrations` | `id`、`file_name`、`file_path`、`registered_at`、`digest`、`signature`、`algorithm`、`key_id` | `key_id` 外键关联 `key_records`；摘要约束为 64 位小写十六进制；记录唯一编号 |
| `verification_logs` | `id`、`registration_id`、`verified_at`、`content_result`、`signature_result`、`error_reason`、`duration_ms` | `registration_id` 外键；结果字段使用 CHECK 约束；按核对时间倒序查询 |
| `documents` | `id`、`title`、`path_key`、`created_at` | 逻辑文件；`path_key` 为规范化绝对路径键且唯一；0.4.0 迁移按路径归并旧登记 |
| `document_versions` | `id`、`document_id`、`version_number`、`registration_id`、`note`、`created_at`、`origin`、`restored_from_version_id` | 版本；`(document_id, version_number)` 唯一，`registration_id` 唯一；`origin` 为 `registered`/`restored`；恢复来源外键限制 |

所有 SQLite 连接均执行 `PRAGMA foreign_keys = ON`；登记、版本和日志写入通过事务提交，异常时回滚。`app.db` 的 `PRAGMA user_version` 为 **2**（0.4.0 启动时从 1 自动升级，保留旧登记并按路径归并版本）；`abe.sqlite` 为 **3**（0.4.0 启动时从 2 升级，重建信任角色约束以加入 `recipient`，补充分发历史列、回执表，已有系统/信任/审计/历史数据保留）。

ABE 状态库 `data/abe/abe.sqlite` 与原 `app.db` 完全分离：

| 表 | 关键字段 | 用途 |
|---|---|---|
| `abe_systems` | `id`（固定为 1）、`params_id`、`schema_version`、`pk_file`、`msk_file`、`created_at` | AA 系统登记；`pk_file`/`msk_file` 是 ABE 数据目录内的相对文件名，不保存 msk 明文。仅公开参数模式没有该行。 |
| `issued_keys` | `key_id`、`recipient_id`、`params_id`、`schema_version`、`attributes_digest`、`issued_at`、`status` | 签发元数据；属性只保存摘要，不保存属性值；状态为 `issued`/`superseded`。 |
| `audit_events` | `occurred_at`、`event_type`、`package_id`、`result_category`、`error_category` | 初始化、签发、发布、列表、解密、备份/恢复、密文包导入/导出、公开参数导入/导出、信任登记等本地审计；失败也会记录类别。不含正文、属性值、私钥/msk、口令或文件路径。 |
| `trusted_signers` | `key_id`、`role`、`label`、`public_key_pem`、`added_at`、`status` | 本地可信公钥：`aa` 用于验证已签名公开参数，`sender` 用于验证 v2 密文包，`recipient` 用于验证数字签收回执；支持显式撤销。保存的是公开公钥 PEM。 |
| `distribution_history` | `occurred_at`、`direction`、`package_id`、`state`、`registration_id`、`sender_key_id`、`file_sha256`、`error_category` | 本地发件/收件历史；只保存最小非敏感字段，不保存路径、文件名或属性值。0.4.0 新增发送者公钥标识和文件 SHA-256 用于回执元数据交叉核对；0.3.0 历史行这两列为空。跨库引用登记 ID 由界面/服务层在真实登记成功后写入。 |
| `package_receipts` | `receipt_id`、`package_id`、`file_sha256`、`sender_key_id`、`recipient_key_id`、`result`、`declared_at`、`imported_at`、`receipt_sha256`、`signature_algorithm`、`signature`、`receipt_json` | 已验证并导入的接收者签收回执；按回执编号/哈希去重，相同编号不同内容按冲突拒绝。保存的是回执格式内容和公开指纹，不保存接收者身份姓名。元数据交叉核对结果在导入时返回和展示，不另存布尔列。 |
| `settings` | `key`、`value` | 本地设置，例如分发目录、已知备份目录、AA 系统 ID、严格签名模式和共享备份相关状态。 |

## 自动化测试与性能验证

运行：

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\benchmark_verification.py
.\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 --json docs\p1b-v0.4.0-abe-performance-results.json
.\scripts\build_windows.ps1 -Clean
.\scripts\smoke_test_windows.ps1
```

当前本机结果（2026-12-22，0.4.0）：

- `pytest`：**321 项通过**（0 失败、0 跳过，115.88 秒）。其中 272 项为 0.3.0 既有基线（仍全部保留），新增 49 项覆盖回执、独立凭证、版本/加密快照、v1→v2 与 ABE v2→v3 迁移、文件工作台、凭证/版本 GUI、打包后默认数据目录和跨目录离线验证；其中 7 项为 CLI UTF-8/CP1252 与重定向输出回归。新增测试也包含篡改、错误公钥、重复/冲突回执、未知包、v1 不可签发回执、目标不覆盖和受保护目录拒绝等安全回归。
- 全新虚拟环境：在临时 venv 中按 `requirements.lock` 安装后 `pip check` 通过，全量 **321 项通过**（121.41 秒）。临时测试/安装目录在系统临时目录，不修改项目 `data/`。
- 打包冒烟：`build_windows.ps1` 与 `smoke_test_windows.ps1` 本机执行通过；在临时目录复制构建产物后验证 GUI 初始化、ABE 的 `mclbn256` 元数据、凭证签发/导出、独立目录验证、篡改文件拒绝，以及重定向 stdout/stderr 的严格 UTF-8 解码。详细步骤、风险和未执行项见 [0.4.0 实施记录](docs/p1b-v0.4.0-implementation-report.md)。
- 原登记/核对性能：约 10 MiB 文件连续核对 5 次，中位耗时 **0.0265 秒**，低于 SRS 的 3 秒目标（业务服务 `verify()` 耗时，包含文件读取、SHA-256、验签和日志写入，不包含 Tk 重绘）。
- ABE 性能（本次 5 次中位数）：Setup 0.000529 s、KeyGen 0.005435 s、Encrypt 0.002352 s、Decrypt 0.000882 s、A2BE Decrypt 0.000711 s；10 MiB 服务层发布/解密 0.122577/0.142788 s；100 MiB 流式文件 Python 堆峰值发布 20.050 MiB、解密 12.101 MiB。均达到原目标；本次原始样本见 [p1b-v0.4.0-abe-performance-results.json](docs/p1b-v0.4.0-abe-performance-results.json)，0.2.0 基线和 0.3.0 样本仍保留。
- 测量环境：Windows 11（10.0.26200）64 位、Python 3.12.3、Intel64 Family 6；测试机显示缩放为 200%。
- GitHub Actions 工作流包含 Windows 测试、打包、冒烟（UTF-8 重定向输出）与 artifact 上传；远端运行结果以该分支最新 Actions 记录为准。

测试在无图形环境会自动跳过 Tkinter 冒烟用例；Windows 11 本地环境会正常执行。

## 已知限制与后续计划

- 当前文件核对仍按 SRS 以登记时保存的路径读取文件；文件移动或改名后当前路径核对会记录“未执行”。0.4.0 的历史版本可凭已保存的加密快照恢复为新版本，但不会自动扫描磁盘寻找被移动的原文件。
- 本地签名密钥和快照加密密钥都由 OS 保管库（Windows DPAPI）自动解锁；“锁定”是当前进程内状态，重启进程后同一 Windows 用户会自动重新解锁。尚未实现需要用户密码的独立密钥锁或跨 Windows 用户/机器的可移植签名密钥导出；快照与快照保管库丢失后不能恢复历史版本。旧版未加密私钥必须显式迁移。
- 仅实现 RSA-PSS + SHA-256；签名身份公钥和 AA 验签公钥的信任依赖本地显式登记与独立可信渠道核对指纹，不包含 X.509/PKI、证书链或自动信任发现。发送者签名不提供可信时间戳，也不能替代完整方案的 IND-CCA 声明。
- 本地核对功能仍为单机、单用户桌面程序，不包含在线登录、管理员、角色权限、教师/学生定向发布、上传/下载和统计图表。**FR-26～FR-28（审计日志完整性增强、批量登记/核对、概览统计）本次未实现**，不纳入 0.4.0 声称范围。
- ABE 发送条件是**各属性维度“具体值/不限”的合取**，不支持同维度多值 OR、任意 AND/OR 布尔策略、否定条件或 CP-ABE；没有动态属性/密钥撤销。AA 重签发后旧接收者密钥仍可解密既有密文。
- 新 v2 签名包能证明“该包由某个本地可信发送者公钥对应私钥签名”，但首次信任仍靠人工；如果发送者私钥泄露，旧包仍会被验证为该公钥签发，系统没有时间戳、撤销列表或透明日志来区分泄露前后。公开显示名（如自定义）只是签名包中公开标签，不证明现实世界身份或原文件名。
- 数字签收回执只证明持有相应接收者签名私钥的一方可对某个成功解密的 v2 包作出“已签收”声明；它不证明接收者实际阅读、不证明声明时间、不证明发送者已收到，也不自动交付。验证凭证只证明“某个声明的文件元数据由对应私钥签发”，不携带公钥、不证明文件来源可信、不提供可信时间戳。二者都需要独立可信渠道传递公钥并人工核对指纹。
- 公开头包含公开文件名（未填自定义显示名时即原文件名）、受限属性名称、包 ID、ABE/清单/文件分节长度和由填充桶决定的近似大小；属性值、文件内容、签名值和签名者公钥不进入公开头。v2 自定义显示名填写后原文件名只在加密清单中，但接收者解密后仍会看到；填充只能隐藏确切大小和原文件名，不能隐藏近似大小。
- ABE 提供 IND-CPA 访问控制、密文匿名性和 AES-GCM 完整性，文件摘要/签名在验证通过后才落盘；不宣称 CCA 安全、全策略隐藏或抗终端被控制。参数套件 BN254 约 100-bit。
- 没有跨系统/跨 Windows 用户的签名密钥、快照密钥或 ABE 密钥自动迁移/同步；ABE 备份清单是完整性清单，不是抗恶意篡改的签名清单，备份目录仍需 OS 权限保护。0.4.0 将 `app.db` 升级到 user_version 2、`abe.sqlite` 升级到 user_version 3；旧程序读取可能拒绝，降级前应使用升级前备份。
- 0.3.0 登记没有历史快照，只能在原路径当前文件仍与历史摘要一致时显式补存；如果原文件已变化/丢失，旧版本只能显示元数据与登记签名核对结果，无法恢复内容。历史版本发送需要在 `data/tmp/` 短暂物化明文，正常关闭/切换来源会清理，但强制终止或断电可能留下临时明文，需要用户检查。
- 严格签名模式拒绝旧版未签名包和未信任签名者；默认模式允许在明确提示/人工确认后以“未曾信任”或“旧版未签名”状态继续。它不自动把包内公钥登记为可信。
- 主窗口登记/核对已后台化；ABE 与主窗口的长操作仍串行在各自窗口内，没有“取消”按钮。关闭主窗口/ABE 窗口时若后台任务未完成会提示等待；不保证系统强制关机/强杀进程的即时清理，解密/导出仍通过 staging 避免出现半成品最终文件。
- 0.4.0 的文件工作台、凭证入口、接收者签收公钥与回执界面已通过自动化 Tk 冒烟测试，但 0.2.0 截图和汇报 PPT 未由本次开发重生成；演示数据生成器已生成 0.4.0 的版本/凭证/回执示例，现有 `demo-data/` 未被覆盖。
- 原文件核对性能的业务层基准为 0.0343 秒；原始 SRS NFR-01 还要求在同一台目标电脑上连续 5 次记录从点击“核对文件”到结果可见的耗时（≤3 秒），需由项目负责人在最终环境完成界面测量；服务层基准不能直接替代该验收口径。
- 真实 Windows ACL/共享目录权限测试、独立非开发人员用户手册实测、最终课堂演示/录屏、原 SRS DOCX 合并和最终 Git 标签仍由项目负责人完成。本次已在临时复制的构建产物上执行打包冒烟，但不替代在干净 Windows 账户/机器上的独立人工验收。

## 后续规划

- [ABE 安全文件分发功能实现计划](docs/abe-distribution-implementation-plan.md)：基于 FABESA 图 4 KP-ABE 的“发送者加密发布、多个接收者按属性条件解密领取”功能；阶段 0–8 的自动化/文档基线已完成，0.3.0 的 P0/P1-A 增补见 [实施报告](docs/abe-p0-p1a-implementation-report.md)。0.4.0 已实现 P1-B 中的 **FR-22～FR-25** 与 Windows 打包；**FR-26～FR-28**（审计日志完整性、批量登记/核对、概览统计）、P2（CP-ABE/策略可视化）、P3（在线多用户）尚未实施。
- ABE 决策记录：[ADR 索引](docs/adr/README.md)；依赖锁定：[requirements.lock](requirements.lock)；SRS 修改意见：[FABESA_需求修改说明.md](../FABESA_需求修改说明.md)；密文包格式：[docs/abe-envelope-format.md](docs/abe-envelope-format.md)。
- 可选的后续增强（不纳入本次交付）：CP-ABE/更丰富策略、动态撤销、证书/PKI、属性字典迁移界面、审计日志完整性增强、批量登记/核对、概览统计、批量发布/包归档、自动性能基准，以及将当前离线信任流程做成更完整的密钥管理界面。

## 项目结构

```text
campus-file-verify/
├─ app.py                              # python app.py 便捷入口
├─ credential_app.py                   # 打包的独立凭证命令行入口
├─ requirements.txt
├─ requirements.lock                  # 运行时/测试精确依赖锁定
├─ requirements-build.txt              # PyInstaller 构建依赖
├─ THIRD_PARTY_NOTICES.md
├─ pytest.ini
├─ .github/workflows/ci.yml            # Windows 测试、构建、冒烟和 artifact
├─ 阶段7-8_用户待办事项.md              # 0.2.0 阶段 7–8 人工待办
├─ 0.3.0_用户待办事项.md                # 0.3.0/P0/P1-A 人工后续项
├─ 0.4.0_用户待办事项.md                # 0.4.0 P1-B 人工验收项
├─ demo-data/                          # 演示数据（脚本生成；含演示密钥/数据库，默认不入 Git）
│  ├─ README.md
│  ├─ aa/ sender/ receiver/            # 三种角色数据目录
│  ├─ files/ public/ keys/ distribution/ credentials/ receipts/
├─ campus_file_verify/
│  ├─ __main__.py                      # 命令行入口、DPI 适配
│  ├─ bootstrap.py                     # 应用装配
│  ├─ config.py                        # 路径/环境变量；打包后 exe 同级 data 默认目录
│  ├─ crypto.py                        # SHA-256、RSA-PSS、密钥编解码
│  ├─ database.py                      # SQLite 数据访问、版本表、v1→v2 迁移
│  ├─ documents.py                     # 版本验证、补存旧版本、恢复为新版本、受限物化
│  ├─ pathkeys.py                      # 规范化绝对路径键
│  ├─ snapshots.py                     # AES-256-GCM 分块加密历史快照与快照保管库
│  ├─ receipts.py                      # .cfvreceipt 规范 JSON/签名/解析
│  ├─ verification_credentials.py      # .cfvverify 规范 JSON/签名/解析
│  ├─ credential_service.py            # 凭证签发/离线验证服务
│  ├─ credential_cli.py                # 凭证 issue/export-public-key/verify 命令行
│  ├─ cli_io.py                        # CLI stdout/stderr UTF-8 重配（CP1252/冻结环境）
│  ├─ errors.py                        # 面向用户的业务异常
│  ├─ fileops.py                       # 原子 no-clobber 提交、跨进程文件锁
│  ├─ keys.py                          # 本地签名密钥状态、迁移、轮换、公钥导出
│  ├─ keytool.py                       # 签名密钥维护命令行
│  ├─ path_safety.py                   # 分发/备份目录隔离策略
│  ├─ vault.py                         # Windows DPAPI/开发回退的 OS 密钥保管
│  ├─ signing.py                       # RSA-PSS 签名身份封装
│  ├─ models.py                        # 数据模型
│  ├─ services.py                      # 登记、核对、日志业务逻辑
│  ├─ timeutil.py                      # 秒级时间格式
│  ├─ abe/                             # ABE 安全分发扩展
│  │  ├─ pairing.py                    # MCL/BN254 适配、HashToG1、序列化、随机源
│  │  ├─ schema.py                     # 属性归一化、属性字典、发送条件
│  │  ├─ msp.py                        # 布尔公式→Lewko-Waters MSP、重建系数
│  │  ├─ kpabe.py                      # FABESA 图 4 Setup/KeyGen/Enc/Dec
│  │  ├─ adaptation.py                 # 接收者 own OR ANY 策略、分支选择
│  │  ├─ hybrid.py                     # HKDF、AES-GCM 清单与分块、填充
│  │  ├─ envelope.py                   # 密文包 v1/v2 公开头、分节、原子写入
│  │  ├─ hybrid.py                     # HKDF、AES-GCM 清单/分块、v1/v2 清单校验
│  │  ├─ package_signature.py          # v2 发送者签名对象与验签
│  │  ├─ keyfiles.py                   # 公钥、msk、接收者密钥文件
│  │  ├─ store.py                      # abe.sqlite、审计、可信公钥、分发历史/回执
│  │  ├─ trust.py                      # 可信签名公钥文本读取
│  │  ├─ aa_signing.py                 # AA 独立公开参数签名身份
│  │  ├─ public_params.py              # AA 已签名公开参数清单
│  │  ├─ directories.py                # ABE 有效分发目录解析
│  │  ├─ authority.py                  # AA 初始化、签发、公开参数、备份恢复
│  │  ├─ backup.py                     # 备份范围、清单、SQLite 快照
│  │  ├─ transactions.py               # 公开参数成组提交/恢复
│  │  ├─ service.py                    # 发布/列表/解密、历史与审计
│  │  ├─ cli.py / __main__.py          # ABE 命令行入口
│  │  └─ errors.py
│  └─ ui/
│     ├─ theme.py                      # 配色与 ttk 样式
│     ├─ main_window.py                # 主窗口、安全发送、凭证入口、后台任务、ABE/工作台入口
│     ├─ workbench_window.py           # 统一文件工作台（版本、恢复、补存、指定版本发送）
│     ├─ abe_window.py                 # ABE 六页签窗口、后台线程、信任/历史/回执
│     └─ dialogs.py                    # 登记详情、核对历史窗口
├─ scripts/
│  ├─ benchmark_verification.py        # 10 MiB 核对性能验证
│  ├─ benchmark_abe.py                 # ABE/服务层性能与内存基准
│  ├─ prepare_abe_demo.py              # 生成带版本/凭证/回执的 0.4.0 demo-data
│  ├─ build_windows.ps1                # PyInstaller GUI + 凭证命令行构建
│  ├─ smoke_test_windows.ps1           # 复制产物到临时目录后的冒烟
│  ├─ generate_demo.cmd / run_demo.ps1 # 一键演示生成/启动（独立 demo-data-v040 目录）
│  ├─ run_aa_demo.cmd / run_sender_demo.cmd / run_receiver_demo.cmd
│  ├─ capture_abe_screenshots.py       # 生成 docs/screenshots（需 Pillow）
│  ├─ capture_rect.py                  # 窗口截图辅助（需 Pillow）
│  └─ build_abe_presentation.py        # 生成演示 PPT（需 python-pptx）
├─ tests/
│  ├─ test_crypto.py
│  ├─ test_database.py
│  ├─ test_fileops.py                   # 原子写入、跨进程 no-clobber、文件锁
│  ├─ test_key_protection.py            # 私钥加密、DPAPI、迁移/轮换
│  ├─ test_keytool.py                   # 签名密钥维护命令行
│  ├─ test_services.py
│  ├─ test_config.py                    # 源码/打包默认数据目录
│  ├─ test_cli_encoding.py              # CP1252/重定向 UTF-8 CLI 回归
│  ├─ test_snapshots.py                 # 加密快照/篡改/防覆盖/流式
│  ├─ test_file_versions.py             # 版本、迁移、验证、恢复、旧快照补存
│  ├─ test_receipts.py                  # 回执格式/签名/严格解析
│  ├─ test_verification_credentials.py  # 凭证格式/签名/独立公钥
│  ├─ test_credential_service.py        # 凭证签发/验证/命令行/跨目录
│  ├─ test_ui_smoke.py                  # 主窗口/工作台/凭证/ABE 六页签/回执
│  ├─ test_packaging.py                 # requirements 文件编码/交付回归
│  └─ abe/                             # ABE 单元/集成/CLI/安全测试
│     ├─ test_receipt_service.py        # FR-23 回执签发/导入/信任/重复
│     ├─ test_signed_distribution.py    # FR-20/严格模式/历史
│     ├─ test_signed_public_params.py   # P0-04 AA 签名公开参数
│     ├─ test_path_policy.py            # P0-01 路径隔离
│     ├─ test_backup_hardening.py       # P0-05 备份/恢复
│     ├─ test_transactions.py           # 公开参数成组提交
│     └─ ...                            # 0.2.0 既有 ABE 测试
└─ docs/
   ├─ ui-preview.png                    # 0.2.0 主窗口预览（0.3.0/0.4.0 新界面未截入）
   ├─ screenshots/                      # 0.2.0 ABE 截图（新页签/回执待重拍）
   ├─ abe-p0-p1a-implementation-report.md # P0/P1-A 实施与验收证据
   ├─ p1b-v0.4.0-implementation-report.md # 0.4.0 P1-B 实施、测试、兼容性与风险
   ├─ p1b-v0.4.0-format-changes.md       # 0.4.0 数据库/文件格式变更
   ├─ p1b-v0.4.0-acceptance-checklist.md # 用户人工验收清单
   ├─ abe-distribution-implementation-plan.md  # ABE 实现计划（阶段 0–8 已完成）
   ├─ abe-envelope-format.md            # v1/v2 密文包/密钥文件格式说明
   ├─ abe-requirements-addendum.md      # 需求增补（FR-08–FR-21、NFR）
   ├─ abe-requirements-traceability.md  # 需求追踪矩阵
   ├─ abe-crypto-design.md              # 图 4/A2BE/混合加密/签名设计
   ├─ abe-system-design.md              # 系统设计与依赖
   ├─ abe-threat-model.md               # 威胁模型
   ├─ abe-test-plan.md / abe-test-report.md / abe-defect-list.md
   ├─ abe-performance-results.json      # 0.3.0 性能原始样本
   ├─ abe-performance-results-0.2.0.json # 0.2.0 性能基线
   ├─ p1b-v0.4.0-abe-performance-results.json # 0.4.0 ABE/服务层性能样本
   ├─ abe-user-guide.md / abe-demo-script.md
   ├─ abe-acceptance-checklist.md       # 最终验收检查表
   ├─ abe-release-notes.md              # 版本说明/已知限制
   ├─ ABE_安全分发_演示.pptx             # 0.2.0 演示 PPT（项目负责人后续更新）
   ├─ adr/                              # 已接受决策
   ├─ requirement.md                    # 早期草稿，仅作历史记录
   └─ preject-plan.md                   # 早期草稿，仅作历史记录
```

## 许可

见仓库根目录的 `LICENSE`。ABE 扩展引入的第三方组件及许可说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
