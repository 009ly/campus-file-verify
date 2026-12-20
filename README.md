# campus-file-verify

**面向文件安全的管理与验证系统**——本地桌面首版。

系统面向课程作业、实验报告等“定稿”文件：登记时保存完整路径、SHA-256 摘要和数字签名；再次提交或使用文件前，按登记路径重新读取当前文件，分别核对内容完整性和数字签名，并保存每次核对的历史记录。

## 当前状态

已经完成初步系统构建，实现《软件需求规格说明书》的 **FR-01 至 FR-07**，具备可运行的 Tkinter 桌面界面、SQLite 数据库、RSA-PSS 数字签名、核对日志和自动化测试。

2026-12-17 另外完成了 [ABE 安全分发实现计划](docs/abe-distribution-implementation-plan.md) 的 **阶段 0–6**；2026-12-20 完成 **阶段 7–8** 的代码收口、安全/性能测试、用户手册、设计/威胁模型、需求增补、演示数据/截图/PPT 和最终验收材料。发送者可在仅有公开参数的数据目录（发送者模式）中加密发布，接收者可凭自己的密钥文件在独立数据目录解密。

**阶段 7–8 中由开发/文档完成的内容已经完成；用户手册独立实测、真实 Windows ACL 检查、原始 SRS NFR-01 的界面点击耗时测量、最终 Git 提交/标签、原 SRS DOCX 合并和课堂演示/录屏由项目负责人完成。** 明确清单见 [阶段 7–8 用户待办](阶段7-8_用户待办事项.md)，交付索引见 [验收检查表](docs/abe-acceptance-checklist.md)。

## ABE 扩展进度：阶段 0–8 已完成（自动化/文档）

- **阶段 0**：项目负责人已接受默认设定，决策记录见 [ADR 索引](docs/adr/README.md)；依赖锁定见 [requirements.lock](requirements.lock)；对照 SRS 的修改意见见 [FABESA_需求修改说明.md](../FABESA_需求修改说明.md)。
- **阶段 1**：`campus_file_verify/abe/pairing.py` 封装 mclbn256/BN254 配对、HashToG1、严格序列化和可注入随机源；`schema.py` 实现属性编码、归一化与属性字典。
- **阶段 2**：`campus_file_verify/abe/msp.py` 实现 Lewko-Waters MSP 和重建系数求解；`kpabe.py` 实现图 4 的 Setup/KeyGen/Enc/Dec。
- **阶段 3**：`adaptation.py` 实现接收者 `own OR ANY` 策略、发送条件到属性集合 S 的映射、受限属性名称与解密分支选择（A/B/C 矩阵和缺属性用例）。
- **阶段 4**：`hybrid.py`、`envelope.py` 实现随机 GT 消息、HKDF-SHA256、AES-256-GCM 清单与 4 MiB 流式文件分块、分桶填充、头部摘要 AAD、原子发布；`cli.py` 提供无界面最小流程；格式说明见 [docs/abe-envelope-format.md](docs/abe-envelope-format.md)。
- **阶段 5**：`keyfiles.py` 实现公开参数与 scrypt/AES-256-GCM 保护的 msk、接收者密钥文件；`store.py`、`authority.py` 实现 AA 初始化、接收者签发/重签发、元数据登记、审计和备份恢复。
- **阶段 6**：`service.py` 实现发布/列表/解密业务服务和审计结果提示；`ui/abe_window.py` 与主窗口集成实现四个页签、后台工作线程、进度和统一错误提示；公开参数可用于独立发送者数据目录，接收者数据目录无需 AA 系统。
- **阶段 7**：补充密文包导入/导出、安全测试（合谋行拼接、公开面/审计/密钥泄漏扫描、统一错误、解析边界）、MCL loader/版本测试、requirements 编码回归、重启/恢复/丢失 msk 测试；性能基准 5 次采样，全部达标；关闭 5 个缺陷。报告见 [测试报告](docs/abe-test-report.md)、[缺陷清单](docs/abe-defect-list.md)、[性能 JSON](docs/abe-performance-results.json)。
- **阶段 8**：产出 [需求增补](docs/abe-requirements-addendum.md)、[需求追踪矩阵](docs/abe-requirements-traceability.md)、[密码设计](docs/abe-crypto-design.md)、[系统设计](docs/abe-system-design.md)、[威胁模型](docs/abe-threat-model.md)、[用户手册](docs/abe-user-guide.md)、[演示脚本](docs/abe-demo-script.md)、演示数据/6 张截图/PPT、[验收检查表](docs/abe-acceptance-checklist.md)。
- 当前测试：**全量 221 项通过**（原有 38 项 + ABE 专项 181 项 + requirements 交付回归 2 项；ABE 专项含 6 项 ABE 界面测试，0 失败、0 跳过）。在干净 venv 中按 `requirements.lock` 安装后同样 221 项通过。ABE 测试可按如下方式单独运行：

  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests\abe tests\test_ui_smoke.py tests\test_packaging.py -q
  .\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 --json docs\abe-performance-results.json
  ```

- 阶段 7–8 交付包范围：安全/性能测试报告、用户手册、演示脚本、截图/PPT、需求增补、设计/格式/威胁模型、ADR、依赖许可和验收检查表。实现计划 §6.1–§6.3 记录阶段实施；人工项见 [阶段 7–8 用户待办](阶段7-8_用户待办事项.md)。

## 界面预览

![主窗口预览](docs/ui-preview.png)

图中为截图驱动使用 `demo-data/` 生成的演示状态（右上角可见“ABE 安全分发”入口）：已登记两份文件，选中“实验报告-定稿.txt”并完成一次核对，结果显示内容一致、签名通过。正常首次启动会在 `data/` 下创建本地数据库和签名密钥；`demo-data/` 由 `scripts/prepare_abe_demo.py` 单独生成，不写入用户的 `data/`。`demo-data/` 含公开演示口令、演示密钥和本地演示数据库，默认不纳入源码 Git 仓库，可在本地按演示脚本生成到新目录。

ABE 窗口截图：[属性权威](docs/screenshots/01-authority.png)、[已签发密钥](docs/screenshots/01b-authority-issued.png)、[加密发布](docs/screenshots/02-sender.png)、[领取解密](docs/screenshots/03-recipient-list.png)、[设置/帮助](docs/screenshots/04-settings.png)。截图在 Windows 200% 缩放下生成，窗口可调整大小、页签可滚动。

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

## 实现中的关键规则

- **原文只读**：登记和核对都只以只读方式打开原文件，不复制、不改写、不移动用户文件。
- **签名对应文件内容**：摘要按完整字节计算；数字签名对应当前文件内容的 SHA-256 摘要，验签时使用本次读取的摘要，而不是登记时保存的摘要。
- **可信公钥**：登记记录通过 `key_id` 关联数据库中的可信公钥；`key_id` 是公钥 DER 编码的 SHA-256 指纹。界面不会静默接受任意新公钥。
- **失败不误报**：签名失败或数据库写入失败时登记不生效；核对日志写入失败时不覆盖已得到的核对结果。
- **路径失效可追溯**：原文件被移动、改名、删除或原路径变为文件夹时，核对会写入一条“未执行”的日志并记录原因。

## 技术栈与结构

| 层 | 实现 |
|---|---|
| 表示层 | Tkinter/ttk 桌面界面，中文字体自适应，结果颜色区分“通过/一致”“失败/已变化”“未执行” |
| 业务层 | `campus_file_verify.services`：登记服务、核对服务；策略与执行结果均可在无界面情况下调用 |
| 数据访问层 | `campus_file_verify.database`：SQLite 参数化查询、每次连接启用外键、事务提交/回滚 |
| 密码与密钥 | `campus_file_verify.crypto`、`campus_file_verify.keys`：`cryptography` 库的 SHA-256、RSA-PSS、PEM 编解码、密钥指纹 |
| ABE 扩展 | `campus_file_verify.abe`：配对/属性字典/MSP/图 4 KP-ABE、条件适配、混合密文包、密钥文件、AA 存储与审计、业务服务、CLI；`ui/abe_window.py` 为独立 ABE 窗口 |
| 运行配置 | `campus_file_verify.config`：数据目录、数据库路径、密钥目录、ABE 数据与分发目录 |
| 启动装配 | `campus_file_verify.bootstrap`、`campus_file_verify.__main__`；启动时一并构造 ABE 状态库和业务服务 |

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

## ABE 安全分发使用说明

主窗口右上角的“ABE 安全分发”按钮打开独立窗口（默认 1280×900）。窗口有“属性权威”“加密发布”“领取解密”“设置/帮助”四个页签，页签内容带纵向滚动条；口令输入框使用隐藏输入，ABE 加密、解密和文件扫描在后台线程执行。所有角色可以用同一台电脑上的不同 `--data-dir` 目录模拟；正式隔离应使用不同 Windows 账户或设备。

### 界面操作流程

1. **属性权威（AA）初始化**：在“属性权威”页输入管理员口令；默认使用内置四维演示属性字典（学校、学院、培养阶段、专业），也可先选择属性字典 JSON 文件。点击“初始化 ABE 系统”。初始化后，页面显示公钥参数指纹和属性字典版本。
2. **导出公钥和属性字典**：在“设置/帮助”页点击“导出公钥…”和“导出属性字典…”。`pk.json` 用于加密；`schema.json` 供发送者选择合法条件。二者都是公开信息，不包含 msk。
3. **签发接收者密钥**：在“属性权威”页填写接收者伪标识，核对并选择每个维度的属性值（也可留空，表示该维度只签发 ANY 分支），设置密钥文件导入口令，点击“选择导出文件并签发接收者密钥…”。密钥文件保存到分发目录之外。
4. **发送者加密发布**：在“加密发布”页选择文件；为每个属性维度选择一个具体值或“不限”；预览区只显示将公开的受限属性名称，不显示属性值；选择存在的共享分发目录后点击“加密发布”。所有维度都选“不限”时，系统会要求再次确认。
5. **接收者领取**：在“领取解密”页选择分发目录，选择自己的 `.cfvakey` 文件并输入口令，点击“导入并解锁”；再点击“刷新公开列表”，列表只显示包标识、公开文件名和受限属性名称；选择密文包后点击“解密领取并保存…”，选择新的输出文件。解密失败统一提示“无法解密，可能属性不满足或密文损坏。”，不覆盖已有文件，不自动打开目录。列表上方的“导入密文包…”与“导出所选…”可把外部 `.cfvabe` 校验后复制进分发目录，或把所选包取出，均拒绝覆盖已有文件。
6. **维护**：“设置/帮助”页支持导入公开参数、导出公钥/属性字典、备份 ABE 数据、从备份恢复、查看只读审计记录；页签中还列出已知限制和安全提醒。

### 独立发送者与独立接收者

- **发送者数据目录**不需要 msk。先在 AA 数据目录导出 `pk.json` 和 `schema.json`，再在新数据目录的“设置/帮助”页点击“导入公开参数…”，依次选择这两个文件。导入后页面状态显示“仅公开参数（发送者模式）”，可以加密发布，但不能签发密钥。该数据目录只有 `abe/pk.json`、`abe/schema.json` 和本地 SQLite 审计/设置库，不含 `msk.enc`。
- **接收者数据目录**甚至不需要公开参数或 AA 系统：只要导入自己的 `.cfvakey`、选择正确的分发目录即可列表和解密。密钥文件自身带有参数指纹、属性字典版本和身份策略。
- 不同角色用不同目录时，推荐分别用 `--data-dir` 指定，并让分发目录只读或受限写入。课程演示可这样启动：

  ```powershell
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-aa
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-sender
  .\.venv\Scripts\python.exe -m campus_file_verify --data-dir D:\abe-receiver
  ```

  在 AA 窗口导出 `pk.json`/`schema.json` 后，到发送者窗口“设置/帮助”导入；把接收者密钥文件交给接收者窗口导入。分发目录不能放入 msk、接收者密钥或口令。

### 命令行最小流程

ABE 命令行不依赖 Tkinter，入口为 `python -m campus_file_verify.abe.cli`；各子命令支持 `-h`。下面的路径需按本机情况替换，分发目录需提前创建：

```powershell
# AA 初始化、为 A 签发密钥、导出公开参数
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli init --data-dir D:\abe-aa --password admin-pass
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli issue --data-dir D:\abe-aa `
  --recipient A --attr 学校=JNU --attr 学院=计算机学院 --attr 培养阶段=研究生 --attr 专业=密码学 `
  --out D:\keys\A.cfvakey --admin-password admin-pass --export-password a-pass
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli export-public --data-dir D:\abe-aa `
  --pk-out D:\share\pk.json --schema-out D:\share\schema.json

# 独立发送者数据目录导入公开参数并发布（分发目录 D:\share\dist 已存在）
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli import-public --data-dir D:\abe-sender `
  --pk D:\share\pk.json --schema D:\share\schema.json
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli publish --data-dir D:\abe-sender `
  --file D:\docs\report.txt --condition 学院=计算机学院 --distribution-dir D:\share\dist

# 接收者列表与解密
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli list --distribution-dir D:\share\dist
.\.venv\Scripts\python.exe -m campus_file_verify.abe.cli decrypt --data-dir D:\abe-receiver `
  --package D:\share\dist\<包ID>.cfvabe --key-file D:\keys\A.cfvakey --password a-pass `
  --out D:\received\report.txt
```

命令行口令可省略，由终端隐藏输入询问；直接写在命令行中可能进入 shell 历史和进程列表，正式使用时请优先交互输入。密文包格式细节见 [docs/abe-envelope-format.md](docs/abe-envelope-format.md)。

## 数据、密钥与安全

本地数据默认位于 `campus-file-verify/data/`，已被 `.gitignore` 排除：

```text
data/
├─ app.db                                  # 原有登记/核对数据库
├─ keys/
│  ├─ signing-<key_id>.pem                 # 本地签名私钥
│  └─ signing-<key_id>.pub.pem             # 对应公钥副本
├─ abe/                                    # ABE 数据目录
│  ├─ abe.sqlite                           # AA 状态、签发元数据、审计、设置
│  ├─ pk.json                              # 公开公钥（可导出）
│  ├─ schema.json                          # 属性字典（可导出）
│  ├─ msk.enc                              # 口令保护的 AA 主私钥（仅在 AA 数据目录）
│  └─ keys/<key_id>.cfvakey                # 口令保护的接收者密钥文件
└─ distribution/                           # 默认分发目录（需创建或另选；只放 .cfvabe）
```

- `app.db` 包含 `key_records`、`registrations`、`verification_logs` 三张表及其约束、索引，与 ABE 状态库完全分离。
- 原数据库只保存业务元数据、登记摘要、签名、公钥和核对日志，**不保存文件正文、私钥或密码**。
- 原签名私钥不进入数据库和日志；程序用只读方式读取原始文件，不复制正文。私钥文件以受控文件名保存在单独的 `keys` 目录中；在 POSIX 系统上尝试设置 0600 权限，Windows 上依赖本机账户与数据目录 ACL。首版未做私钥口令加密或 Windows DPAPI 封装，这是后续安全加固项。
- 首次启动自动生成签名密钥。当前签名密钥的公钥标识显示在主窗口右上角；完整标识和公钥可在“登记详情”查看。
- 若原签名私钥文件丢失，下次启动会生成新密钥并把旧密钥标记为 `retired`；历史登记记录仍使用数据库中保存的旧公钥验证，不会因轮换而失效。
- 备份原系统：先退出程序，再整体复制 `data/app.db` 和 `data/keys/`。数据库里保存了历史公钥，恢复后仍可核对已有登记；要保留继续签名能力，需同时备份对应私钥文件。
- 签名算法为 RSA-PSS（MGF1 + SHA-256，盐长度 32 字节），签名对象是文件 SHA-256 摘要；文本编码和换行转换不会参与计算，因为文件按原始字节读取。

ABE 扩展的数据与信任边界：

- `abe/msk.enc` 和接收者 `.cfvakey` 都使用 scrypt（N=2^15、r=8、p=1）+ AES-256-GCM 口令保护；文件头的类型、参数指纹、属性字典版本、KDF 参数和 nonce 均作为 AAD 的一部分。文件内不保存明文密钥分量。
- `abe.sqlite` 只保存系统参数指纹、属性字典版本、接收者伪标识、属性摘要（SHA-256）、签发时间和状态，以及审计事件类别和包 ID；**不保存属性值、文件内容、密钥分量或口令**。
- 发送者模式的数据目录只包含 `pk.json`、`schema.json`、`abe.sqlite`（设置/审计）等公开或本地状态文件，**没有 `msk.enc`**，不能签发接收者密钥。
- 接收者密钥文件是自包含的：可在没有 AA 状态库、没有 `msk.enc`、也没有公开参数文件的其他数据目录中导入并解密；接收者只需要自己的密钥文件和分发目录，解密输出由接收者明确选择。
- 分发目录只保存 `.cfvabe` 密文包（以及用户自己的文件管理操作），不应放入 `msk.enc`、`.cfvakey`、口令或 ABE 数据目录中的其他文件。密文包公开头只包含文件显示名、受限属性名称和必要协议字段（[格式说明](docs/abe-envelope-format.md)）。
- 分发目录默认是 `data/distribution/`，程序不会自动创建；可在窗口“设置/帮助”页选择已有目录，或命令行中用 `--distribution-dir` 指定。
- ABE 备份通过 AA 窗口的“备份 ABE 数据…”或 `AbeAuthority.backup_to()` 完成，备份包含 `pk.json`、`schema.json`、`msk.enc`、`abe.sqlite` 和 `keys/`。恢复操作只允许在尚未初始化的 ABE 数据目录执行，且不会覆盖已有 AA 系统或公开参数模式。

## 数据库概要

| 表 | 关键字段 | 约束/用途 |
|---|---|---|
| `key_records` | `key_id`（主键）、`algorithm`、`public_key_pem`、`status`、`created_at` | 只有一条 `active` 公钥；旧公钥标记为 `retired`，保留供历史记录验签 |
| `registrations` | `id`、`file_name`、`file_path`、`registered_at`、`digest`、`signature`、`algorithm`、`key_id` | `key_id` 外键关联 `key_records`；摘要约束为 64 位小写十六进制；记录唯一编号 |
| `verification_logs` | `id`、`registration_id`、`verified_at`、`content_result`、`signature_result`、`error_reason`、`duration_ms` | `registration_id` 外键；结果字段使用 CHECK 约束；按核对时间倒序查询 |

所有 SQLite 连接均执行 `PRAGMA foreign_keys = ON`；登记和日志写入通过事务提交，异常时回滚。数据库版本记录在 `PRAGMA user_version`，当前为 1。

ABE 状态库 `data/abe/abe.sqlite` 与原 `app.db` 完全分离：

| 表 | 关键字段 | 用途 |
|---|---|---|
| `abe_systems` | `id`（固定为 1）、`params_id`、`schema_version`、`pk_file`、`msk_file`、`created_at` | AA 系统登记；`pk_file`/`msk_file` 是 ABE 数据目录内的相对文件名，不保存 msk 明文。仅公开参数模式没有该行。 |
| `issued_keys` | `key_id`、`recipient_id`、`params_id`、`schema_version`、`attributes_digest`、`issued_at`、`status` | 签发元数据；属性只保存摘要，不保存属性值；状态为 `issued`/`superseded`。 |
| `audit_events` | `occurred_at`、`event_type`、`package_id`、`result_category`、`error_category` | 初始化、签发、发布、列表、解密、备份恢复等本地审计；不含正文、属性值、密钥或口令。 |
| `settings` | `key`、`value` | 本地设置，例如用户选择的分发目录路径。 |

## 自动化测试与性能验证

运行：

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\benchmark_verification.py
.\.venv\Scripts\python.exe scripts\benchmark_abe.py --iterations 5 --memory-mib 100 --json docs\abe-performance-results.json
```

当前本机结果（2026-12-20）：

- `pytest`：**221 项通过**（0 失败、0 跳过）。原有功能 38 项（摘要和签名、数据库约束、FR-01 至 FR-07 正常/异常分支、日志失败保留结果、重启持久化、同名文件隔离、私钥/文件正文不落库、界面冒烟）；ABE 专项 181 项（`tests/abe` 175 项 + ABE 界面测试 6 项）；交付/复现回归 2 项。覆盖配对/HashToG1/序列化、MSP/图 4、条件适配、混合密文包、密钥文件、AA/存储/审计、服务集成、CLI、ABE 窗口后台完整流程、包导入导出、MCL 版本/加载和 requirements 编码。本机全量耗时约 37 秒。
- 干净环境验证：在全新 venv 中按 `requirements.lock` 安装后 `pip check` 通过，全量 221 项通过（约 34 秒）。详见 [测试报告](docs/abe-test-report.md)。
- 原登记/核对性能：约 10 MiB 文件连续核对 5 次，中位耗时 **0.0292 秒**，低于 SRS 的 3 秒目标。该数字是业务服务 `verify()` 的耗时，包含文件读取、SHA-256、验签和日志写入，不包含 Tk 窗口重绘。
- ABE 性能（5 次中位数）：Setup 0.000481 s、KeyGen 0.004593 s、Encrypt 0.002111 s、Decrypt 0.000901 s、A2BE Decrypt 0.000776 s；10 MiB 服务层发布/解密 0.087043/0.070898 s；100 MiB 流式文件 Python 堆峰值发布 20.046 MiB、解密 12.096 MiB。全部达到阶段 7 目标；原始样本见 [abe-performance-results.json](docs/abe-performance-results.json)，方法、机器和限制见 [测试报告](docs/abe-test-report.md)。
- 测量环境：Windows 11（10.0.26200）64 位、Python 3.12.3、Intel64 Family 6；测试机显示缩放为 200%。

测试在无图形环境会自动跳过 Tkinter 冒烟用例；Windows 11 本地环境会正常执行。

## 已知限制与后续计划

- 首版按 SRS 以登记时保存的路径读取文件。文件移动或改名后当前路径失效，系统只会记录“未执行”，不会自动寻找新副本。
- 仅有一个自动维护的本地签名密钥；尚无导入他人公钥、选择其他可信公钥或密钥口令保护的管理界面。模块层 `verify_digest(public_key, ...)` 和测试已经覆盖“换用另一把公钥验签失败”。
- 仅实现 RSA-PSS + SHA-256 签名；算法标识已存入数据库，为后续扩展其他算法预留。
- 原有核对功能仍为单机、单用户桌面程序，不包含登录、管理员、角色权限、教师/学生定向发布、上传/下载、统计图表等；这些来自早期草稿或项目计划的后续目标，待后续迭代设计后再加入。
- ABE 首版发送条件是**各属性维度“具体值/不限”的合取**，不支持同维度多值 OR、任意 AND/OR 布尔策略或否定条件。
- ABE 不提供动态撤销：AA 重签发后旧密钥仍可解密已有密文；不提供发送者签名/身份认证，分发目录写权限是来源控制手段；AA 是受信任角色，可以签发任意接收者密钥。
- 公开信息包括公开文件名、受限属性名称、包 ID、ABE/清单/文件分节长度和由填充桶决定的近似大小；属性值、文件内容、发送者、时间、摘要等不进入公开头。填充只能隐藏确切大小，不能隐藏近似大小。
- ABE 提供 IND-CPA 访问控制、密文匿名性和 AES-GCM 完整性，不宣称 CCA 安全、全策略隐藏或抗终端被控制；参数套件为 BN254，约 100-bit 安全等级。
- 只有一个公开参数和属性字典版本的生命周期流程；没有动态属性字典迁移或密钥撤销界面。独立发送者需要 AA 可信地分发公钥和属性字典，公钥文件本身不带 AA 证书/签名。
- ABE 窗口的加密、解密、签发和恢复操作是串行后台任务，关闭窗口会等待当前任务完成；首版没有取消按钮。不同角色隔离应依靠不同操作系统账户或设备，课程中不同 `--data-dir` 只能演示功能。
- 数据库迁移仅做了版本号保护，尚无跨版本自动迁移脚本。
- 原文件核对性能的业务层基准为 0.0292 秒；原始 SRS NFR-01 还要求在同一台目标电脑上连续 5 次记录从点击“核对文件”到结果可见的耗时（≤3 秒），需由项目负责人在最终环境完成界面测量；服务层基准不能直接替代该验收口径。

## 后续规划

- [ABE 安全文件分发功能实现计划](docs/abe-distribution-implementation-plan.md)：基于 FABESA 图 4 KP-ABE 的“发送者加密发布、多个接收者按属性条件解密领取”功能；**阶段 0–8 的自动化/文档工作已完成**。剩余人工项见 [阶段 7–8 用户待办](阶段7-8_用户待办事项.md)。
- ABE 决策记录：[ADR 索引](docs/adr/README.md)；依赖锁定：[requirements.lock](requirements.lock)；SRS 修改意见：[FABESA_需求修改说明.md](../FABESA_需求修改说明.md)；密文包格式：[docs/abe-envelope-format.md](docs/abe-envelope-format.md)。
- 可选后续增强（不纳入 v1）：发送者 RSA 签名、CP-ABE/更丰富策略、动态撤销、公钥证书、属性字典迁移界面、批量发布/包归档和自动性能基准。

## 项目结构

```text
campus-file-verify/
├─ app.py                              # python app.py 便捷入口
├─ requirements.txt
├─ requirements.lock                  # 精确依赖锁定（首行 UTF-8 coding 声明）
├─ THIRD_PARTY_NOTICES.md
├─ pytest.ini
├─ 阶段7-8_用户待办事项.md              # 项目负责人/非开发人员待办
├─ demo-data/                          # 演示数据（脚本生成；含演示密钥/数据库，默认不入 Git）
│  ├─ README.md
│  ├─ aa/ sender/ receiver/            # 三种角色数据目录
│  ├─ files/ public/ keys/ distribution/
├─ campus_file_verify/
│  ├─ __main__.py                      # 命令行入口、DPI 适配
│  ├─ bootstrap.py                     # 应用装配
│  ├─ config.py                        # 路径和环境变量
│  ├─ crypto.py                        # SHA-256、RSA-PSS、密钥编解码
│  ├─ database.py                      # SQLite 数据访问、表结构与约束
│  ├─ errors.py                        # 面向用户的业务异常
│  ├─ keys.py                          # 本地密钥维护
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
│  │  ├─ envelope.py                   # 密文包公开头、分节、原子写入
│  │  ├─ keyfiles.py                   # 公钥、msk、接收者密钥文件
│  │  ├─ store.py                      # abe.sqlite、审计与设置
│  │  ├─ authority.py                  # AA 初始化、签发、公开参数、备份恢复
│  │  ├─ service.py                    # 发布/列表/解密服务与审计
│  │  ├─ cli.py / __main__.py          # ABE 命令行入口
│  │  └─ errors.py
│  └─ ui/
│     ├─ theme.py                      # 配色与 ttk 样式
│     ├─ main_window.py                # 主窗口、ABE 入口按钮
│     ├─ abe_window.py                 # ABE 四页签窗口、后台线程
│     └─ dialogs.py                    # 登记详情、核对历史窗口
├─ scripts/
│  ├─ benchmark_verification.py        # 10 MiB 核对性能验证
│  ├─ benchmark_abe.py                 # ABE/服务层性能与内存基准
│  ├─ prepare_abe_demo.py              # 生成 demo-data
│  ├─ capture_abe_screenshots.py       # 生成 docs/screenshots（需 Pillow）
│  ├─ capture_rect.py                  # 窗口截图辅助（需 Pillow）
│  └─ build_abe_presentation.py        # 生成演示 PPT（需 python-pptx）
├─ tests/
│  ├─ test_crypto.py
│  ├─ test_database.py
│  ├─ test_services.py
│  ├─ test_ui_smoke.py                 # 原界面 + ABE 界面（含后台完整流程）
│  ├─ test_packaging.py                 # requirements 文件编码/交付回归
│  └─ abe/                             # ABE 单元/集成/CLI 测试（175 项）
└─ docs/
   ├─ ui-preview.png                    # 主窗口预览（当前版本，含 ABE 入口）
   ├─ screenshots/                      # ABE 六张界面截图
   ├─ abe-distribution-implementation-plan.md  # ABE 实现计划（阶段 0–8 已完成）
   ├─ abe-envelope-format.md            # 密文包/密钥文件格式说明
   ├─ abe-requirements-addendum.md      # 需求增补（FR-08–FR-19、NFR-04–NFR-08）
   ├─ abe-requirements-traceability.md  # 需求追踪矩阵
   ├─ abe-crypto-design.md              # 图 4/A2BE/混合加密设计
   ├─ abe-system-design.md              # 系统设计
   ├─ abe-threat-model.md               # 威胁模型
   ├─ abe-test-plan.md / abe-test-report.md / abe-defect-list.md
   ├─ abe-performance-results.json      # 性能原始样本
   ├─ abe-user-guide.md / abe-demo-script.md
   ├─ abe-acceptance-checklist.md       # 最终验收检查表
   ├─ abe-release-notes.md              # 版本说明/已知限制
   ├─ ABE_安全分发_演示.pptx             # 演示 PPT
   ├─ adr/                              # 已接受决策
   ├─ requirement.md                    # 早期草稿，仅作历史记录
   └─ preject-plan.md                   # 早期草稿，仅作历史记录
```

## 许可

见仓库根目录的 `LICENSE`。ABE 扩展引入的第三方组件及许可说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
