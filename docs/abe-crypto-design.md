# ABE 安全分发密码设计

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.1（2026-12-21 增补 v2 签名、AA 签名和密钥保管） |
| 日期 | 2026-12-20（基线）；2026-12-21（增补） |
| 适用代码 | `campus-file-verify` 0.3.0（2026-12-21 工作树；Git 提交/标签待项目负责人完成） |
| 主要依据 | FABESA（CCS 2024 / ePrint 2024/986）Fig. 4、§3.3、定理 1/3；[实现计划](abe-distribution-implementation-plan.md) §3；P0/P1-A 审查计划 |
| 对应实现 | `campus_file_verify/abe/kpabe.py`、`msp.py`、`pairing.py`、`adaptation.py`、`schema.py`、`hybrid.py`、`envelope.py`、`package_signature.py`、`public_params.py`、`aa_signing.py`、顶层 `crypto.py`/`vault.py`/`signing.py` |

> 本文记录的是**已实现的密码学组合与参数**；安全性证明属于论文，本文和项目测试不构成新的形式化证明。`IND-CPA`、密文匿名性、`partially hidden` 等术语均按论文限定使用。

## 1. 设计概览

系统采用：

1. **FABESA 图 4 KP-ABE** 作为 ABE 核心：密文绑定属性集合 `S`，密钥绑定访问策略 `A`。
2. **A2BE 适配**：每个属性拆为名称和值；发送者按维度选择“具体值/不限”；公开头只写受限属性名称；接收者使用“本人值 OR 通配值”策略。
3. **混合加密**：ABE 加密一个随机 `GT` 消息 `M`；由 `M` 经 HKDF-SHA256 派生清单密钥和文件密钥；清单和文件以 AES-256-GCM 保护。
4. **离线本地信任模型**：AA 持有 msk 和独立公开参数签名身份；发送者使用公开参数、本机 RSA 签名身份和本地可信联系人；接收者使用自己的口令保护密钥文件、本地可信发送者公钥和本机环境。0.3.0 新增可选 v2 发送者签名，旧 v1 包仍按未签名模式读取。

图 4 是 KP-ABE，**不是** CP-ABE。发送者不能自由编写任意 AND/OR 访问树，只能按属性字典选择“每维度一个值或不限”的合取；若需要任意布尔发送策略，应改用论文图 5 的 CP-ABE（见 [ADR-0001](adr/0001-fig4-kpabe-adaptation.md) 与实现计划 §3.7）。

## 2. 群、配对与编码

- 曲线/后端：BN254 Type-III 配对，`mclbn256==1.3.5`。生产代码通过 `pairing.py` 加载；启动时校验版本并把 Windows DLL 临时目录兼容方案封装在该模块内。
- 群：`G1`、`G2`、`GT`；`g1`、`g2` 为各自生成元；标量域阶 `ORDER` 与 mclbn256 一致（BN254 主阶）。
- 群元素严格序列化并由反序列化校验点合法、阶正确、规范编码；GT 不允许零元素。
- 属性 `Attribute(name, value)` 使用 NFC 规范化、长度前缀编码；哈希为带域分离的 HashToG1：
  - `H(attr)`、`H(0||attr)`、`H(1||attr)`；
  - 不同域/标签产生不同结果；属性值不直接进入公开字节流。
- 随机源：生产使用 `secrets`（`random_nonzero_scalar`/`random_gt`）；测试可注入确定性随机源，但生产路径不采用可预测随机数。

## 3. 图 4 算法（实现对照）

以下以 `g1`、`g2` 为生成元、`e` 为配对；实现变量名与公式的顺序以 `kpabe.py` 为准。

### 3.1 Setup

随机采样非零标量 `α, b1, b2 ∈ Z_p`：

```text
pk  = (g2^b1, g2^b2, e(g1, g2)^α)
msk = (α, b1, b2)
```

实现：`kpabe.setup()`。公钥文件只保存 `g2^b1`、`g2^b2`、`e(g1,g2)^α` 和参数指纹；msk 以 scrypt+AES-256-GCM 保护的 `msk.enc` 保存。

### 3.2 KeyGen

输入公钥 `pk`、主私钥 `msk` 和访问策略 `A=(M,π)`（由 `msp.py` 从单调布尔公式构造；本项目的业务策略由 `adaptation.py` 生成）。

随机采样 `r ≠ 0` 和 `v=(v1,... )`，令 `sharing=(α, v1, ...)`。对策略每一行 `i`：

```text
share_i = M_i · sharing^T
sk1     = g2^r
sk2,i   = g1^share_i · H(π(i))^(-r)
sk3,i   = H(0||π(i))^(r/b1)
sk4,i   = H(1||π(i))^(r/b2)
```

实现：`kpabe.keygen()`；策略行号、属性和上述分量保存在 `SecretKey` 中。接收者密钥文件不保存这些分量的明文。

### 3.3 Enc

输入公钥 `pk`、属性集合 `S` 和消息 `M∈GT`。随机采样 `s, s1, s2`：

```text
ct1,i = H(u_i)^s · H(0||u_i)^s1 · H(1||u_i)^s2
ct2   = g2^s
ct3   = (g2^b1)^s1
ct4   = (g2^b2)^s2
ct5   = e(g1, g2)^(α s) · M
```

实现：`kpabe.encrypt()`。密文对象内部保留 `S` 用于算法测试和构造；写入公开 `.cfvabe` 的 ABE 分节只包含 `ct1..ct5` 群元素，不包含属性名称或属性值（见 [格式说明](abe-envelope-format.md)）。

### 3.4 Dec

给定密文和密钥，若 `S` 满足密钥策略，则对选中的策略行集合求重建系数 `γ_i`，使 `Σ γ_i M_i = (1,0,...,0)`，然后：

```text
ct1* = Σ γ_i ct1,i
sk2* = Σ γ_i sk2,i
D1   = e(ct1*, sk1)
D2   = e(sk2*, ct2)
D3   = e(sk3*, ct3)
D4   = e(sk4*, ct4)
M    = ct5 · D3 · D4 / (D1 · D2)
```

核心实现：`kpabe._decrypt_row_components()`、`kpabe.decrypt()`、`kpabe.decrypt_with_selected_rows()`。策略不满足时抛出 `PolicyNotSatisfiedError`。

注意：ABE 本身不认证消息。篡改但仍为合法群元素的密文可能产生错误 GT，而不是在 ABE 层报错；由混合加密的 AES-GCM 清单/文件块统一检测。

### 3.5 MSP 与策略

- `msp.py` 把 AND/OR 单调布尔公式转换为 Lewko-Waters 矩阵和行属性；支持任意嵌套 AND/OR、n 元门，拒绝重复策略属性。
- 通过 Gaussian elimination 求给定行的重建系数；服务/适配层只选择满足条件的行集合。
- 业务策略不直接把“发送者任意公式”暴露给用户：`adaptation.py` 固定构造以下结构：

```text
A_recipient = AND_d (d=own_value_d OR d=ANY_d)
```

对没有本人值的维度，只保留 `ANY` 分支。

## 4. A2BE 适配与公开字段

### 4.1 发送条件到属性集合 S

属性字典 `AttributeSchema` 为每个维度定义允许值。发送条件对每个维度选择：

- 一个具体值 `v`：S 中使用 `Attribute(d, v)`，并把维度名 `d` 加入公开的 `required_attribute_names`；
- “不限”/`None`：S 中使用内部保留值 `Attribute(d, "__ANY__")`，不公开该维度名称。

公开头只有受限属性名称和必要协议字段；属性值不进入公开头（见格式说明和 [威胁模型](abe-threat-model.md)）。

### 4.2 A2BE 分支选择

接收者解密时：

1. 从公开头读取受限属性名称和属性字典版本，确认与接收者密钥的版本一致；
2. 对每个维度选择密钥策略分支：受限维度选择本人值（own）分支，非受限维度选择内部通配（ANY）分支；
3. 如果受限维度缺少本人分支（接收者在该维度没有签发属性），选择失败；
4. 将选中的策略行与序列化 ABE 分节的 `ct1` 位置对应，调用 `decrypt_with_selected_rows`；
5. 结果交给混合加密层验证。属性值不匹配与密文损坏在业务层统一为通用失败提示。

这一设计对应论文的 partially hidden structure：公开受限属性名称，隐藏属性值和未受限维度的具体属性；**不是**全策略隐藏。

### 4.3 公开/保密边界

公开：文件显示名、受限属性名称、包 ID、套件/公共参数指纹、属性字典版本、协议分节长度等（见格式说明）。

不公开：属性值、文件正文、文件准确大小（仅按填充桶给近似大小）、摘要、创建时间、发送者、接收者标识、密钥与口令。

## 5. 混合加密与格式组合

- ABE 加密随机非零 `M∈GT`。
- `file_key = HKDF-SHA256(Serialize_GT(M), salt=package_id, info="cfv-abe/v1/file")`
- `manifest_key = HKDF-SHA256(Serialize_GT(M), salt=package_id, info="cfv-abe/v1/manifest")`
- 清单为规范 JSON，使用 AES-256-GCM 加密；文件按 4 MiB 分块，每块独立 AES-GCM；清单和分块 AAD 绑定公开头摘要、块索引和总块数。
- 文件使用长度为 4 MiB 的分块和 64 KiB～64 MiB 的填充桶；100 MiB 文件填充至 128 MiB，但处理保持流式。
- nonce 由包 ID、用途和索引确定性派生；不同包使用不同随机 `M`，不使用同一密钥/nonce 组合。

完整字段、AAD/KDF 公式、密钥文件编码见 [abe-envelope-format.md](abe-envelope-format.md)。

## 6. 安全性质与假设

### 6.1 可依据论文声明的性质

- 图 4 KP-ABE 在论文标准假设下提供 IND-CPA 与密文匿名性（论文定理 1 和 3）；
- partially hidden 结构使属性值不在公开密文中出现；A2BE 适配的公开维度名称可被推断；
- 本文不重新证明这些定理。

### 6.2 本项目的组合性质

- 混合加密使用随机 GT 消息和 AES-256-GCM，因此文件/清单的完整性、错误密钥和篡改由 AEAD 保障；
- 0.3.0 的 v2 发送者签名使用 RSA-PSS（MGF1+SHA-256，salt 32 字节），签名对象绑定公开头摘要、ABE 密文摘要、schema 内容摘要、包 ID、公开显示名、文件清单及签名者公钥；签名放在 AES-GCM 加密清单内；
- 解密先验证 ABE、清单认证和 v2 签名/本地信任状态，再验证全部分块与原文件摘要，最终在 staging 完成后 no-clobber 发布；失败不产生最终明文；
- 公开头摘要绑定清单/块，任何公开字段修改导致认证失败；版本不匹配不降级；
- 业务层统一错误提示，避免把“属性值不匹配”作为公共判定预言机信息直接暴露；审计只记录事件类别/包 ID/结果类别，不把普通哈希备份清单说成认证；

### 6.3 不声明/不提供的性质

- 旧 v1 包不提供发送者认证；v2 提供发送者 RSA 签名与本地可信联系人验证，但不提供可信时间戳、证书链/PKI 或发送者身份的现实世界证明；也不把这种应用层签名称为完整协议组合的 IND-CCA 证明；
- 不提供 ABE 层 CCA 安全；未对 ABE 密文本身添加所选消息安全证明；
- 不提供动态撤销、属性到期或密钥轮换协议；重签发不使旧密钥失效（见 [ADR-0004](adr/0004-no-revocation-or-sender-signature.md)、[ADR-0005](adr/0005-v2-sender-signature-and-trusted-contacts.md)）；发送者公钥在本地的撤销状态不自动传播给其他接收者；
- 不提供完整策略隐藏、任意布尔发送策略或跨维度 OR；
- 不提供在线账号、服务端、云存储或跨设备同步；
- 不抵抗被攻破的终端、操作系统管理员、侧信道、恶意依赖或被窃取的口令；
- 不宣称多用户操作系统隔离；不同 `--data-dir` 只适合课程演示。

### 6.4 安全等级与参数

- BN254 约 100-bit 安全等级，与论文实验环境一致；不满足 128-bit 要求时应更换曲线/后端并重新评估（见 [ADR-0002](adr/0002-pairing-backend-mclbn256.md)）；
- `mclbn256` 版本固定为 1.3.5，启动时检查版本；密码原语不使用自研算法实现，群运算和配对由 MCL 提供，AES-GCM/HKDF/scrypt/RSA-PSS/SHA-256 由 `cryptography` 提供；
- 协议组合（图 4、MSP、A2BE 适配、混合封装）为本项目按论文实现，需结合测试报告中的实现对照和安全边界理解。

## 7. 与论文图 4 的对应表

| 论文/计划内容 | 实现位置 | 说明 |
|---|---|---|
| Setup(1^λ) | `pairing.py`、`kpabe.setup` | `g2^b1, g2^b2, e(g1,g2)^α`；msk 仅本地加密保存 |
| KeyGen(pk,msk,A) | `msp.py`、`kpabe.keygen` | MSP 构造 + 每策略行 sk2/sk3/sk4；`sk1=g2^r` |
| Enc(pk,S,M) | `kpabe.encrypt` | ct1..ct5；属性列表不进入公开 `.cfvabe` 分节 |
| Dec(ct,sk) | `kpabe._decrypt_row_components`/`decrypt` | 重建系数 + D1..D4 配对比值 |
| partially hidden | `schema.py`、`adaptation.py` | 名称公开（仅受限名称）、值隐藏；不隐藏受限维度 |
| A2BE / ANY | `adaptation.py` | 接收者 own OR ANY；发送者具体值或不限 |
| 混合封装 | `hybrid.py`、`envelope.py` | HKDF-SHA256、AES-256-GCM、公开头摘要 AAD |

## 8. 已知密码学/工程限制

- 具体形式化证明与安全参数分析引用 FABESA 论文；本项目测试验证正确性、负例、公开面、篡改失败和性能，不构成密码学证明。
- 公开头的受限属性名称和分节长度产生少量元数据；文件大小只隐藏到填充桶，残余近似大小和包长度仍可观察。
- 接收者密钥与 msk 依赖本机 scrypt 口令保护 + 操作系统权限；发送者签名私钥依赖 PKCS#8 加密 + Windows DPAPI OS 保管库；两者均没有硬件密钥库/HSM。DPAPI 按 Windows 用户/机器工作，不是一个由应用掌控口令的跨平台密钥库。
- 无动态撤销：需要成员移除时，首版只能重新分发新条件、重签发新密钥，不能保证旧密钥失效。
- 图 4 适配的“发送者条件”是合取，语义弱于 CP-ABE；任何声称支持任意访问树的行为都不属于本实现。

## 9. 0.3.0 密码学增量

### 9.1 v2 发送者签名

- **算法与身份**：复用 RSA-PSS（MGF1+SHA-256，salt 32 字节）和既有公钥指纹；签名身份就是“当前本地登记/发送者 RSA 密钥”。发布时 `AbeService` 通过本地密钥管理者取得签名身份；若私钥不可用则拒绝签名，不退回未签名发布（低层/CLI 不提供 signer 时仍显式生成 v1）。
- **签名对象**：由 `package_signature.signature_payload` 规范 JSON 编码，字段包括 `signature_domain="cfv-abe/v2/package-signature"`、算法、版本、suite、params_id、schema 版本与内容摘要、package_id、公开头摘要、ABE 密文摘要（SHA-256）、公开文件清单字段、`signer_key_id` 和 `signer_public_key_pem`。签名值本身不在签名对象内；清单的 `signature.value` 采用 Base64。公开头摘要已绑定公开显示名、分块长度和签名长度。
- **构造顺序**：先以等长占位签名构造 v2 清单并计算加密清单长度 → 生成公开头并计算头摘要/ABE 密文摘要 → 对规范对象签名并替换占位值 → AES-GCM 加密清单。这避免“清单长度包含签名值、但签名又覆盖清单长度”的循环。
- **验证**：接收者先按公开头版本选择 v1/v2，v2 必须验证清单版本和嵌入签名（先验证签名者公钥指纹与 key_id 一致），随后检查本地 `trusted_signers(role='sender')` 状态。未知/撤销/过期严格模式分别处理；错误不会降级成 v1。签名者公钥随包携带只用于显示/定位，不自动信任。
- **限制**：签名不证明签名时间、现实世界身份或私钥未泄露；本地撤销只影响本机后续验证，不会通知其他接收者；不引入 X.509/PKI、透明日志或可信时间戳。

### 9.2 AA 已签名公开参数

- AA 签名身份是独立 RSA 密钥（`aa-signing.*`），与 ABE `msk`/接收者密钥无数学关系。`public-parameters.json` 的签名对象使用 `signature_domain="cfv-abe/public-parameters/v1"`，包含系统 ID、suite、params_id、schema 版本与内容摘要、公钥内容摘要、创建时间、AA 签名者 key_id/公钥和公钥/字典内容；使用相同的 RSA-PSS/SHA-256 组合。
- 发送者必须先以本地可信 AA 公钥验证清单；清单自带公钥只用于校验签名者字段，不作为信任根。`AbePublicContext.trust_state` 区分 `aa_system`、`aa_signed`、`legacy_unsigned`。
- 清单是内容认证与来源绑定，不证明 AA 的现实世界身份，也不替代证书/PKI。AA 受信任地签发接收者密钥这一系统级假设仍然存在。

### 9.3 密钥保护与存储事实

- 本地签名私钥使用 `cryptography` 的 PKCS#8 加密；保管口令是每密钥独立的 32 字节随机 secret，由 Windows DPAPI `CryptProtectData` 封装。DPAPI 是操作系统提供的当前用户密钥保管，不是应用自创 KDF/口令协议；非 Windows 开发回退不构成生产边界。
- `abe.sqlite` 可信公钥/历史/审计、`app.db` 登记签名等只保存公钥、公开元数据和哈希；属性摘要仍是无密钥 SHA-256，不能代替对 AA 数据库泄露的匿名性保护。备份文件清单是完整性校验，不是认证签名。
- 这些变化不修改图 4 KP-ABE、A2BE、HKDF/AES-GCM 的密码参数和 v1 接收者密钥/密文语义；没有引入新依赖。

---

**文档结束。** 版本/日期与代码状态见首页；测试结果与逐项证据见 [abe-test-report.md](abe-test-report.md) 和 [实施报告](abe-p0-p1a-implementation-report.md)。
