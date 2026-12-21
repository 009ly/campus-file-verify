# ABE 密文包与密钥文件格式说明

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.1（2026-12-21 增补 v2 签名清单、公开显示名和 AA/密钥文件） |
| 日期 | 2026-12-17（基线）；2026-12-21（0.3.0 增补） |
| 适用代码 | `campus_file_verify/abe/hybrid.py`、`envelope.py`、`package_signature.py`、`keyfiles.py`、`public_params.py`、`service.py` |
| 适用密文包版本 | format version 1/2、ABE ciphertext version 1、manifest version 1/2 |
| 适用套件 | `fabesa-fig4-kpabe-mcl-bn254-v1` |
| 相关文件 | [实现计划](abe-distribution-implementation-plan.md) §4.4–§4.6、§6.2；[ADR-0005](adr/0005-v2-sender-signature-and-trusted-contacts.md)；[README](../README.md) |

> 本文描述的是**当前实现的字节级格式**，不是未来兼容承诺；任何字段、版本或算法变更都应升级版本号并同步修改测试和本说明。

## 1. 顶层布局

`.cfvabe` 密文包是以下字节的串联，整数均为**大端序**：

```text
CFVABE (6 bytes ASCII)
|| u32 header_length
|| header_json (UTF-8 canonical JSON, header_length bytes)
|| abe_ciphertext (header.sections.abe_ciphertext.length bytes)
|| encrypted_manifest (header.sections.encrypted_manifest.length bytes)
|| file_chunks (header.sections.file_chunks.length bytes)
```

- 文件总长度必须严格等于 `6 + 4 + header_length + 三个分节长度之和`；多余或缺失字节均被拒绝。
- 公开头长度范围为 1 至 65,536 字节（`MAX_HEADER_BYTES = 64 * 1024`）。
- 分节顺序固定为 `abe_ciphertext`、`encrypted_manifest`、`file_chunks`；头中 `offset` 从分节区起点开始计数，且必须首尾相接。ABE 密文分节必须从 offset 0 开始。
- 规范 JSON 使用 UTF-8、键排序、无空格分隔符，不转义中文（`ensure_ascii=False`）。解析时要求重新编码后与原始字节完全一致，否则视为非规范编码。
- 密文包文件名由发布者生成为 `<package_id>.cfvabe`；扫描器只识别 `.cfvabe` 后缀，临时文件和非该后缀文件被忽略。

## 2. 公开头

### 2.1 字段白名单

公开头是固定字段集合；缺少字段、增加未知字段、类型错误或非规范编码都会失败。

| 字段 | 类型/取值 | 说明 |
|---|---|---|
| `format` | 字符串 `cfv-abe-envelope` | 格式标识 |
| `version` | 整数 `1` 或 `2` | 密文包格式版本：1=旧版未签名清单；2=发送者签名清单（签名仍在加密清单内） |
| `suite` | 字符串 `fabesa-fig4-kpabe-mcl-bn254-v1` | ABE 套件标识 |
| `params_id` | 64 位小写十六进制字符串 | 公钥参数指纹（见 §6） |
| `schema_version` | 正整数 | 属性字典版本 |
| `package_id` | 32 位小写十六进制字符串 | 16 字节随机包 ID |
| `file_name` | 字符串 | 公开显示文件名；禁止路径分隔符、控制字符、`.`/`..`，最长 255 字符，NFC 规范化。v1 与加密清单文件名一致；v2 可由发送者自定义公开显示名，此时原文件名仅保存在加密清单中 |
| `required_attribute_names` | 字符串数组 | 受发送条件限制的属性维度名称；无重复、无空字符串；当前按属性字典顺序产生 |
| `sections` | 对象 | 必须且只能包含下面三个键，每个值是 `{offset, length}` |

`sections` 三个键约定：

```json
{
  "abe_ciphertext": {"offset": 0, "length": 0},
  "encrypted_manifest": {"offset": 0, "length": 0},
  "file_chunks": {"offset": 0, "length": 0}
}
```

其中 `length` 必须为正整数，`offset` 非负；实现会校验分节连续性和文件总长度。上面数值仅用于说明结构，不是合法示例包。

公开头本身不加密，因此不能写入属性值、文件正文、摘要、创建时间、文件大小或发送者等字段。公开头中所有字节（包括字段名和值）共同决定后续 AEAD 的 AAD：

```text
header_digest = SHA-256(header_json_bytes)   # 32 bytes
```

### 2.2 公开信息边界

公开可见：文件显示名、受限属性名称、包 ID、套件/版本、公钥指纹、属性字典版本、分节长度。分节长度会暴露 ABE 属性分量数量、密文总量和按填充桶取整后的文件近似大小；这是本格式的残余元数据，按实现计划 §2.3 声明。v2 的公开头版本表明“这是一个带签名格式的包”，但签名者身份、签名值、签名者公钥、原文件名（填写自定义显示名时）和签名覆盖的摘要都在加密清单内。

不进入公开头：属性值、原文件大小、原文件 SHA-256、原文件分块数、创建时间、发送者身份、签名值、签名者公钥、备注和任何明文密钥。未填写自定义显示名时，公开头 `file_name` 就是原显示名。

## 3. ABE 密文分节

### 3.1 字节结构

```text
u8  version = 1
u32 attribute_count (N, 1..2048)
repeat N times:
    u16 element_length
    element_bytes (G1，32 bytes)
u16 length_prefix + G2 (64 bytes)        # ct2
u16 length_prefix + G2 (64 bytes)        # ct3
u16 length_prefix + G2 (64 bytes)        # ct4
u16 length_prefix + GT (384 bytes)       # ct5
```

- 群元素采用 `mclbn256` 的规范序列化（G1 = 32 字节、G2 = 64 字节、GT = 384 字节）；反序列化后检查曲线点、主阶子群、规范重编码和 GT 非零。
- 每个元素前都有 2 字节长度；长度必须等于该元素固定编码长度，末尾不得有多余字节。
- `N` 等于发送时属性集合 S 的分量数量；当前适配层中每个属性维度对应一个分量，使用内部通配值 `ANY` 表示“不限”维度。
- **该分节不序列化属性名称或属性值。** 接收者依据公开头的 `required_attribute_names`、属性字典版本和自己的接收者密钥选择解密分支；`N` 必须与密钥策略的维度数一致。属性值不匹配不会在 ABE 层给出具体“缺少哪个属性值”的错误，而会由后续 AEAD 统一检测。
- 该分节没有额外的明文填充；其长度由 `N` 决定。

### 3.2 属性语义（与密码核心的关系）

- 发送条件为每个属性维度选一个具体值或“不限”。受限维度在 S 中使用具体值，公开头只写该维度名称；不限维度在 S 中使用内部保留值 `ANY`，不出现在公开名称数组。
- 接收者密钥策略为 `AND_d (d=own_value OR d=ANY_d)`；缺少本人值的维度只保留 ANY 分支。
- 公开头不出现任何属性值；接收者只知道受限维度的名称，用自己的属性分支尝试解密。接收者策略无法匹配时，以及密文被篡改时，最终都表现为统一的解密失败。
- 该说明只描述格式；图 4 的群运算、属性哈希和安全性假设见实现计划 §3。

## 4. 加密清单分节

### 4.1 清单明文

清单明文是规范 JSON（UTF-8）后使用 AES-256-GCM 加密的结果；`encrypted_manifest` 分节就是“密文 + 16 字节 GCM 标签”，长度由公开头给出，**没有额外长度前缀**。

清单字段按 `version` 固定；公开头版本与清单版本必须配对（1↔1，2↔2），未知/错配版本拒绝。缺少、增加未知字段或字段类型错误均拒绝。

v1 清单字段（version=1）：

| 字段 | 说明 |
|---|---|
| `format` | `cfv-abe-manifest` |
| `version` | `1` |
| `file_name` | 通过公开文件名校验的原文件名（必须等于公开头 `file_name`） |
| `original_size` | 原文件字节数（≥0） |
| `sha256` | 原文件 SHA-256，64 位小写十六进制 |
| `chunk_size` | 固定 4 MiB（4,194,304 字节） |
| `chunk_count` | 填充后文件的分块数量（≥1） |
| `padded_size` | 填充后大小，必须 ≥ `original_size`，按 §5 的桶计算 |
| `padding` | 固定字符串 `zeros` |
| `created_at` | 清单创建时间字符串 |

v2 清单继承上述基础字段，但 `version=2`，并增加：

| 字段 | 说明 |
|---|---|
| `schema_sha256` | 64 位小写十六进制，发送者所用属性字典规范 JSON 的 SHA-256；由 AA 签名公开参数清单可进一步验证来源 |
| `signature` | 发送者签名对象，字段和规范对象见 §4.1.1、§4.2.1 |

v2 的 `file_name` 是**原文件名**；公开头 `file_name` 是公开显示名（未自定义时两者相同）。v2 不要求两者相同；签名同时覆盖公开头摘要（含显示名）和清单字段（含原文件名），因此不能互相替换或篡改。v2 清单仍受 AES-256-GCM 保护，签名者公钥、签名值、原文件名等都不在公开头。清单明文最大 1 MiB；解密后超过限制或 JSON 字段不合法均拒绝。

### 4.1.1 v2 签名对象

| 字段 | 说明 |
|---|---|
| `algorithm` | 固定字符串 `RSA-PSS-SHA256` |
| `key_id` | 64 位小写十六进制，发送者 RSA 公钥 SubjectPublicKeyInfo DER 的 SHA-256 指纹 |
| `public_key_pem` | 发送者 RSA 公钥 PEM（与 key_id 匹配；不自动作为本地信任锚） |
| `value` | RSA-PSS 签名值，Base64 文本；长度为该公钥模数字节数的 Base64 |

签名对象所在清单字段不做“签名自证”：验证者必须先用本地可信联系人中对应 `key_id` 的公钥验证签名，或用人工确认产生的“未曾信任”状态继续（见系统设计 §11、ADR-0005）。

### 4.2 加密参数

清单使用 AES-256-GCM（96-bit nonce、128-bit 标签）。密钥、nonce 和 AAD 见 §6。

### 4.2.1 v2 签名对象规范 JSON

签名对象不是清单字段原文，而是以下字段按规范 JSON（UTF-8、键排序、无空格）编码后的字节摘要。`signature_algorithm`/`SIGNATURE_DOMAIN` 作为域分离，防止与登记签名或其他对象混用。

```json
{
  "abe_ciphertext_sha256": "<64 位小写 hex>",
  "chunk_count": 128,
  "chunk_size": 4194304,
  "created_at": "<字符串>",
  "file_name": "<原文件名>",
  "format": "cfv-abe-manifest",
  "header_sha256": "<64 位小写 hex>",
  "header_version": 2,
  "manifest_version": 2,
  "original_size": 123,
  "padded_size": 67108864,
  "package_id": "<32 位小写 hex>",
  "padding": "zeros",
  "params_id": "<64 位小写 hex>",
  "required_attribute_names": ["<名称>"],
  "schema_sha256": "<64 位小写 hex>",
  "schema_version": 1,
  "sha256": "<原文件 64 位小写 hex>",
  "signature_algorithm": "RSA-PSS-SHA256",
  "signature_domain": "cfv-abe/v2/package-signature",
  "signer_key_id": "<64 位小写 hex>",
  "signer_public_key_pem": "<PEM 文本>",
  "suite": "fabesa-fig4-kpabe-mcl-bn254-v1"
}
```

- `header_sha256` 是公开头规范 JSON 字节的 SHA-256（§2.1）；`abe_ciphertext_sha256` 是 ABE 密文分节字节的 SHA-256。
- RSA-PSS 使用 MGF1+SHA-256、盐长度 32 字节；签名的输入采用 `Prehashed(SHA-256)`，等价于先对上述规范 JSON 求 SHA-256 再签名。输出签名值 Base64 存入清单 `signature.value`。
- 发布时先用与真实 RSA 签名等长的占位 `value` 构造清单以确定加密清单长度，再计算公开头摘要/ABE 摘要并对最终对象签名；最终 `value` 长度必须与占位一致。清单内签名值不在签名对象中。
- v2 的公开头版本、清单版本、算法、签名者 key_id/公钥全部参与签名；v1 不包含此对象，v1/v2 不能互换或降级。

## 5. 文件分块分节

- 文件密文由 `chunk_count` 个独立的 AES-256-GCM 密文顺序串联构成；每个密文长度为对应明文块长度加 16 字节标签，**没有逐块长度前缀**。
- 每块明文长度按清单计算：除最后一块外均为 4 MiB，最后一块为 `padded_size - index * 4 MiB`；零字节原文件仍有一个 64 KiB 的零填充块。
- 原文件先按 4 MiB 分块读取，超出 `original_size` 的部分补 `0x00`，即清单中的 `padding = "zeros"`。填充只隐藏确切长度。
- `padded_size` 由以下桶选择：对不超过 64 MiB 的文件，取不小于 `original_size` 的最小桶 `{64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB}` 之一；超过 64 MiB 时，按 64 MiB 向上取整。因此 `file_chunks` 分节长度为 `padded_size + chunk_count * 16`。
- 每块 AAD 绑定公开头摘要、块索引和总块数（§6），因此改块、换序、删除/重复块、截断或跨包拼接都会失败。

## 6. 密码学参数与域分离

### 6.1 混合加密密钥派生

ABE 加密一个随机、非零的 GT 消息 `M`。设 `package_id_bytes` 为 16 字节包 ID：

```text
ikm = Serialize_GT(M)                         # 当前编码为 384 字节
file_key     = HKDF-SHA256(ikm, salt=package_id_bytes,
                           info=b"cfv-abe/v1/file",     length=32)
manifest_key = HKDF-SHA256(ikm, salt=package_id_bytes,
                           info=b"cfv-abe/v1/manifest", length=32)
```

- 两个密钥的 HKDF info 不同，文件和清单密钥互不替代。
- `M` 每次加密随机产生；同一文件多次发布得到不同密文。
- `package_id` 是公开值（文件名的来源），作为 HKDF salt 不保密。

### 6.2 GCM nonce

nonce 不由随机数每次生成，而是按包 ID、用途和块索引确定性派生，输出 96 bit：

```text
nonce(package_id, purpose, index) =
    SHA-256(b"cfv-abe/v1/nonce" || 0x00 || purpose || 0x00
            || package_id_bytes || u64_be(index))[0:12]
```

- 清单：`purpose = b"manifest"`，`index = 0`。
- 文件块：`purpose = b"file"`，`index = 0..chunk_count-1`。
- 由于 `file_key`/`manifest_key` 由随机 `M` 和包 ID 派生，不同包不会复用同一组密钥/nonce；实现禁止同一 `M` 用于不同内容。

### 6.3 AAD

```text
manifest_aad = b"cfv-abe/v1/manifest" || header_digest

file_chunk_aad(index, total) =
    b"cfv-abe/v1/file" || header_digest
    || u64_be(index) || u64_be(total)
```

AES-GCM 密钥为 256 bit，nonce 为 96 bit，标签为 128 bit；清单和文件块各自独立认证。公开头中的任何变化都会改变 `header_digest`，导致清单和文件块认证失败。

## 7. 公开参数指纹与写入行为

- `params_id = SHA-256` 对套件标识和公钥 `g2_b1`、`g2_b2`、`e(g1,g2)^alpha` 的域分离规范编码计算；具体构造在 `kpabe.public_key_fingerprint()` 与 `pairing.py` 中。
- 公开头、清单和文件块共同绑定 `params_id`；接收者密钥文件也携带 `params_id`，参数不一致会在解密前被拒绝。
- 发布器先写同目录下的临时文件，写完公开头、两个分节和全部分块后进行 `flush`、`fsync`，再经 `fileops` 的原子 no-clobber 提交；目标已存在时失败而不覆盖，不能保证 no-clobber 的文件系统直接拒绝发布。任何异常都会清理本次临时文件，不会留下有效的半成品 `.cfvabe`。
- 扫描公开列表时只读公开头、不执行解密；损坏或非 `.cfvabe` 文件被跳过。列表中的“结构可解析/带签名”不等于已解密认证，发送者身份与签名状态在领取时验证。

## 8. 密钥文件格式

### 8.1 公开公钥 `pk.json`

公开密钥文件是规范 JSON，不包含任何私钥分量：

| 字段 | 说明 |
|---|---|
| `format` | `cfv-abe-public-key` |
| `version` | `1` |
| `suite` | 套件标识 |
| `params_id` | 64 位十六进制参数指纹 |
| `g2_b1`, `g2_b2` | G2 点，十六进制规范编码（各 64 字节） |
| `egg_alpha` | GT 元素，十六进制规范编码（384 字节） |

`pk.json` 可公开导出和导入发送者数据目录。它本身不包含 AA 签名或证书；0.3.0 的新流程可在 `public-parameters.json` 中嵌入同一公钥/字典内容并由 AA 独立签名密钥签名（§10），未使用签名清单时公开上下文标记为 `legacy_unsigned`。

### 8.2 受保护密钥文件（`msk.enc`、`.cfvakey`）

受保护文件是外层 JSON 文档，文件头包含：

| 字段 | 说明 |
|---|---|
| `format` | `cfv-abe-protected-secret` |
| `version` | `1` |
| `kind` | `msk` 或 `recipient-key` |
| `params_id` | 64 位十六进制参数指纹 |
| `schema_version` | 属性字典版本，或 msk 的 `null` |
| `kdf` | `{name: "scrypt", n: 32768, r: 8, p: 1, salt: <16 字节 hex>, length: 32}` |
| `nonce` | 12 字节 hex |
| `ciphertext` | 载荷密文的 base64 |

- 口令通过 scrypt（N=2^15、r=8、p=1，salt 16 字节）派生 32 字节密钥；使用 AES-256-GCM 加密载荷，密文末尾带 16 字节标签。
- AAD 是外层头除 `ciphertext` 外的规范 JSON（`format`、`version`、`kind`、`params_id`、`schema_version`、`kdf`、`nonce`）；任何头字段篡改都会导致认证失败。
- 错误口令、类型错误和文件篡改统一拒绝；口令错误不会泄露密钥内容。

载荷为规范 JSON：

- **msk payload**：`format = "cfv-abe-master-secret-key"`、`version = 1`、`alpha`、`b1`、`b2`（32 字节标量的十六进制编码）。
- **recipient payload**：`format = "cfv-abe-recipient-key"`、`version = 1`、`key_id`、`recipient_id`、`own_attributes`、`recipient_policy`、`secret_key`。接收者密钥文件包含自己的属性值和身份策略，因此必须作为私密文件保管，绝不能放入分发目录；文件头不保存属性值明文（属性值在加密载荷内）。
- msk 文件放在 AA 数据目录；接收者文件由 AA 签发后交给接收者。发送者模式的数据目录只需要 `pk.json` 和 `schema.json`，没有 msk 文件。

## 9. 兼容性与拒绝规则

- 未知的 `format`、`version`、`suite`、套件不匹配、`params_id`/`schema_version` 不一致均拒绝；不会忽略未知字段。
- `version` 只允许 1/2；v1 公开头只能配 v1 清单，v2 公开头只能配 v2 清单；未知版本、清单/头错配和算法降级拒绝。旧 v1 包仍按原规则读取，没有为 v2 重写 v1 字段。
- 公开头非规范 JSON、长度超限、分节越界/不连续、ABE 群元素非法、清单认证失败、v2 签名无效、文件块认证失败、块数/块大小不一致、摘要不一致均失败；v1 公开头/清单文件名必须一致。
- 解密输出采用两遍处理：先校验 ABE 解密、清单认证、v2 发送者签名及本地信任状态、所有文件块和原文件 SHA-256；全部通过后才在输出同目录 staging 写入，再 no-clobber 发布。失败不会留下最终明文，且不覆盖已有输出。
- 加密清单中的签名者公钥不自动成为本地信任根；接收者需提前通过 `trusted_signers(role='sender')` 登记。旧 v1 包标记未签名，严格模式可拒绝。v2 签名不提供可信时间戳或现实身份证明。
- 本版没有自动格式降级；不能为了读取 v2 包而回退成 v1 解析。低层/CLI 仍可显式生成 v1 未签名包（无 signer），但 UI 与列表会显示未认证。

## 10. AA 签名公开参数与签名密钥文件

### 10.1 `public-parameters.json`

AA 用独立 RSA 签名身份对公开参数清单签名；该文件不改变 `pk.json`/`schema.json` 的旧格式，也不改变 v1/v2 密文包解析字段。清单字段和签名对象见 [需求增补](abe-requirements-addendum.md) §8/系统设计 §11，核心字段为：

- `format = cfv-abe-public-parameters`、`version = 1`、`signature_domain = cfv-abe/public-parameters/v1`、`signature_algorithm = RSA-PSS-SHA256`；
- `system_id`（32 位小写十六进制）、`suite`、`params_id`、`schema_version`、`schema_sha256`、`public_key_sha256`；
- `created_at`、`signer_key_id`、`signer_public_key_pem`、`signature`（Base64）；
- `public_key`（同 `pk.json` 字段）和 `schema`（同 `schema.json` 字段）。

解析时先按规范 JSON 检查字段集合、摘要/指纹一致性，再用本地预置的 AA 验签公钥验证签名，最后才写入 `pk.json`、`schema.json` 和清单。导入失败不改变现有文件（见系统设计 §11 的成组事务/恢复）。清单本身不是证书，不能证明 AA 的现实世界身份。

### 10.2 签名身份文件

- `aa-signing.pem`：AA 公开参数签名私钥，PKCS#8 加密 PEM；
- `aa-signing.pub.pem`：对应 RSA 公钥；
- `aa-signing.vault.json`：Windows DPAPI 封装的随机保管密钥，绑定当前 Windows 用户/机器；
- 顶层 `keys/signing-<id>.pem` 同样为 PKCS#8 加密签名私钥，`signing-<id>.vault.json` 为 DPAPI 保管库。私钥缺失/保护库不可用不会自动生成新密钥；旧版明文 PEM 需先显式迁移。具体状态、备份和迁移规则见 [ADR-0006](adr/0006-os-vault-signing-key-protection.md)。

以上密钥文件都不是 KP-ABE 密文的一部分，不进入分发目录公开面；不得把 `.pem`、`.vault.json` 或 `.cfvakey` 放到共享分发目录。

---

**文档结束。** 本文对应阶段 4 实现、阶段 7–8 格式/安全回归及 0.3.0 的 v2 签名/AA 签名扩展（[测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)、[实施报告](abe-p0-p1a-implementation-report.md)）；若后续修改格式，应同步更新本文、格式版本/套件和测试。
