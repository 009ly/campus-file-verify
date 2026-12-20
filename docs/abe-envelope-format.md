# ABE 密文包与密钥文件格式说明

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0 |
| 日期 | 2026-12-17 |
| 适用代码 | `campus_file_verify/abe/hybrid.py`、`envelope.py`、`keyfiles.py`、`service.py` |
| 适用密文包版本 | format version 1、ABE ciphertext version 1、manifest version 1 |
| 适用套件 | `fabesa-fig4-kpabe-mcl-bn254-v1` |
| 相关文件 | [实现计划](abe-distribution-implementation-plan.md) §4.4–§4.6、§6.2；[README](../README.md) |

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
| `version` | 整数 `1` | 密文包格式版本 |
| `suite` | 字符串 `fabesa-fig4-kpabe-mcl-bn254-v1` | ABE 套件标识 |
| `params_id` | 64 位小写十六进制字符串 | 公钥参数指纹（见 §6） |
| `schema_version` | 正整数 | 属性字典版本 |
| `package_id` | 32 位小写十六进制字符串 | 16 字节随机包 ID |
| `file_name` | 字符串 | 公开显示文件名；禁止路径分隔符、控制字符、`.`/`..`，最长 255 字符，NFC 规范化 |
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

公开可见：文件显示名、受限属性名称、包 ID、套件/版本、公钥指纹、属性字典版本、分节长度。分节长度会暴露 ABE 属性分量数量、密文总量和按填充桶取整后的文件近似大小；这是本格式的残余元数据，按实现计划 §2.3 声明。

不进入公开头：属性值、原文件大小、原文件 SHA-256、原文件分块数、创建时间、发送者身份、备注和任何明文密钥。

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

清单明文字段固定如下，缺少或未知字段均被拒绝：

| 字段 | 说明 |
|---|---|
| `format` | `cfv-abe-manifest` |
| `version` | `1` |
| `file_name` | 通过公开文件名校验的原文件名 |
| `original_size` | 原文件字节数（≥0） |
| `sha256` | 原文件 SHA-256，64 位小写十六进制 |
| `chunk_size` | 固定 4 MiB（4,194,304 字节） |
| `chunk_count` | 填充后文件的分块数量（≥1） |
| `padded_size` | 填充后大小，必须 ≥ `original_size`，按 §5 的桶计算 |
| `padding` | 固定字符串 `zeros` |
| `created_at` | 清单创建时间字符串 |

清单明文最大 1 MiB；解密后超过限制或 JSON 字段不合法均拒绝。

### 4.2 加密参数

清单使用 AES-256-GCM（96-bit nonce、128-bit 标签）。密钥、nonce 和 AAD 见 §6。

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
- 发布器先写同目录下的临时文件，写完公开头、两个分节和全部分块后进行 `flush`、`fsync`，再用 `os.replace` 原子替换目标；默认拒绝覆盖已有目标。任何异常都会清理临时文件，不会留下有效的半成品 `.cfvabe`。
- 扫描公开列表时只读公开头、不执行解密；损坏或非 `.cfvabe` 文件不会被当作有效密文包。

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

`pk.json` 可公开导出和导入发送者数据目录。它不包含 AA 签名或证书；来源真实性由分发过程中的本地信任决定（见实现计划 §3.6、§4.8）。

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
- 公开头非规范 JSON、长度超限、分节越界/不连续、ABE 群元素非法、清单认证失败、文件块认证失败、块数/块大小不一致、摘要不一致均失败。
- 解密输出采用两遍处理：先校验 ABE 解密、清单、所有文件块和原文件 SHA-256，全部通过后才在第二遍写入用户选择的输出文件；失败不会留下部分明文，且不覆盖已有输出。
- 本版没有格式降级和跨版本迁移路径；格式升级需要新版本号和相应测试。

---

**文档结束。** 本文对应阶段 4 的实现及阶段 7–8 的格式/安全回归（[测试报告](abe-test-report.md)、[缺陷清单](abe-defect-list.md)）；若后续修改格式，应同步更新本文、格式版本/套件和测试。
