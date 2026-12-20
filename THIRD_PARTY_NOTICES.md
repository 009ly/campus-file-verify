# 第三方组件与许可说明

本文件记录当前 `campus-file-verify` 0.2.0（ABE 阶段 0–8）使用的主要第三方组件，供课程提交和后续发布参考。许可信息以各项目官方发布为准；发布前应再次核对上游版本。

| 组件 | 版本 | 用途 | 许可/来源 |
|---|---|---|---|
| cryptography | 51.0.1 | AES-GCM、HKDF、scrypt、RSA 签名；原登记功能与 ABE 功能共用 | Apache-2.0 OR BSD-3-Clause；<https://github.com/pyca/cryptography> |
| mclbn256 | 1.3.5 | BN254 群、配对、HashToG1 的 Python 绑定（ABE 图 4 的配对后端） | MIT；<https://github.com/nthparty/mclbn256> |
| MCL | 由 mclbn256 内嵌 | BN254 群运算与配对的底层 C++ 实现 | BSD-3-Clause；<https://github.com/herumi/mcl> |
| pytest | 9.2.0 | 自动化测试 | MIT；<https://github.com/pytest-dev/pytest> |
| cffi | 2.1.1 | cryptography 依赖 | MIT-0 |
| pycparser | 3.12 | cffi 依赖 | BSD-3-Clause |
| colorama | 0.4.6 | pytest 在 Windows 上的终端颜色依赖 | BSD-3-Clause（见发行包） |
| iniconfig | 2.3.1 | pytest 依赖 | MIT |
| packaging | 26.3 | pytest 依赖 | Apache-2.0 OR BSD-2-Clause |
| pluggy | 1.7.0 | pytest 依赖 | MIT |
| Pygments | 2.21.0 | pytest 依赖 | BSD-2-Clause |

精确版本见 `requirements.lock`。本项目未修改上述组件源码；`mclbn256` 通过 `campus_file_verify/abe/pairing.py` 的兼容加载层在 Windows 上使用，相关原因记录在 [ADR-0002](docs/adr/0002-pairing-backend-mclbn256.md)。

2026-12-20 复核：在干净 venv 中按 `requirements.lock` 安装成功，`pip check` 无损坏依赖，全量 221 项测试通过。`mclbn256==1.3.5` 的发行元数据许可为 MIT；MCL 本体按 BSD-3-Clause 记录（见上表）。本表是工程核对记录，不构成法律意见；如用于公开再分发，请以组件官方许可证全文为准。

**文档/演示生成工具（不属于应用运行时依赖，未写入 requirements.lock）**：生成的 PPT、截图和演示数据是课程交付物；若重新生成，可能需要 `python-pptx`（MIT）和 Pillow（HPND）等工具包。本次生成使用的是 Harness 自带的 python-pptx 1.0.2 / Pillow 12.3.0；应用运行、测试和验证不需要它们。
