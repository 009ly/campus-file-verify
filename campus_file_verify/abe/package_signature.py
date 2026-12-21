"""v2 密文包的发送者签名（RSA-PSS-SHA256）。

签名对象不仅是文件内容：还绑定公开头摘要、ABE 密文摘要、ABE 参数指纹、
属性字典版本/内容摘要、文件清单和签名者公钥。清单在 AES-GCM 加密区内，
签名覆盖的公开头摘要又把签名长度、公开文件元数据与密文整体绑定。

构造顺序：
1. 用占位签名生成同长度的 v2 清单，计算加密清单长度；
2. 构造公开头并计算公开头摘要与 ABE 密文摘要；
3. 对签名对象签名，替换同长度占位签名，再加密清单。
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Mapping

from ..crypto import (
    load_public_key as load_rsa_public_key,
    public_key_fingerprint,
    sha256_bytes,
    verify_digest,
)
from ..signing import Signer
from . import hybrid
from .envelope import EnvelopeHeader
from .errors import ABEPackageSignatureError

SIGNATURE_DOMAIN = "cfv-abe/v2/package-signature"
SIGNATURE_ALGORITHM = hybrid.SIGNATURE_ALGORITHM
V2_MANIFEST_VERSION = hybrid.SIGNED_MANIFEST_FORMAT_VERSION


@dataclass(frozen=True, slots=True)
class PackageSigner:
    key_id: str
    public_key_pem: str


def _canonical_json(data: Any) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _placeholder_value(signer: Signer) -> str:
    """生成与实际 RSA-PSS 签名等长的 Base64 占位串。"""
    try:
        public_key = load_rsa_public_key(signer.public_key_pem.encode("ascii"))
    except Exception as exc:
        raise ABEPackageSignatureError("发送者签名公钥无法解析。") from exc
    if public_key_fingerprint(public_key) != signer.key_id:
        raise ABEPackageSignatureError("发送者签名公钥指纹与签名身份不一致。")
    return base64.b64encode(b"\x00" * (public_key.key_size // 8)).decode("ascii")


def _signature_object(signer: Signer, value: str) -> dict[str, Any]:
    return {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": signer.key_id,
        "public_key_pem": signer.public_key_pem,
        "value": value,
    }


def build_signed_manifest_skeleton(
    manifest_v1: Mapping[str, Any],
    *,
    schema_sha256: str,
    signer: Signer,
) -> dict[str, Any]:
    """构造含占位签名的 v2 清单，用于先计算加密清单长度。"""
    base = hybrid.validate_manifest(dict(manifest_v1))
    if base.get("version") != hybrid.MANIFEST_FORMAT_VERSION:
        raise ABEPackageSignatureError("只能从 v1 基础清单构造 v2 签名清单。")
    if (
        not isinstance(schema_sha256, str)
        or len(schema_sha256) != 64
        or any(c not in "0123456789abcdef" for c in schema_sha256)
    ):
        raise ABEPackageSignatureError("属性字典内容摘要不合法。")
    result = {key: value for key, value in base.items() if key != "version"}
    result["version"] = V2_MANIFEST_VERSION
    result["schema_sha256"] = schema_sha256
    result["signature"] = _signature_object(signer, _placeholder_value(signer))
    return result


def signature_payload(
    manifest: Mapping[str, Any],
    *,
    header: EnvelopeHeader,
    header_digest: bytes,
    abe_ciphertext_sha256: str,
) -> bytes:
    """规范签名对象；发布方与验证方必须使用同一构造。"""
    if manifest.get("version") != V2_MANIFEST_VERSION:
        raise ABEPackageSignatureError("签名清单版本不匹配。")
    if header.version != 2:
        raise ABEPackageSignatureError("签名清单只能用于 v2 公开头。")
    signature = manifest.get("signature")
    if not isinstance(signature, Mapping):
        raise ABEPackageSignatureError("签名清单缺少签名对象。")
    if (
        not isinstance(abe_ciphertext_sha256, str)
        or len(abe_ciphertext_sha256) != 64
    ):
        raise ABEPackageSignatureError("ABE 密文摘要格式不合法。")
    return _canonical_json(
        {
            "signature_domain": SIGNATURE_DOMAIN,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "manifest_version": V2_MANIFEST_VERSION,
            "header_version": header.version,
            "format": hybrid.MANIFEST_FORMAT,
            "suite": header.suite,
            "params_id": header.params_id,
            "schema_version": header.schema_version,
            "schema_sha256": manifest.get("schema_sha256"),
            "package_id": header.package_id,
            "required_attribute_names": list(header.required_attribute_names),
            "header_sha256": header_digest.hex(),
            "abe_ciphertext_sha256": abe_ciphertext_sha256,
            "signer_key_id": signature.get("key_id"),
            "signer_public_key_pem": signature.get("public_key_pem"),
            "file_name": manifest.get("file_name"),
            "original_size": manifest.get("original_size"),
            "sha256": manifest.get("sha256"),
            "chunk_size": manifest.get("chunk_size"),
            "chunk_count": manifest.get("chunk_count"),
            "padded_size": manifest.get("padded_size"),
            "padding": manifest.get("padding"),
            "created_at": manifest.get("created_at"),
        }
    )


def finalize_signed_manifest(
    manifest_with_placeholder: Mapping[str, Any],
    *,
    signer: Signer,
    header: EnvelopeHeader,
    header_digest: bytes,
    abe_ciphertext_sha256: str,
) -> dict[str, Any]:
    """计算真实签名并返回 v2 清单，保证最终清单与占位长度完全一致。"""
    draft = dict(manifest_with_placeholder)
    payload = signature_payload(
        draft,
        header=header,
        header_digest=header_digest,
        abe_ciphertext_sha256=abe_ciphertext_sha256,
    )
    try:
        signature_value = signer.sign_digest(sha256_bytes(payload))
    except Exception as exc:
        raise ABEPackageSignatureError("发送者签名生成失败。") from exc
    current = dict(draft.get("signature") or {})
    if len(signature_value) != len(str(current.get("value", ""))):
        raise ABEPackageSignatureError("发送者签名长度与占位长度不一致。")
    current["value"] = signature_value
    draft["signature"] = current
    return draft


def verify_package_signature(
    manifest: Mapping[str, Any],
    *,
    header: EnvelopeHeader,
    header_digest: bytes,
    abe_ciphertext_sha256: str,
) -> PackageSigner:
    """验证 v2 清单内 RSA-PSS 签名；不判断发送者是否已被本地信任。"""
    try:
        validated = hybrid.validate_manifest(dict(manifest))
    except Exception as exc:
        raise ABEPackageSignatureError("v2 加密清单格式不合法。") from exc
    if header.version != 2:
        raise ABEPackageSignatureError("签名验证只能用于 v2 密文包。")
    if validated.get("version") != V2_MANIFEST_VERSION:
        raise ABEPackageSignatureError("v2 密文包内的清单版本不匹配，拒绝降级解析。")
    signature = validated.get("signature")
    if not isinstance(signature, Mapping):
        raise ABEPackageSignatureError("v2 清单缺少发送者签名。")
    key_id = signature.get("key_id")
    public_key_pem = signature.get("public_key_pem")
    value = signature.get("value")
    if not isinstance(key_id, str) or not isinstance(public_key_pem, str) or not isinstance(
        value, str
    ):
        raise ABEPackageSignatureError("v2 清单签名对象字段类型不合法。")
    try:
        public_key = load_rsa_public_key(public_key_pem.encode("ascii"))
        if public_key_fingerprint(public_key) != key_id:
            raise ABEPackageSignatureError("v2 清单签名者公钥指纹不一致。")
        payload = signature_payload(
            validated,
            header=header,
            header_digest=header_digest,
            abe_ciphertext_sha256=abe_ciphertext_sha256,
        )
        valid = verify_digest(public_key, sha256_bytes(payload), value)
    except ABEPackageSignatureError:
        raise
    except Exception as exc:
        raise ABEPackageSignatureError("v2 清单签名数据无效。") from exc
    if not valid:
        raise ABEPackageSignatureError("v2 密文包发送者签名验证失败。")
    return PackageSigner(key_id=key_id, public_key_pem=public_key_pem)


__all__ = [
    "SIGNATURE_DOMAIN",
    "SIGNATURE_ALGORITHM",
    "V2_MANIFEST_VERSION",
    "PackageSigner",
    "build_signed_manifest_skeleton",
    "signature_payload",
    "finalize_signed_manifest",
    "verify_package_signature",
]
