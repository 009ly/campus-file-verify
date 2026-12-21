"""AA 公开参数签名清单。

AA 用独立于 ABE msk 的 RSA 签名密钥对公钥参数和属性字典内容签名。发送者
必须先通过可信渠道预置 AA 验签公钥，再用该公钥验证清单，不能把清单自带的
公钥作为唯一信任来源。旧版 ``pk.json + schema.json`` 仍作为 legacy 模式读取，
但不会被误称为已认证参数。
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Any

from ..crypto import (
    load_public_key as load_rsa_public_key,
    public_key_fingerprint,
    sha256_bytes,
    verify_digest,
)
from ..signing import Signer
from ..timeutil import format_timestamp
from . import keyfiles
from .errors import ABEAuthorityError
from .kpabe import SUITE_ID, PublicKey, public_key_fingerprint as abe_params_id
from .schema import AttributeSchema

PUBLIC_PARAMS_FORMAT = "cfv-abe-public-parameters"
PUBLIC_PARAMS_VERSION = 1
SIGNATURE_DOMAIN = "cfv-abe/public-parameters/v1"
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
MAX_MANIFEST_BYTES = 512 * 1024


@dataclass(frozen=True, slots=True)
class PublicParametersManifest:
    system_id: str
    suite: str
    params_id: str
    schema_version: int
    schema_sha256: str
    public_key_sha256: str
    created_at: str
    signer_key_id: str
    signer_public_key_pem: str
    public_key: PublicKey
    schema: AttributeSchema
    signature: str


def _canonical_json(data: Any) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _is_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in "0123456789abcdef" for char in value)
    )


def new_system_id() -> str:
    return secrets.token_hex(16)


def schema_digest(schema: AttributeSchema) -> str:
    return sha256_bytes(schema.to_json_bytes())


def public_key_digest(public_key: PublicKey) -> str:
    return sha256_bytes(_canonical_json(keyfiles.public_key_to_dict(public_key)))


def _signature_payload(
    *,
    system_id: str,
    params_id: str,
    schema_version: int,
    schema_sha256: str,
    public_key_sha256: str,
    created_at: str,
    signer_key_id: str,
    signer_public_key_pem: str,
    public_key: dict[str, Any],
    schema: dict[str, Any],
) -> bytes:
    return _canonical_json(
        {
            "format": PUBLIC_PARAMS_FORMAT,
            "version": PUBLIC_PARAMS_VERSION,
            "signature_domain": SIGNATURE_DOMAIN,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "system_id": system_id,
            "suite": SUITE_ID,
            "params_id": params_id,
            "schema_version": schema_version,
            "schema_sha256": schema_sha256,
            "public_key_sha256": public_key_sha256,
            "created_at": created_at,
            "signer_key_id": signer_key_id,
            "signer_public_key_pem": signer_public_key_pem,
            "public_key": public_key,
            "schema": schema,
        }
    )


def build_manifest(
    *,
    system_id: str,
    public_key: PublicKey,
    schema: AttributeSchema,
    signer: Signer,
) -> dict[str, Any]:
    if not _is_hex(system_id, 32):
        raise ABEAuthorityError("AA 系统 ID 必须是 32 位小写十六进制。")
    if not isinstance(public_key, PublicKey):
        raise ABEAuthorityError("公开参数公钥类型错误。")
    if not isinstance(schema, AttributeSchema):
        raise ABEAuthorityError("公开参数属性字典类型错误。")
    params_id = abe_params_id(public_key)
    schema_sha = schema_digest(schema)
    pk_sha = public_key_digest(public_key)
    created_at = format_timestamp()
    public_key_dict = keyfiles.public_key_to_dict(public_key)
    schema_dict = schema.to_dict()
    payload = _signature_payload(
        system_id=system_id,
        params_id=params_id,
        schema_version=schema.version,
        schema_sha256=schema_sha,
        public_key_sha256=pk_sha,
        created_at=created_at,
        signer_key_id=signer.key_id,
        signer_public_key_pem=signer.public_key_pem,
        public_key=public_key_dict,
        schema=schema_dict,
    )
    digest = sha256_bytes(payload)
    try:
        signature = signer.sign_digest(digest)
    except Exception as exc:
        raise ABEAuthorityError("AA 公开参数签名失败。") from exc
    return {
        "format": PUBLIC_PARAMS_FORMAT,
        "version": PUBLIC_PARAMS_VERSION,
        "signature_domain": SIGNATURE_DOMAIN,
        "system_id": system_id,
        "suite": SUITE_ID,
        "params_id": params_id,
        "schema_version": schema.version,
        "schema_sha256": schema_sha,
        "public_key_sha256": pk_sha,
        "created_at": created_at,
        "signer_key_id": signer.key_id,
        "signer_public_key_pem": signer.public_key_pem,
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "signature": signature,
        "public_key": public_key_dict,
        "schema": schema_dict,
    }


_MANIFEST_KEYS = {
    "format",
    "version",
    "signature_domain",
    "system_id",
    "suite",
    "params_id",
    "schema_version",
    "schema_sha256",
    "public_key_sha256",
    "created_at",
    "signer_key_id",
    "signer_public_key_pem",
    "signature_algorithm",
    "signature",
    "public_key",
    "schema",
}


def parse_manifest(
    data: Any,
    *,
    trusted_public_key_pem: str | None = None,
) -> PublicParametersManifest:
    """解析并验证清单；提供 trusted 公钥时要求签名者指纹与其一致。"""
    if not isinstance(data, dict) or set(data) != _MANIFEST_KEYS:
        raise ABEAuthorityError("公开参数清单包含缺少或未知字段。")
    if data.get("format") != PUBLIC_PARAMS_FORMAT:
        raise ABEAuthorityError("公开参数清单格式不受支持。")
    if data.get("version") != PUBLIC_PARAMS_VERSION:
        raise ABEAuthorityError("公开参数清单版本不受支持。")
    if data.get("signature_domain") != SIGNATURE_DOMAIN:
        raise ABEAuthorityError("公开参数清单签名域不匹配。")
    if data.get("suite") != SUITE_ID:
        raise ABEAuthorityError("公开参数清单的 ABE 套件不受支持。")
    if data.get("signature_algorithm") != SIGNATURE_ALGORITHM:
        raise ABEAuthorityError("公开参数清单的签名算法不受支持。")
    for field in ("system_id", "params_id", "schema_sha256", "public_key_sha256",
                  "signer_key_id"):
        length = 32 if field == "system_id" else 64
        if not _is_hex(data.get(field), length):
            raise ABEAuthorityError(f"公开参数清单字段 {field} 不合法。")
    if not isinstance(data.get("schema_version"), int) or data["schema_version"] <= 0:
        raise ABEAuthorityError("公开参数清单的字典版本不合法。")
    if not isinstance(data.get("created_at"), str) or not data["created_at"].strip():
        raise ABEAuthorityError("公开参数清单的创建时间不合法。")
    if not isinstance(data.get("signature"), str) or not data["signature"].strip():
        raise ABEAuthorityError("公开参数清单缺少签名。")
    if not isinstance(data.get("signer_public_key_pem"), str):
        raise ABEAuthorityError("公开参数清单缺少 AA 签名公钥。")
    try:
        public_key = keyfiles.public_key_from_dict(data.get("public_key"))
        schema = AttributeSchema.from_dict(data.get("schema"))
    except Exception as exc:
        raise ABEAuthorityError("公开参数清单中的公钥或属性字典不合法。") from exc
    if abe_params_id(public_key) != data["params_id"]:
        raise ABEAuthorityError("公开参数清单的公钥参数指纹不一致。")
    if schema.version != data["schema_version"]:
        raise ABEAuthorityError("公开参数清单的字典版本与字典内容不一致。")
    if schema_digest(schema) != data["schema_sha256"]:
        raise ABEAuthorityError("公开参数清单的字典内容摘要不一致。")
    if public_key_digest(public_key) != data["public_key_sha256"]:
        raise ABEAuthorityError("公开参数清单的公钥内容摘要不一致。")
    try:
        signer_public_key = load_rsa_public_key(
            data["signer_public_key_pem"].encode("ascii")
        )
    except Exception as exc:
        raise ABEAuthorityError("公开参数清单的 AA 签名公钥无效。") from exc
    if public_key_fingerprint(signer_public_key) != data["signer_key_id"]:
        raise ABEAuthorityError("公开参数清单的 AA 签名公钥指纹不一致。")
    trusted = signer_public_key
    if trusted_public_key_pem is not None:
        try:
            trusted = load_rsa_public_key(trusted_public_key_pem.encode("ascii"))
        except Exception as exc:
            raise ABEAuthorityError("预置的 AA 验签公钥无效。") from exc
        trusted_id = public_key_fingerprint(trusted)
        if trusted_id != data["signer_key_id"]:
            raise ABEAuthorityError(
                "公开参数清单的签名者不是当前已信任 AA：请先导入并核对 AA 公钥指纹。"
            )
    payload = _signature_payload(
        system_id=data["system_id"],
        params_id=data["params_id"],
        schema_version=data["schema_version"],
        schema_sha256=data["schema_sha256"],
        public_key_sha256=data["public_key_sha256"],
        created_at=data["created_at"],
        signer_key_id=data["signer_key_id"],
        signer_public_key_pem=data["signer_public_key_pem"],
        public_key=data["public_key"],
        schema=data["schema"],
    )
    try:
        valid = verify_digest(trusted, sha256_bytes(payload), data["signature"])
    except Exception as exc:
        raise ABEAuthorityError("公开参数清单的签名数据格式无效。") from exc
    if not valid:
        raise ABEAuthorityError("公开参数清单的 AA 签名验证失败。")
    return PublicParametersManifest(
        system_id=data["system_id"],
        suite=data["suite"],
        params_id=data["params_id"],
        schema_version=data["schema_version"],
        schema_sha256=data["schema_sha256"],
        public_key_sha256=data["public_key_sha256"],
        created_at=data["created_at"],
        signer_key_id=data["signer_key_id"],
        signer_public_key_pem=data["signer_public_key_pem"],
        public_key=public_key,
        schema=schema,
        signature=data["signature"],
    )


def manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return _canonical_json(manifest)


def manifest_from_bytes(
    raw: bytes,
    *,
    trusted_public_key_pem: str | None = None,
) -> PublicParametersManifest:
    if not isinstance(raw, (bytes, bytearray)):
        raise ABEAuthorityError("公开参数清单必须是字节串。")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ABEAuthorityError("公开参数清单超过大小限制。")
    try:
        data = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEAuthorityError("公开参数清单不是有效 JSON。") from exc
    return parse_manifest(data, trusted_public_key_pem=trusted_public_key_pem)


__all__ = [
    "PUBLIC_PARAMS_FORMAT",
    "PUBLIC_PARAMS_VERSION",
    "SIGNATURE_ALGORITHM",
    "MAX_MANIFEST_BYTES",
    "PublicParametersManifest",
    "new_system_id",
    "schema_digest",
    "public_key_digest",
    "build_manifest",
    "parse_manifest",
    "manifest_bytes",
    "manifest_from_bytes",
]
