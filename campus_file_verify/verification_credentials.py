"""独立离线文件验证凭证（`.cfvverify`）的格式与密钥验签。

凭证将“文件名、大小、SHA-256 摘要”与签名者公钥指纹绑定，但不携带
签名者公钥。验证者必须从独立可信渠道取得签名者公钥并显式提供，程序不会
因为公钥“出现在凭证中”就信任它。凭证用于离线验证，不代表可信时间戳。

本模块不依赖 ABE 数据目录、数据库或在线服务。
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from .crypto import (
    load_public_key,
    public_key_fingerprint,
    sha256_bytes,
    verify_digest,
)
from .errors import (
    CredentialSignatureError,
    CredentialTrustError,
    CredentialValidationError,
)
from .fileops import atomic_write_bytes
from .signing import Signer
from .timeutil import format_iso8601

CREDENTIAL_FORMAT = "cfv-verification-credential"
CREDENTIAL_VERSION = 1
CREDENTIAL_EXTENSION = ".cfvverify"
CREDENTIAL_SIGNATURE_DOMAIN = "cfv/v1/file-verification-credential"
CREDENTIAL_SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
CREDENTIAL_MAX_BYTES = 64 * 1024
_MAX_FILE_NAME_CHARS = 255
_INVALID_WINDOWS_CHARS = set('<>:"/\\|?*')
_RESERVED_WINDOWS_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{index}" for index in range(1, 10)},
    *{f"LPT{index}" for index in range(1, 10)},
}

_TOP_KEYS = {
    "format",
    "version",
    "credential_id",
    "created_at",
    "file_name",
    "file_size",
    "file_sha256",
    "signer_key_id",
    "signature",
}
_SIGNATURE_KEYS = {"algorithm", "key_id", "value"}


@dataclass(frozen=True, slots=True)
class CredentialSignature:
    algorithm: str
    key_id: str
    value: str

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "value": self.value,
        }


@dataclass(frozen=True, slots=True)
class VerificationCredential:
    credential_id: str
    created_at: str
    file_name: str
    file_size: int
    file_sha256: str
    signer_key_id: str
    signature: CredentialSignature

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": CREDENTIAL_FORMAT,
            "version": CREDENTIAL_VERSION,
            "credential_id": self.credential_id,
            "created_at": self.created_at,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "file_sha256": self.file_sha256,
            "signer_key_id": self.signer_key_id,
            "signature": self.signature.to_dict(),
        }


def canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _validate_hex(value: object, length: int, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise CredentialValidationError(
            f"{label}必须是 {length} 位小写十六进制字符串。"
        )
    return value


def _validate_created_at(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 40:
        raise CredentialValidationError("凭证声明创建时间格式不合法。")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CredentialValidationError(
            "凭证声明创建时间不是有效的 ISO 8601 时间。"
        ) from exc
    if parsed.tzinfo is None:
        raise CredentialValidationError("凭证声明创建时间必须包含时区偏移。")
    return value


def validate_file_name(name: Any) -> str:
    """严格校验凭证内显示名；路径、控制字符和超长名称均拒绝。"""
    if not isinstance(name, str):
        raise CredentialValidationError("凭证文件名必须是字符串。")
    normalized = unicodedata.normalize("NFC", name)
    if not normalized or normalized in {".", ".."}:
        raise CredentialValidationError("凭证文件名不能为空或为 . / ..。")
    if "/" in normalized or "\\" in normalized:
        raise CredentialValidationError("凭证文件名不能包含路径分隔符。")
    if any(ord(char) < 32 for char in normalized):
        raise CredentialValidationError("凭证文件名不能包含控制字符。")
    if len(normalized) > _MAX_FILE_NAME_CHARS:
        raise CredentialValidationError("凭证文件名超过长度限制。")
    return normalized


def sanitize_file_name(name: object, *, fallback: str = "file.bin") -> str:
    """从实际文件名生成安全显示名；仅在生成凭证时使用。"""
    if not isinstance(name, str):
        return fallback
    normalized = unicodedata.normalize("NFC", name).replace("\\", "/")
    base = normalized.rsplit("/", 1)[-1]
    cleaned = "".join(
        "_" if ord(char) < 32 or char in _INVALID_WINDOWS_CHARS else char
        for char in base
    ).rstrip(" .")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = fallback
    if cleaned.split(".", 1)[0].upper() in _RESERVED_WINDOWS_NAMES:
        cleaned = "_" + cleaned
    return cleaned[:255] or fallback


def _validate_file_size(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
    ):
        raise CredentialValidationError("凭证文件大小必须是非负整数。")
    return value


def _validate_signature_object(value: object) -> CredentialSignature:
    if not isinstance(value, Mapping) or set(value) != _SIGNATURE_KEYS:
        raise CredentialValidationError("凭证签名字段不完整或包含未知字段。")
    algorithm = value.get("algorithm")
    key_id = value.get("key_id")
    signature_value = value.get("value")
    if algorithm != CREDENTIAL_SIGNATURE_ALGORITHM:
        raise CredentialValidationError("凭证签名算法不受支持。")
    _validate_hex(key_id, 64, "凭证签名者公钥指纹")
    if not isinstance(signature_value, str) or not signature_value:
        raise CredentialValidationError("凭证签名值为空。")
    try:
        raw = base64.b64decode(signature_value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise CredentialValidationError("凭证签名值不是有效的 Base64。") from exc
    if len(raw) < 64:
        raise CredentialValidationError("凭证签名长度不合法。")
    return CredentialSignature(
        algorithm=algorithm,
        key_id=key_id,
        value=signature_value,
    )


def signature_payload(
    *,
    credential_id: str,
    created_at: str,
    file_name: str,
    file_size: int,
    file_sha256: str,
    signer_key_id: str,
) -> bytes:
    return canonical_json_bytes(
        {
            "signature_domain": CREDENTIAL_SIGNATURE_DOMAIN,
            "signature_algorithm": CREDENTIAL_SIGNATURE_ALGORITHM,
            "format": CREDENTIAL_FORMAT,
            "version": CREDENTIAL_VERSION,
            "credential_id": credential_id,
            "created_at": created_at,
            "file_name": file_name,
            "file_size": file_size,
            "file_sha256": file_sha256,
            "signer_key_id": signer_key_id,
        }
    )


def credential_signature_payload(credential: VerificationCredential) -> bytes:
    return signature_payload(
        credential_id=credential.credential_id,
        created_at=credential.created_at,
        file_name=credential.file_name,
        file_size=credential.file_size,
        file_sha256=credential.file_sha256,
        signer_key_id=credential.signer_key_id,
    )


def build_credential(
    *,
    file_name: str,
    file_size: int,
    file_sha256: str,
    signer: Signer,
    created_at: str | None = None,
    credential_id: str | None = None,
) -> VerificationCredential:
    """用当前本地签名身份签发文件验证凭证。

    凭证不包含签名公钥；验证者必须独立获得公钥并核对指纹。
    """
    name = validate_file_name(file_name)
    size = _validate_file_size(file_size)
    digest = _validate_hex(file_sha256, 64, "文件 SHA-256 摘要")
    signer_id = _validate_hex(
        getattr(signer, "key_id", None),
        64,
        "凭证签名者公钥指纹",
    )
    try:
        public_key = load_public_key(signer.public_key_pem.encode("ascii"))
    except Exception as exc:
        raise CredentialSignatureError("凭证签名公钥无法解析。") from exc
    if public_key_fingerprint(public_key) != signer_id:
        raise CredentialSignatureError("凭证签名公钥与指纹不一致。")
    number = (
        _validate_hex(credential_id, 32, "凭证编号")
        if credential_id is not None
        else secrets.token_bytes(16).hex()
    )
    timestamp = (
        _validate_created_at(created_at)
        if created_at is not None
        else format_iso8601()
    )
    payload = signature_payload(
        credential_id=number,
        created_at=timestamp,
        file_name=name,
        file_size=size,
        file_sha256=digest,
        signer_key_id=signer_id,
    )
    try:
        signature_value = signer.sign_digest(sha256_bytes(payload))
    except Exception as exc:
        raise CredentialSignatureError("凭证签名生成失败。") from exc
    return VerificationCredential(
        credential_id=number,
        created_at=timestamp,
        file_name=name,
        file_size=size,
        file_sha256=digest,
        signer_key_id=signer_id,
        signature=CredentialSignature(
            algorithm=CREDENTIAL_SIGNATURE_ALGORITHM,
            key_id=signer_id,
            value=signature_value,
        ),
    )


def credential_to_bytes(credential: VerificationCredential) -> bytes:
    return canonical_json_bytes(credential.to_dict())


def credential_sha256(credential: VerificationCredential) -> str:
    return sha256_bytes(credential_to_bytes(credential))


def parse_credential(raw: bytes) -> VerificationCredential:
    if not isinstance(raw, (bytes, bytearray)):
        raise CredentialValidationError("凭证内容必须是字节串。")
    data_bytes = bytes(raw)
    if len(data_bytes) > CREDENTIAL_MAX_BYTES:
        raise CredentialValidationError("凭证文件超过大小限制。")
    try:
        data: Any = json.loads(data_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CredentialValidationError("凭证不是有效的 UTF-8 JSON。") from exc
    if not isinstance(data, dict) or set(data) != _TOP_KEYS:
        raise CredentialValidationError("凭证字段不完整或包含未知字段。")
    if data.get("format") != CREDENTIAL_FORMAT:
        raise CredentialValidationError("凭证格式标识不受支持。")
    if data.get("version") != CREDENTIAL_VERSION:
        raise CredentialValidationError("凭证版本不受支持。")
    if canonical_json_bytes(data) != data_bytes:
        raise CredentialValidationError("凭证不是规范 JSON 编码。")
    credential_id = _validate_hex(data.get("credential_id"), 32, "凭证编号")
    created_at = _validate_created_at(data.get("created_at"))
    file_name = validate_file_name(data.get("file_name"))
    file_size = _validate_file_size(data.get("file_size"))
    digest = _validate_hex(data.get("file_sha256"), 64, "文件 SHA-256 摘要")
    signer_key_id = _validate_hex(
        data.get("signer_key_id"), 64, "凭证签名者公钥指纹"
    )
    signature = _validate_signature_object(data.get("signature"))
    if signature.key_id != signer_key_id:
        raise CredentialValidationError("凭证签名者指纹与签名对象不一致。")
    return VerificationCredential(
        credential_id=credential_id,
        created_at=created_at,
        file_name=file_name,
        file_size=file_size,
        file_sha256=digest,
        signer_key_id=signer_key_id,
        signature=signature,
    )


def read_public_key_file(path: str | Path) -> tuple[str, str]:
    """读取独立提供的可信 RSA 公钥，返回 (指纹, PEM 文本)。"""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise CredentialTrustError("选择的签名公钥文件不存在或不是文件。")
    try:
        size = target.stat().st_size
        if size > CREDENTIAL_MAX_BYTES:
            raise CredentialTrustError("签名公钥文件超过大小限制。")
        raw = target.read_bytes()
        pem_text = raw.decode("ascii")
        public_key = load_public_key(raw)
    except CredentialTrustError:
        raise
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise CredentialTrustError("无法读取签名公钥文件或格式不正确。") from exc
    return public_key_fingerprint(public_key), pem_text


def verify_credential_signature(
    credential: VerificationCredential,
    trusted_public_key_pem: str,
) -> None:
    """用独立提供且已核对指纹的公钥验证凭证；不读取任何内置公钥。"""
    if not isinstance(trusted_public_key_pem, str) or not trusted_public_key_pem:
        raise CredentialTrustError("必须提供独立的可信签名公钥。")
    try:
        public_key = load_public_key(trusted_public_key_pem.encode("ascii"))
    except Exception as exc:
        raise CredentialTrustError("可信签名公钥无法解析。") from exc
    if public_key_fingerprint(public_key) != credential.signer_key_id:
        raise CredentialTrustError(
            "独立提供的可信公钥指纹与凭证签名者指纹不一致。"
        )
    try:
        valid = verify_digest(
            public_key,
            sha256_bytes(credential_signature_payload(credential)),
            credential.signature.value,
        )
    except Exception as exc:
        raise CredentialSignatureError("凭证签名数据格式无效。") from exc
    if not valid:
        raise CredentialSignatureError("凭证数字签名验证失败。")


def read_credential_file(path: str | Path) -> VerificationCredential:
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise CredentialValidationError("凭证文件不存在或不是文件。")
    try:
        size = target.stat().st_size
        if size > CREDENTIAL_MAX_BYTES:
            raise CredentialValidationError("凭证文件超过大小限制。")
        raw = target.read_bytes()
    except CredentialValidationError:
        raise
    except OSError as exc:
        raise CredentialValidationError("无法读取凭证文件。") from exc
    return parse_credential(raw)


def write_credential_file(
    path: str | Path,
    credential: VerificationCredential,
    *,
    overwrite: bool = False,
) -> Path:
    return atomic_write_bytes(
        path,
        credential_to_bytes(credential),
        overwrite=overwrite,
        mode=0o644,
    )


__all__ = [
    "CREDENTIAL_FORMAT",
    "CREDENTIAL_VERSION",
    "CREDENTIAL_EXTENSION",
    "CREDENTIAL_SIGNATURE_DOMAIN",
    "CREDENTIAL_SIGNATURE_ALGORITHM",
    "CREDENTIAL_MAX_BYTES",
    "CredentialSignature",
    "VerificationCredential",
    "canonical_json_bytes",
    "validate_file_name",
    "sanitize_file_name",
    "signature_payload",
    "credential_signature_payload",
    "build_credential",
    "credential_to_bytes",
    "credential_sha256",
    "parse_credential",
    "read_public_key_file",
    "verify_credential_signature",
    "read_credential_file",
    "write_credential_file",
]
