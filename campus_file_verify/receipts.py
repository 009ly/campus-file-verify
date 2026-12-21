"""数字签收回执（`.cfvreceipt`）格式与 RSA-PSS 签名。

回执由接收者在成功解密并验证 v2 密文包后主动生成。回执只声明：

* 哪个密文包和哪个文件摘要被签收；
* 原包声明的发送者公钥指纹；
* 接收者签收公钥指纹；
* 一个明确的签收结果、回执编号和声明的本地时间。

回执不携带接收者公钥；验证者必须从独立渠道取得并显式信任接收者公钥。
回执也不代表接收者已阅读文件，更不代表可信时间戳。
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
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
from .errors import ReceiptSignatureError, ReceiptValidationError
from .fileops import atomic_write_bytes
from .signing import Signer
from .timeutil import format_iso8601

RECEIPT_FORMAT = "cfv-receipt"
RECEIPT_VERSION = 1
RECEIPT_EXTENSION = ".cfvreceipt"
RECEIPT_SIGNATURE_DOMAIN = "cfv-abe/v1/receipt"
RECEIPT_SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
RECEIPT_RESULT_RECEIVED = "received"
RECEIPT_RESULTS = frozenset({RECEIPT_RESULT_RECEIVED})
RECEIPT_MAX_BYTES = 64 * 1024

_TOP_KEYS = {
    "format",
    "version",
    "receipt_id",
    "package_id",
    "file_sha256",
    "sender_key_id",
    "recipient_key_id",
    "result",
    "declared_at",
    "signature",
}
_SIGNATURE_KEYS = {"algorithm", "key_id", "value"}


@dataclass(frozen=True, slots=True)
class ReceiptSignature:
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
class Receipt:
    receipt_id: str
    package_id: str
    file_sha256: str
    sender_key_id: str
    recipient_key_id: str
    result: str
    declared_at: str
    signature: ReceiptSignature

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": RECEIPT_FORMAT,
            "version": RECEIPT_VERSION,
            "receipt_id": self.receipt_id,
            "package_id": self.package_id,
            "file_sha256": self.file_sha256,
            "sender_key_id": self.sender_key_id,
            "recipient_key_id": self.recipient_key_id,
            "result": self.result,
            "declared_at": self.declared_at,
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
        raise ReceiptValidationError(
            f"{label}必须是 {length} 位小写十六进制字符串。"
        )
    return value


def _validate_declared_at(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 40:
        raise ReceiptValidationError("声明签收时间格式不合法。")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ReceiptValidationError("声明签收时间不是有效的 ISO 8601 时间。") from exc
    if parsed.tzinfo is None:
        raise ReceiptValidationError("声明签收时间必须包含时区偏移。")
    return value


def _validate_result(value: object) -> str:
    if not isinstance(value, str) or value not in RECEIPT_RESULTS:
        raise ReceiptValidationError("签收结果不合法。")
    return value


def _validate_signature_object(value: object) -> ReceiptSignature:
    if not isinstance(value, Mapping) or set(value) != _SIGNATURE_KEYS:
        raise ReceiptValidationError("回执签名字段不完整或包含未知字段。")
    algorithm = value.get("algorithm")
    key_id = _validate_hex(value.get("key_id"), 64, "回执签名者指纹")
    signature_value = value.get("value")
    if algorithm != RECEIPT_SIGNATURE_ALGORITHM:
        raise ReceiptValidationError("回执签名算法不受支持。")
    if not isinstance(signature_value, str) or not signature_value:
        raise ReceiptValidationError("回执签名值为空。")
    try:
        raw_signature = base64.b64decode(
            signature_value.encode("ascii"), validate=True
        )
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ReceiptValidationError("回执签名值不是有效的 Base64。") from exc
    if len(raw_signature) < 64:
        raise ReceiptValidationError("回执签名长度不合法。")
    return ReceiptSignature(
        algorithm=algorithm,
        key_id=key_id,
        value=signature_value,
    )


def signature_payload(
    *,
    receipt_id: str,
    package_id: str,
    file_sha256: str,
    sender_key_id: str,
    recipient_key_id: str,
    result: str,
    declared_at: str,
) -> bytes:
    """构造回执签名对象；不包含回执的 signature 字段。"""
    return canonical_json_bytes(
        {
            "signature_domain": RECEIPT_SIGNATURE_DOMAIN,
            "signature_algorithm": RECEIPT_SIGNATURE_ALGORITHM,
            "format": RECEIPT_FORMAT,
            "version": RECEIPT_VERSION,
            "receipt_id": receipt_id,
            "package_id": package_id,
            "file_sha256": file_sha256,
            "sender_key_id": sender_key_id,
            "recipient_key_id": recipient_key_id,
            "result": result,
            "declared_at": declared_at,
        }
    )


def receipt_signature_payload(receipt: Receipt) -> bytes:
    return signature_payload(
        receipt_id=receipt.receipt_id,
        package_id=receipt.package_id,
        file_sha256=receipt.file_sha256,
        sender_key_id=receipt.sender_key_id,
        recipient_key_id=receipt.recipient_key_id,
        result=receipt.result,
        declared_at=receipt.declared_at,
    )


def build_receipt(
    *,
    package_id: str,
    file_sha256: str,
    sender_key_id: str,
    recipient_signer: Signer,
    declared_at: str | None = None,
    receipt_id: str | None = None,
) -> Receipt:
    """由接收者签名身份生成回执；调用方负责确认成功解密与已信任发送者。"""
    package = _validate_hex(package_id, 32, "回执包 ID")
    digest = _validate_hex(file_sha256, 64, "回执文件摘要")
    sender = _validate_hex(sender_key_id, 64, "回执发送者公钥指纹")
    recipient_key_id = _validate_hex(
        getattr(recipient_signer, "key_id", None),
        64,
        "接收者签名公钥指纹",
    )
    try:
        public_key = load_public_key(
            recipient_signer.public_key_pem.encode("ascii")
        )
    except Exception as exc:
        raise ReceiptSignatureError("接收者签名公钥无法解析。") from exc
    if public_key_fingerprint(public_key) != recipient_key_id:
        raise ReceiptSignatureError("接收者签名公钥与指纹不一致。")
    receipt_hex = (
        _validate_hex(receipt_id, 32, "回执编号")
        if receipt_id is not None
        else secrets.token_bytes(16).hex()
    )
    declared = (
        _validate_declared_at(declared_at)
        if declared_at is not None
        else format_iso8601()
    )
    payload = signature_payload(
        receipt_id=receipt_hex,
        package_id=package,
        file_sha256=digest,
        sender_key_id=sender,
        recipient_key_id=recipient_key_id,
        result=RECEIPT_RESULT_RECEIVED,
        declared_at=declared,
    )
    try:
        value = recipient_signer.sign_digest(sha256_bytes(payload))
    except Exception as exc:
        raise ReceiptSignatureError("接收者回执签名生成失败。") from exc
    return Receipt(
        receipt_id=receipt_hex,
        package_id=package,
        file_sha256=digest,
        sender_key_id=sender,
        recipient_key_id=recipient_key_id,
        result=RECEIPT_RESULT_RECEIVED,
        declared_at=declared,
        signature=ReceiptSignature(
            algorithm=RECEIPT_SIGNATURE_ALGORITHM,
            key_id=recipient_key_id,
            value=value,
        ),
    )


def receipt_to_bytes(receipt: Receipt) -> bytes:
    return canonical_json_bytes(receipt.to_dict())


def receipt_sha256(receipt: Receipt) -> str:
    return sha256_bytes(receipt_to_bytes(receipt))


def parse_receipt(raw: bytes) -> Receipt:
    """严格解析规范 JSON 回执；未知字段、非规范编码和类型错误均拒绝。"""
    if not isinstance(raw, (bytes, bytearray)):
        raise ReceiptValidationError("回执内容必须是字节串。")
    data_bytes = bytes(raw)
    if len(data_bytes) > RECEIPT_MAX_BYTES:
        raise ReceiptValidationError("回执文件超过大小限制。")
    try:
        data: Any = json.loads(data_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReceiptValidationError("回执不是有效的 UTF-8 JSON。") from exc
    if not isinstance(data, dict) or set(data) != _TOP_KEYS:
        raise ReceiptValidationError("回执字段不完整或包含未知字段。")
    if data.get("format") != RECEIPT_FORMAT:
        raise ReceiptValidationError("回执格式标识不受支持。")
    if data.get("version") != RECEIPT_VERSION:
        raise ReceiptValidationError("回执版本不受支持。")
    if canonical_json_bytes(data) != data_bytes:
        raise ReceiptValidationError("回执不是规范 JSON 编码。")
    receipt_id = _validate_hex(data.get("receipt_id"), 32, "回执编号")
    package_id = _validate_hex(data.get("package_id"), 32, "回执包 ID")
    digest = _validate_hex(data.get("file_sha256"), 64, "回执文件摘要")
    sender = _validate_hex(data.get("sender_key_id"), 64, "回执发送者公钥指纹")
    recipient = _validate_hex(
        data.get("recipient_key_id"), 64, "回执接收者公钥指纹"
    )
    result = _validate_result(data.get("result"))
    declared = _validate_declared_at(data.get("declared_at"))
    signature = _validate_signature_object(data.get("signature"))
    if signature.key_id != recipient:
        raise ReceiptValidationError("回执签名者指纹与接收者指纹不一致。")
    return Receipt(
        receipt_id=receipt_id,
        package_id=package_id,
        file_sha256=digest,
        sender_key_id=sender,
        recipient_key_id=recipient,
        result=result,
        declared_at=declared,
        signature=signature,
    )


def verify_receipt_signature(
    receipt: Receipt,
    recipient_public_key_pem: str,
) -> None:
    """用已经独立登记的接收者公钥验证回执签名。"""
    if not isinstance(recipient_public_key_pem, str) or not recipient_public_key_pem:
        raise ReceiptSignatureError("缺少接收者验签公钥。")
    try:
        public_key = load_public_key(recipient_public_key_pem.encode("ascii"))
    except Exception as exc:
        raise ReceiptSignatureError("接收者验签公钥无法解析。") from exc
    if public_key_fingerprint(public_key) != receipt.recipient_key_id:
        raise ReceiptSignatureError("接收者验签公钥与回执中指纹不一致。")
    try:
        valid = verify_digest(
            public_key,
            sha256_bytes(receipt_signature_payload(receipt)),
            receipt.signature.value,
        )
    except Exception as exc:
        raise ReceiptSignatureError("回执签名数据格式无效。") from exc
    if not valid:
        raise ReceiptSignatureError("接收者回执签名验证失败。")


def read_receipt_file(path: str | Path) -> Receipt:
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise ReceiptValidationError("回执文件不存在或不是文件。")
    try:
        size = target.stat().st_size
        if size > RECEIPT_MAX_BYTES:
            raise ReceiptValidationError("回执文件超过大小限制。")
        raw = target.read_bytes()
    except ReceiptValidationError:
        raise
    except OSError as exc:
        raise ReceiptValidationError("无法读取回执文件。") from exc
    return parse_receipt(raw)


def write_receipt_file(
    path: str | Path,
    receipt: Receipt,
    *,
    overwrite: bool = False,
) -> Path:
    """原子写出回执文件；默认拒绝覆盖已有目标。"""
    return atomic_write_bytes(
        path,
        receipt_to_bytes(receipt),
        overwrite=overwrite,
        mode=0o644,
    )


__all__ = [
    "RECEIPT_FORMAT",
    "RECEIPT_VERSION",
    "RECEIPT_EXTENSION",
    "RECEIPT_SIGNATURE_DOMAIN",
    "RECEIPT_SIGNATURE_ALGORITHM",
    "RECEIPT_RESULT_RECEIVED",
    "RECEIPT_RESULTS",
    "RECEIPT_MAX_BYTES",
    "ReceiptSignature",
    "Receipt",
    "canonical_json_bytes",
    "signature_payload",
    "receipt_signature_payload",
    "build_receipt",
    "receipt_to_bytes",
    "receipt_sha256",
    "parse_receipt",
    "verify_receipt_signature",
    "read_receipt_file",
    "write_receipt_file",
]
