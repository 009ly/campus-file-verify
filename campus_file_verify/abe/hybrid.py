"""混合加密层：ABE 消息派生的 AES-256-GCM 清单与流式文件分块。

本模块不实现 ABE 群运算，也不直接决定密文包公开头；它负责：

* 按公开桶大小填充文件以降低精确大小泄漏；
* 从 GT 消息 M 经 HKDF-SHA256 派生文件/清单密钥；
* 加密认证清单，并对文件按固定块大小流式加密；
* 校验块顺序、块数、标签和原文件 SHA-256；
* 为解密提供“先完整验证、后落盘”的两遍处理基础，避免因篡改产生部分明文。

公开头哈希作为 AAD 的一部分绑定整个包的公开元数据；文件块 AAD 还绑定
块索引和总块数。密钥派生只依赖 M 与公开包 ID，清单/文件使用不同 info。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ABEHybridError, ABEValidationError
from .pairing import GT, gt_is_zero, serialize_gt

MANIFEST_FORMAT = "cfv-abe-manifest"
MANIFEST_FORMAT_VERSION = 1
SIGNED_MANIFEST_FORMAT_VERSION = 2
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
MAX_MANIFEST_BYTES = 1024 * 1024
TAG_BYTES = 16
KEY_BYTES = 32
NONCE_BYTES = 12
PACKAGE_ID_BYTES = 16

# 4 MiB 固定分块；文件先按 KB 级桶填充到 64 MiB 上限，
# 超过上限的文件按 64 MiB 向上取整，避免大文件产生数倍膨胀。
CHUNK_SIZE = 4 * 1024 * 1024
PADDING_BUCKETS = (
    64 * 1024,
    256 * 1024,
    1 * 1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
    64 * 1024 * 1024,
)
MAX_PADDING_BUCKET = PADDING_BUCKETS[-1]

_HKDF_FILE_INFO = b"cfv-abe/v1/file"
_HKDF_MANIFEST_INFO = b"cfv-abe/v1/manifest"
_NONCE_LABEL = b"cfv-abe/v1/nonce"
_MANIFEST_AAD_LABEL = b"cfv-abe/v1/manifest"
_FILE_AAD_LABEL = b"cfv-abe/v1/file"
_MAX_FILE_NAME_CHARS = 255
_RESERVED_WINDOWS_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_INVALID_WINDOWS_CHARS = set('<>:"/\\|?*')

ProgressCallback = Callable[[int, int], None]


def _validate_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ABEValidationError(f"{label}必须是大于等于 {minimum} 的整数。")
    return value


def _validate_bytes(value: Any, length: int, label: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ABEValidationError(f"{label}必须是字节串。")
    raw = bytes(value)
    if len(raw) != length:
        raise ABEValidationError(f"{label}长度必须是 {length} 字节。")
    return raw


def _validate_key_bytes(value: Any, label: str) -> bytes:
    return _validate_bytes(value, KEY_BYTES, label)


def _validate_digest_hex(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ABEValidationError(f"{label}必须是 64 位小写十六进制字符串。")
    if any(char not in "0123456789abcdef" for char in value):
        raise ABEValidationError(f"{label}必须是 64 位小写十六进制字符串。")
    return value


def new_package_id() -> bytes:
    """生成 128-bit 随机包 ID（公开，用作文件名和 HKDF salt）。"""
    return secrets.token_bytes(PACKAGE_ID_BYTES)


def sanitize_file_name(name: str, fallback: str = "download.bin") -> str:
    """把建议文件名清理为安全 basename（用于界面建议和输出路径）。

    公开头/清单中的 ``file_name`` 只作显示；实际写入位置由用户明确选择。
    此函数仍会移除路径穿越、控制字符和 Windows 禁止的文件名字符。
    """
    if not isinstance(name, str):
        return fallback
    normalized = unicodedata.normalize("NFC", name).replace("\\", "/")
    base = normalized.rsplit("/", 1)[-1]
    cleaned_chars: list[str] = []
    for char in base:
        if ord(char) < 32 or char in _INVALID_WINDOWS_CHARS:
            cleaned_chars.append("_")
        else:
            cleaned_chars.append(char)
    cleaned = "".join(cleaned_chars).rstrip(" .")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = fallback
    if cleaned.split(".", 1)[0].upper() in _RESERVED_WINDOWS_NAMES:
        cleaned = "_" + cleaned
    if len(cleaned) > _MAX_FILE_NAME_CHARS:
        stem, dot, suffix = cleaned.rpartition(".")
        keep_suffix = f".{suffix}" if dot and len(suffix) <= 32 else ""
        stem_part = cleaned[: _MAX_FILE_NAME_CHARS - len(keep_suffix)]
        cleaned = (stem_part or "download") + keep_suffix
    return cleaned


def validate_public_file_name(name: Any) -> str:
    """校验公开头和清单中的显示文件名（不能是路径或控制字符序列）。"""
    if not isinstance(name, str):
        raise ABEValidationError("公开文件名称必须是 str。")
    normalized = unicodedata.normalize("NFC", name)
    if not normalized or normalized in {".", ".."}:
        raise ABEValidationError("公开文件名称不能为空或为 . / ..。")
    if "/" in normalized or "\\" in normalized:
        raise ABEValidationError("公开文件名称不能包含路径分隔符。")
    if any(ord(char) < 32 for char in normalized):
        raise ABEValidationError("公开文件名称不能包含控制字符。")
    if "\x00" in normalized:
        raise ABEValidationError("公开文件名称不能包含 NUL。")
    if len(normalized) > _MAX_FILE_NAME_CHARS:
        raise ABEValidationError("公开文件名称超过长度限制。")
    return normalized


def choose_padded_size(
    original_size: int,
    *,
    buckets: tuple[int, ...] = PADDING_BUCKETS,
) -> int:
    """选择不小于原文件大小的填充桶。"""
    size = _validate_int(original_size, "文件大小")
    if not buckets:
        raise ABEValidationError("填充桶配置不能为空。")
    ordered = tuple(sorted(_validate_int(bucket, "填充桶", minimum=1) for bucket in buckets))
    for bucket in ordered:
        if size <= bucket:
            return bucket
    largest = ordered[-1]
    return ((size + largest - 1) // largest) * largest


@dataclass(frozen=True, slots=True)
class FilePlan:
    """文件分块与填充计划（不含文件内容）。"""

    original_size: int
    padded_size: int
    chunk_size: int
    chunk_count: int

    def __post_init__(self) -> None:
        _validate_int(self.original_size, "原始文件大小")
        _validate_int(self.padded_size, "填充后大小")
        chunk_size = _validate_int(self.chunk_size, "分块大小", minimum=1)
        chunk_count = _validate_int(self.chunk_count, "分块数量", minimum=1)
        if self.padded_size < self.original_size:
            raise ABEValidationError("填充后大小不能小于原始文件大小。")
        expected = max(1, (self.padded_size + chunk_size - 1) // chunk_size)
        if chunk_count != expected:
            raise ABEValidationError("分块数量与填充后大小不一致。")

    def chunk_plaintext_size(self, index: int) -> int:
        _validate_int(index, "分块索引")
        if index >= self.chunk_count:
            raise ABEValidationError("分块索引越界。")
        return min(self.chunk_size, self.padded_size - index * self.chunk_size)

    def chunk_ciphertext_size(self, index: int) -> int:
        return self.chunk_plaintext_size(index) + TAG_BYTES

    @property
    def ciphertext_size(self) -> int:
        """文件分块节的总字节数（各块密文 + GCM 标签）。"""
        return self.padded_size + self.chunk_count * TAG_BYTES


def plan_file(
    original_size: int,
    *,
    chunk_size: int = CHUNK_SIZE,
    buckets: tuple[int, ...] = PADDING_BUCKETS,
) -> FilePlan:
    padded = choose_padded_size(original_size, buckets=buckets)
    chunk = _validate_int(chunk_size, "分块大小", minimum=1)
    return FilePlan(
        original_size=original_size,
        padded_size=padded,
        chunk_size=chunk,
        chunk_count=max(1, (padded + chunk - 1) // chunk),
    )


def file_sha256(path: str | Path) -> str:
    target = Path(path)
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        while True:
            block = handle.read(CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def file_size(path: str | Path) -> int:
    return Path(path).stat().st_size


def build_manifest(
    *,
    file_name: str,
    original_size: int,
    file_sha256_hex: str,
    plan: FilePlan,
    created_at: str,
) -> dict[str, Any]:
    """构造加密清单；所有字段写入 AES-GCM 密文，不进入公开头。"""
    name = validate_public_file_name(file_name)
    _validate_int(original_size, "原始文件大小")
    if not isinstance(plan, FilePlan) or plan.original_size != original_size:
        raise ABEValidationError("清单与原文件大小计划不一致。")
    digest = _validate_digest_hex(file_sha256_hex, "文件 SHA-256")
    if not isinstance(created_at, str) or not created_at.strip():
        raise ABEValidationError("清单创建时间不能为空。")
    return {
        "format": MANIFEST_FORMAT,
        "version": MANIFEST_FORMAT_VERSION,
        "file_name": name,
        "original_size": plan.original_size,
        "sha256": digest,
        "chunk_size": plan.chunk_size,
        "chunk_count": plan.chunk_count,
        "padded_size": plan.padded_size,
        "padding": "zeros",
        "created_at": created_at,
    }


_MANIFEST_BASE_KEYS = {
    "format",
    "version",
    "file_name",
    "original_size",
    "sha256",
    "chunk_size",
    "chunk_count",
    "padded_size",
    "padding",
    "created_at",
}
_SIGNATURE_KEYS = {"algorithm", "key_id", "public_key_pem", "value"}
_SIGNED_MANIFEST_KEYS = _MANIFEST_BASE_KEYS | {"schema_sha256", "signature"}


def _validate_manifest(data: Any) -> dict[str, Any]:
    # 本函数只校验清单的结构和公开字段；v2 的 RSA-PSS 签名需由调用方在拿到
    # 公开头摘要和 ABE 密文摘要后用 verify_package_signature 校验。
    if not isinstance(data, dict):
        raise ABEHybridError("加密清单不是 JSON 对象。")
    version = data.get("version")
    required = _MANIFEST_BASE_KEYS if version == MANIFEST_FORMAT_VERSION else (
        _SIGNED_MANIFEST_KEYS if version == SIGNED_MANIFEST_FORMAT_VERSION else None
    )
    if required is None:
        raise ABEHybridError("加密清单版本不受支持。")
    if set(data) != required:
        raise ABEHybridError("加密清单包含缺少或未知字段。")
    if data.get("format") != MANIFEST_FORMAT:
        raise ABEHybridError("加密清单格式标识不匹配。")
    if version == SIGNED_MANIFEST_FORMAT_VERSION:
        _validate_digest_hex(data.get("schema_sha256"), "清单 schema SHA-256")
        signature = data.get("signature")
        if not isinstance(signature, dict) or set(signature) != _SIGNATURE_KEYS:
            raise ABEHybridError("加密清单的签名对象字段不合法。")
        if signature.get("algorithm") != SIGNATURE_ALGORITHM:
            raise ABEHybridError("加密清单的签名算法不受支持。")
        _validate_digest_hex(signature.get("key_id"), "清单签名者指纹")
        if not isinstance(signature.get("public_key_pem"), str) or not signature[
            "public_key_pem"
        ].strip():
            raise ABEHybridError("加密清单的签名者公钥不合法。")
        value = signature.get("value")
        if not isinstance(value, str) or not value:
            raise ABEHybridError("加密清单缺少有效签名。")
        try:
            base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ABEHybridError("加密清单的签名编码不合法。") from exc
    validate_public_file_name(data.get("file_name"))
    _validate_int(data.get("original_size"), "清单原文件大小")
    digest = _validate_digest_hex(data.get("sha256"), "清单文件 SHA-256")
    chunk_size = _validate_int(data.get("chunk_size"), "清单分块大小", minimum=1)
    chunk_count = _validate_int(data.get("chunk_count"), "清单分块数量", minimum=1)
    padded_size = _validate_int(data.get("padded_size"), "清单填充后大小")
    if chunk_size != CHUNK_SIZE:
        raise ABEHybridError("加密清单使用了不支持的分块大小。")
    if padded_size < data["original_size"]:
        raise ABEHybridError("加密清单的填充后大小小于原始大小。")
    expected_count = max(1, (padded_size + chunk_size - 1) // chunk_size)
    if chunk_count != expected_count:
        raise ABEHybridError("加密清单的分块数量与填充后大小不一致。")
    if data.get("padding") != "zeros":
        raise ABEHybridError("加密清单填充方式不受支持。")
    if not isinstance(data.get("created_at"), str):
        raise ABEHybridError("加密清单创建时间格式错误。")
    return data


def validate_manifest(data: Any) -> dict[str, Any]:
    """校验清单结构，并把底层字段错误统一转换为 :class:`ABEHybridError`。

    对 v2 清单，本函数不验证 RSA-PSS 签名本身；解密路径必须额外调用
    :func:`campus_file_verify.abe.package_signature.verify_package_signature`。
    """
    try:
        return _validate_manifest(data)
    except ABEHybridError:
        raise
    except ABEValidationError as exc:
        raise ABEHybridError(str(exc)) from exc


def manifest_to_bytes(manifest: dict[str, Any]) -> bytes:
    """清单明文使用规范化 JSON 编码。"""
    validate_manifest(manifest)
    return json.dumps(
        manifest,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def manifest_ciphertext_length(manifest: dict[str, Any]) -> int:
    return len(manifest_to_bytes(manifest)) + TAG_BYTES


def plan_from_manifest(manifest: dict[str, Any]) -> FilePlan:
    validate_manifest(manifest)
    return FilePlan(
        original_size=manifest["original_size"],
        padded_size=manifest["padded_size"],
        chunk_size=manifest["chunk_size"],
        chunk_count=manifest["chunk_count"],
    )


def derive_hybrid_keys(
    message: GT,
    package_id: bytes,
) -> tuple[bytes, bytes]:
    """从 ABE 消息 M 与公开 package_id 派生文件/清单密钥。"""
    if not isinstance(message, GT) or gt_is_zero(message):
        raise ABEValidationError("ABE 消息必须是有效且非零的 GT 元素。")
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    ikm = serialize_gt(message)
    file_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=package,
        info=_HKDF_FILE_INFO,
    ).derive(ikm)
    manifest_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=package,
        info=_HKDF_MANIFEST_INFO,
    ).derive(ikm)
    return file_key, manifest_key


def derive_nonce(package_id: bytes, purpose: bytes, index: int) -> bytes:
    """由包 ID、用途标签与块索引确定性派生 96-bit GCM nonce。"""
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    if not isinstance(purpose, bytes) or not purpose:
        raise ABEValidationError("nonce 用途标签不能为空。")
    _validate_int(index, "nonce 块索引")
    material = (
        _NONCE_LABEL
        + b"\0"
        + purpose
        + b"\0"
        + package
        + index.to_bytes(8, "big")
    )
    return hashlib.sha256(material).digest()[:NONCE_BYTES]


def manifest_aad(public_header_digest: bytes) -> bytes:
    return _MANIFEST_AAD_LABEL + _validate_bytes(
        public_header_digest, 32, "公开头摘要"
    )


def file_chunk_aad(
    public_header_digest: bytes,
    index: int,
    total_chunks: int,
) -> bytes:
    digest = _validate_bytes(public_header_digest, 32, "公开头摘要")
    _validate_int(index, "块索引")
    _validate_int(total_chunks, "总块数", minimum=1)
    if index >= total_chunks:
        raise ABEValidationError("块索引不能超过总块数。")
    return (
        _FILE_AAD_LABEL
        + digest
        + index.to_bytes(8, "big")
        + total_chunks.to_bytes(8, "big")
    )


def encrypt_manifest(
    manifest: dict[str, Any],
    manifest_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
) -> bytes:
    key = _validate_key_bytes(manifest_key, "清单密钥")
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    plaintext = manifest_to_bytes(manifest)
    nonce = derive_nonce(package, b"manifest", 0)
    return AESGCM(key).encrypt(
        nonce,
        plaintext,
        manifest_aad(public_header_digest),
    )


def decrypt_manifest(
    ciphertext: bytes,
    manifest_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
) -> dict[str, Any]:
    key = _validate_key_bytes(manifest_key, "清单密钥")
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise ABEHybridError("加密清单必须是字节串。")
    raw = bytes(ciphertext)
    if len(raw) > MAX_MANIFEST_BYTES + TAG_BYTES:
        raise ABEHybridError("加密清单超过大小限制。")
    nonce = derive_nonce(package, b"manifest", 0)
    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            raw,
            manifest_aad(public_header_digest),
        )
    except InvalidTag as exc:
        raise ABEHybridError("无法认证加密清单。") from exc
    if len(plaintext) > MAX_MANIFEST_BYTES:
        raise ABEHybridError("清单明文超过大小限制。")
    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEHybridError("清单明文不是有效 JSON。") from exc
    return validate_manifest(parsed)


def _iter_padded_chunks(
    source_path: Path,
    plan: FilePlan,
) -> Iterator[tuple[int, bytes]]:
    # 使用 yield 保证大文件按块读取，不一次载入内存。
    size = source_path.stat().st_size
    if size != plan.original_size:
        raise ABEHybridError("发布前原文件大小发生变化。")
    with source_path.open("rb") as handle:
        for index in range(plan.chunk_count):
            start = index * plan.chunk_size
            length = plan.chunk_plaintext_size(index)
            chunk = bytearray(length)
            if start < plan.original_size:
                handle.seek(start)
                wanted = min(length, plan.original_size - start)
                data = handle.read(wanted)
                if len(data) != wanted:
                    raise ABEHybridError("读取原文件时遇到提前结束。")
                chunk[:wanted] = data
            yield index, bytes(chunk)


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    _validate_int(count, "读取字节数")
    remaining = count
    pieces: list[bytes] = []
    while remaining:
        block = stream.read(remaining)
        if not block:
            raise ABEHybridError("密文块提前结束。")
        pieces.append(block)
        remaining -= len(block)
    return b"".join(pieces)


def encrypt_file_chunks(
    source_path: str | Path,
    sink: BinaryIO,
    file_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
    plan: FilePlan,
    *,
    progress: ProgressCallback | None = None,
) -> str:
    """把原文件填充、分块加密并写入 ``sink``（当前位置开始）。

    返回实际读入并加密的原文件部分 SHA-256。发布方可将其与清单中的摘要
    比较，发现发布过程中源文件发生变化时拒绝提交临时包。
    """
    key = _validate_key_bytes(file_key, "文件密钥")
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    digest = _validate_bytes(public_header_digest, 32, "公开头摘要")
    if not isinstance(plan, FilePlan):
        raise ABEValidationError("文件计划类型错误。")
    source = Path(source_path)
    aesgcm = AESGCM(key)
    original_digest = hashlib.sha256()
    for index, plaintext in _iter_padded_chunks(source, plan):
        chunk_start = index * plan.chunk_size
        original_part = max(0, min(len(plaintext), plan.original_size - chunk_start))
        if original_part:
            original_digest.update(plaintext[:original_part])
        nonce = derive_nonce(package, b"file", index)
        ciphertext = aesgcm.encrypt(
            nonce,
            plaintext,
            file_chunk_aad(digest, index, plan.chunk_count),
        )
        sink.write(ciphertext)
        if progress is not None:
            progress(index + 1, plan.chunk_count)
    return original_digest.hexdigest()


def process_file_chunks(
    stream: BinaryIO,
    file_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
    plan: FilePlan,
    expected_sha256: str,
    *,
    output: BinaryIO | None = None,
    progress: ProgressCallback | None = None,
) -> str:
    """从已定位的流中读取全部文件块，认证并按需写出原文件内容。

    ``output`` 为 ``None`` 时只验证并计算原文件 SHA-256；验证通过后才允许
    调用方进行第二遍写入。本函数本身不在磁盘中创建临时明文。
    """
    key = _validate_key_bytes(file_key, "文件密钥")
    package = _validate_bytes(package_id, PACKAGE_ID_BYTES, "包 ID")
    digest = _validate_bytes(public_header_digest, 32, "公开头摘要")
    expected = _validate_digest_hex(expected_sha256, "原文件 SHA-256")
    if not isinstance(plan, FilePlan):
        raise ABEValidationError("文件计划类型错误。")
    aesgcm = AESGCM(key)
    original_digest = hashlib.sha256()

    for index in range(plan.chunk_count):
        expected_plain_length = plan.chunk_plaintext_size(index)
        ciphertext = _read_exact(stream, expected_plain_length + TAG_BYTES)
        nonce = derive_nonce(package, b"file", index)
        try:
            plaintext = aesgcm.decrypt(
                nonce,
                ciphertext,
                file_chunk_aad(digest, index, plan.chunk_count),
            )
        except InvalidTag as exc:
            raise ABEHybridError("文件块认证失败。") from exc
        if len(plaintext) != expected_plain_length:
            raise ABEHybridError("文件块明文长度与清单不一致。")
        chunk_start = index * plan.chunk_size
        original_part = max(0, min(len(plaintext), plan.original_size - chunk_start))
        if original_part:
            original_digest.update(plaintext[:original_part])
            if output is not None:
                output.write(plaintext[:original_part])
        if progress is not None:
            progress(index + 1, plan.chunk_count)

    actual = original_digest.hexdigest()
    if actual != expected:
        raise ABEHybridError("恢复文件摘要与加密清单不一致。")
    return actual


def verify_file_chunks(
    stream: BinaryIO,
    file_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
    plan: FilePlan,
    expected_sha256: str,
    *,
    progress: ProgressCallback | None = None,
) -> str:
    return process_file_chunks(
        stream,
        file_key,
        package_id,
        public_header_digest,
        plan,
        expected_sha256,
        progress=progress,
    )


def decrypt_file_chunks_to_stream(
    stream: BinaryIO,
    file_key: bytes,
    package_id: bytes,
    public_header_digest: bytes,
    plan: FilePlan,
    expected_sha256: str,
    output: BinaryIO,
    *,
    progress: ProgressCallback | None = None,
) -> str:
    return process_file_chunks(
        stream,
        file_key,
        package_id,
        public_header_digest,
        plan,
        expected_sha256,
        output=output,
        progress=progress,
    )


__all__ = [
    "CHUNK_SIZE",
    "PADDING_BUCKETS",
    "MAX_PADDING_BUCKET",
    "MANIFEST_FORMAT",
    "MANIFEST_FORMAT_VERSION",
    "SIGNED_MANIFEST_FORMAT_VERSION",
    "SIGNATURE_ALGORITHM",
    "TAG_BYTES",
    "NONCE_BYTES",
    "PACKAGE_ID_BYTES",
    "FilePlan",
    "ProgressCallback",
    "new_package_id",
    "sanitize_file_name",
    "validate_public_file_name",
    "choose_padded_size",
    "plan_file",
    "file_sha256",
    "file_size",
    "build_manifest",
    "validate_manifest",
    "manifest_to_bytes",
    "manifest_ciphertext_length",
    "plan_from_manifest",
    "derive_hybrid_keys",
    "derive_nonce",
    "manifest_aad",
    "file_chunk_aad",
    "encrypt_manifest",
    "decrypt_manifest",
    "encrypt_file_chunks",
    "process_file_chunks",
    "verify_file_chunks",
    "decrypt_file_chunks_to_stream",
]
