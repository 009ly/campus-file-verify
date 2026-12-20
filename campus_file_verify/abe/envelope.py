"""密文包公开头、二进制分节、ABE 密文编码与原子发布。

文件布局::

    MAGIC (6 bytes) || u32 header_length || canonical JSON header || sections

分节顺序固定为 ``abe_ciphertext``、``encrypted_manifest``、``file_chunks``。
公开头只包含计划 §4.4 白名单字段；所有文件、清单和 ABE 密文均放在分节中。
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .errors import ABEEnvelopeError, ABEValidationError
from .hybrid import validate_public_file_name
from .kpabe import CiphertextBlocks, SUITE_ID
from .pairing import (
    G1,
    G1_BYTES,
    G2,
    G2_BYTES,
    GT,
    GT_BYTES,
    deserialize_g1,
    deserialize_g2,
    deserialize_gt,
    serialize_g1,
    serialize_g2,
    serialize_gt,
)
from .schema import normalize_text

ENVELOPE_FORMAT = "cfv-abe-envelope"
ENVELOPE_FORMAT_VERSION = 1
SUITE = SUITE_ID
MAGIC = b"CFVABE"
HEADER_LENGTH_BYTES = 4
MAX_HEADER_BYTES = 64 * 1024
ENVELOPE_SUFFIX = ".cfvabe"
SECTION_NAMES = ("abe_ciphertext", "encrypted_manifest", "file_chunks")

ABE_CIPHERTEXT_FORMAT_VERSION = 1
_MAX_ATTRIBUTE_COUNT = 2048
_ELEMENT_LENGTH_BYTES = 2

_HEADER_KEYS = {
    "format",
    "version",
    "suite",
    "params_id",
    "schema_version",
    "package_id",
    "file_name",
    "required_attribute_names",
    "sections",
}
_SECTION_KEYS = set(SECTION_NAMES)


def _canonical_json(data: Any) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _validate_hex(value: Any, length: int, label: str) -> str:
    if not isinstance(value, str) or len(value) != length:
        raise ABEEnvelopeError(f"{label}必须是 {length} 位小写十六进制字符串。")
    if any(char not in "0123456789abcdef" for char in value):
        raise ABEEnvelopeError(f"{label}必须是 {length} 位小写十六进制字符串。")
    return value


def _validate_positive_int(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ABEEnvelopeError(f"{label}必须是正整数。")
    return value


@dataclass(frozen=True, slots=True)
class SectionRange:
    """分节相对于 payload 起点的范围。"""

    offset: int
    length: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.offset, int)
            or isinstance(self.offset, bool)
            or self.offset < 0
        ):
            raise ABEEnvelopeError("分节 offset 必须是非负整数。")
        if (
            not isinstance(self.length, int)
            or isinstance(self.length, bool)
            or self.length < 1
        ):
            raise ABEEnvelopeError("分节 length 必须是正整数。")


@dataclass(frozen=True, slots=True)
class EnvelopeHeader:
    """公开头白名单字段；所有字段都会进入公开头 AEAD 绑定摘要。"""

    params_id: str
    schema_version: int
    package_id: str
    file_name: str
    required_attribute_names: tuple[str, ...]
    abe_ciphertext: SectionRange
    encrypted_manifest: SectionRange
    file_chunks: SectionRange
    version: int = ENVELOPE_FORMAT_VERSION
    suite: str = SUITE

    def __post_init__(self) -> None:
        _validate_hex(self.params_id, 64, "参数指纹")
        _validate_positive_int(self.schema_version, "属性字典版本")
        _validate_hex(self.package_id, 32, "包 ID")
        if self.version != ENVELOPE_FORMAT_VERSION:
            raise ABEEnvelopeError("不支持的密文包格式版本。")
        if self.suite != SUITE:
            raise ABEEnvelopeError("不支持的 ABE 套件。")
        try:
            file_name = validate_public_file_name(self.file_name)
        except ABEValidationError as exc:
            raise ABEEnvelopeError("公开文件名称不合法。") from exc
        object.__setattr__(self, "file_name", file_name)

        if not isinstance(self.required_attribute_names, (tuple, list)):
            raise ABEEnvelopeError("公开属性名称必须是字符串序列。")
        names = tuple(self.required_attribute_names)
        if any(not isinstance(name, str) for name in names):
            raise ABEEnvelopeError("公开属性名称必须是字符串。")
        normalized_names: list[str] = []
        for name in names:
            if not name.strip() or "\x00" in name:
                raise ABEEnvelopeError("公开属性名称不能为空或包含 NUL。")
            normalized_names.append(normalize_text(name))
        if len(set(normalized_names)) != len(normalized_names):
            raise ABEEnvelopeError("公开属性名称不能重复。")
        object.__setattr__(self, "required_attribute_names", tuple(normalized_names))

        for name in ("abe_ciphertext", "encrypted_manifest", "file_chunks"):
            if not isinstance(getattr(self, name), SectionRange):
                raise ABEEnvelopeError(f"分节 {name} 类型错误。")
        if self.abe_ciphertext.offset != 0:
            raise ABEEnvelopeError("ABE 密文分节必须从 payload 起点开始。")
        if (
            self.encrypted_manifest.offset
            != self.abe_ciphertext.offset + self.abe_ciphertext.length
        ):
            raise ABEEnvelopeError("清单分节必须紧随 ABE 密文分节。")
        if (
            self.file_chunks.offset
            != self.encrypted_manifest.offset + self.encrypted_manifest.length
        ):
            raise ABEEnvelopeError("文件分节必须紧随加密清单分节。")

    @property
    def package_id_bytes(self) -> bytes:
        return bytes.fromhex(self.package_id)

    @property
    def payload_length(self) -> int:
        return self.file_chunks.offset + self.file_chunks.length

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": ENVELOPE_FORMAT,
            "version": self.version,
            "suite": self.suite,
            "params_id": self.params_id,
            "schema_version": self.schema_version,
            "package_id": self.package_id,
            "file_name": self.file_name,
            "required_attribute_names": list(self.required_attribute_names),
            "sections": {
                "abe_ciphertext": {
                    "offset": self.abe_ciphertext.offset,
                    "length": self.abe_ciphertext.length,
                },
                "encrypted_manifest": {
                    "offset": self.encrypted_manifest.offset,
                    "length": self.encrypted_manifest.length,
                },
                "file_chunks": {
                    "offset": self.file_chunks.offset,
                    "length": self.file_chunks.length,
                },
            },
        }

    def to_bytes(self) -> bytes:
        payload = _canonical_json(self.to_dict())
        if not payload or len(payload) > MAX_HEADER_BYTES:
            raise ABEEnvelopeError("公开头超过大小限制。")
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> "EnvelopeHeader":
        if not isinstance(data, Mapping):
            raise ABEEnvelopeError("公开头必须是 JSON 对象。")
        if set(data) != _HEADER_KEYS:
            raise ABEEnvelopeError("公开头包含缺少或未知字段。")
        if data.get("format") != ENVELOPE_FORMAT:
            raise ABEEnvelopeError("密文包格式标识不匹配。")
        sections = data.get("sections")
        if not isinstance(sections, Mapping) or set(sections) != _SECTION_KEYS:
            raise ABEEnvelopeError("公开头 sections 字段不合法。")
        parsed_sections: dict[str, SectionRange] = {}
        for name in SECTION_NAMES:
            item = sections.get(name)
            if not isinstance(item, Mapping) or set(item) != {"offset", "length"}:
                raise ABEEnvelopeError(f"公开头分节 {name} 字段不合法。")
            parsed_sections[name] = SectionRange(item.get("offset"), item.get("length"))
        required_names = data.get("required_attribute_names")
        if not isinstance(required_names, list):
            raise ABEEnvelopeError("公开属性名称必须是数组。")
        return cls(
            params_id=data.get("params_id"),
            schema_version=data.get("schema_version"),
            package_id=data.get("package_id"),
            file_name=data.get("file_name"),
            required_attribute_names=tuple(required_names),
            abe_ciphertext=parsed_sections["abe_ciphertext"],
            encrypted_manifest=parsed_sections["encrypted_manifest"],
            file_chunks=parsed_sections["file_chunks"],
            version=data.get("version"),
            suite=data.get("suite"),
        )


@dataclass(frozen=True, slots=True)
class ParsedEnvelope:
    """已读取并校验结构的密文包公开头（未做密码学解密）。"""

    path: Path
    header: EnvelopeHeader
    header_bytes: bytes
    header_digest: bytes
    payload_offset: int
    total_size: int

    def section(self, name: str) -> SectionRange:
        if name not in SECTION_NAMES:
            raise ABEEnvelopeError("未知分节名称。")
        return getattr(self.header, name)


def compute_header_digest(header_bytes: bytes) -> bytes:
    """公开头摘要；清单和文件块 AAD 绑定该值。"""
    if not isinstance(header_bytes, (bytes, bytearray)):
        raise ABEEnvelopeError("公开头字节必须是 bytes。")
    return hashlib.sha256(bytes(header_bytes)).digest()


def parse_header_bytes(header_bytes: bytes) -> EnvelopeHeader:
    if not isinstance(header_bytes, (bytes, bytearray)):
        raise ABEEnvelopeError("公开头字节必须是 bytes。")
    raw = bytes(header_bytes)
    if not raw or len(raw) > MAX_HEADER_BYTES:
        raise ABEEnvelopeError("公开头长度不合法。")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEEnvelopeError("公开头不是有效 UTF-8 JSON。") from exc
    try:
        header = EnvelopeHeader.from_dict(parsed)
    except (ABEEnvelopeError, ABEValidationError, TypeError, ValueError) as exc:
        raise ABEEnvelopeError("公开头字段不合法。") from exc
    if header.to_bytes() != raw:
        raise ABEEnvelopeError("公开头不是规范编码。")
    return header


def read_header(path: str | Path) -> ParsedEnvelope:
    """仅读取公开头并校验文件结构与分节总长度。"""
    target = Path(path).expanduser().resolve()
    try:
        total_size = target.stat().st_size
        with target.open("rb") as handle:
            magic = handle.read(len(MAGIC))
            if magic != MAGIC:
                raise ABEEnvelopeError("密文包魔数不匹配。")
            length_bytes = handle.read(HEADER_LENGTH_BYTES)
            if len(length_bytes) != HEADER_LENGTH_BYTES:
                raise ABEEnvelopeError("密文包公开头长度缺失。")
            header_length = struct.unpack(">I", length_bytes)[0]
            if header_length < 1 or header_length > MAX_HEADER_BYTES:
                raise ABEEnvelopeError("密文包公开头长度不合法。")
            header_bytes = handle.read(header_length)
            if len(header_bytes) != header_length:
                raise ABEEnvelopeError("密文包公开头被截断。")
    except OSError as exc:
        raise ABEEnvelopeError("无法读取密文包公开头。") from exc
    header = parse_header_bytes(header_bytes)
    payload_offset = len(MAGIC) + HEADER_LENGTH_BYTES + header_length
    if total_size != payload_offset + header.payload_length:
        raise ABEEnvelopeError("密文包总长度与公开头分节不一致。")
    return ParsedEnvelope(
        path=target,
        header=header,
        header_bytes=header_bytes,
        header_digest=compute_header_digest(header_bytes),
        payload_offset=payload_offset,
        total_size=total_size,
    )


def read_section(path: str | Path, parsed: ParsedEnvelope, name: str) -> bytes:
    """读取一个非流式分节的全部字节。"""
    if not isinstance(parsed, ParsedEnvelope):
        raise ABEEnvelopeError("parsed 参数类型错误。")
    section_range = parsed.section(name)
    target = Path(path)
    try:
        with target.open("rb") as handle:
            handle.seek(parsed.payload_offset + section_range.offset)
            raw = handle.read(section_range.length)
    except OSError as exc:
        raise ABEEnvelopeError("无法读取密文包分节。") from exc
    if len(raw) != section_range.length:
        raise ABEEnvelopeError("密文包分节被截断。")
    return raw


def serialize_abe_ciphertext(blocks: CiphertextBlocks) -> bytes:
    """把 ABE 密文分量编码为独立的、带版本的分节字节。"""
    if not isinstance(blocks, CiphertextBlocks):
        raise ABEValidationError("ABE 密文分量类型错误。")
    if not isinstance(blocks.ct1, tuple):
        raise ABEValidationError("ABE 密文 ct1 必须是 tuple。")
    if not 1 <= len(blocks.ct1) <= _MAX_ATTRIBUTE_COUNT:
        raise ABEValidationError("ABE 密文属性分量数量不合法。")
    if any(not isinstance(value, G1) for value in blocks.ct1):
        raise ABEValidationError("ABE 密文 ct1 必须是 G1 元素。")
    if not isinstance(blocks.ct2, G2) or not isinstance(blocks.ct3, G2):
        raise ABEValidationError("ABE 密文 ct2/ct3 必须是 G2 元素。")
    if not isinstance(blocks.ct4, G2) or not isinstance(blocks.ct5, GT):
        raise ABEValidationError("ABE 密文 ct4/ct5 类型错误。")

    parts: list[bytes] = [
        struct.pack(">BI", ABE_CIPHERTEXT_FORMAT_VERSION, len(blocks.ct1))
    ]
    for point in blocks.ct1:
        raw = serialize_g1(point)
        parts.append(struct.pack(">H", len(raw)) + raw)
    for point in (blocks.ct2, blocks.ct3, blocks.ct4):
        raw = serialize_g2(point)
        parts.append(struct.pack(">H", len(raw)) + raw)
    ct5 = serialize_gt(blocks.ct5)
    parts.append(struct.pack(">H", len(ct5)) + ct5)
    return b"".join(parts)


def _read_abe_element(
    data: bytes,
    position: int,
    expected_length: int,
    label: str,
) -> tuple[bytes, int]:
    if position + _ELEMENT_LENGTH_BYTES > len(data):
        raise ABEEnvelopeError(f"ABE 密文 {label} 长度前缀缺失。")
    length = struct.unpack_from(">H", data, position)[0]
    position += _ELEMENT_LENGTH_BYTES
    if length != expected_length:
        raise ABEEnvelopeError(f"ABE 密文 {label} 编码长度不合法。")
    if position + length > len(data):
        raise ABEEnvelopeError(f"ABE 密文 {label} 被截断。")
    return data[position : position + length], position + length


def deserialize_abe_ciphertext(data: bytes) -> CiphertextBlocks:
    if not isinstance(data, (bytes, bytearray)):
        raise ABEEnvelopeError("ABE 密文分节必须是字节串。")
    raw = bytes(data)
    if len(raw) < 5:
        raise ABEEnvelopeError("ABE 密文分节过短。")
    version, count = struct.unpack_from(">BI", raw, 0)
    if version != ABE_CIPHERTEXT_FORMAT_VERSION:
        raise ABEEnvelopeError("ABE 密文版本不受支持。")
    if not 1 <= count <= _MAX_ATTRIBUTE_COUNT:
        raise ABEEnvelopeError("ABE 密文属性分量数量不合法。")
    position = 5
    ct1: list[G1] = []
    for _ in range(count):
        element, position = _read_abe_element(raw, position, G1_BYTES, "ct1")
        try:
            ct1.append(deserialize_g1(element))
        except Exception as exc:
            raise ABEEnvelopeError("ABE 密文 ct1 群元素非法。") from exc
    g2_values: list[G2] = []
    for label in ("ct2", "ct3", "ct4"):
        element, position = _read_abe_element(raw, position, G2_BYTES, label)
        try:
            g2_values.append(deserialize_g2(element))
        except Exception as exc:
            raise ABEEnvelopeError(f"ABE 密文 {label} 群元素非法。") from exc
    ct5_raw, position = _read_abe_element(raw, position, GT_BYTES, "ct5")
    if position != len(raw):
        raise ABEEnvelopeError("ABE 密文分节末尾存在多余字节。")
    try:
        ct5 = deserialize_gt(ct5_raw)
    except Exception as exc:
        raise ABEEnvelopeError("ABE 密文 ct5 群元素非法。") from exc
    return CiphertextBlocks(
        ct1=tuple(ct1),
        ct2=g2_values[0],
        ct3=g2_values[1],
        ct4=g2_values[2],
        ct5=ct5,
    )


def write_envelope(
    path: str | Path,
    header: EnvelopeHeader,
    abe_ciphertext_bytes: bytes,
    manifest_ciphertext_bytes: bytes,
    write_file_chunks: Callable[[BinaryIO], None],
    *,
    overwrite: bool = False,
) -> Path:
    """按固定分节顺序原子写入密文包。

    ``write_file_chunks`` 在临时文件已经写入公开头和前两个分节后被调用，
    应恰好写入 ``header.file_chunks.length`` 字节。任何异常都会删除临时
    文件；目标文件默认不允许被覆盖。
    """
    if not isinstance(header, EnvelopeHeader):
        raise ABEEnvelopeError("header 参数类型错误。")
    if not isinstance(abe_ciphertext_bytes, (bytes, bytearray)):
        raise ABEEnvelopeError("ABE 密文分节必须是字节串。")
    if not isinstance(manifest_ciphertext_bytes, (bytes, bytearray)):
        raise ABEEnvelopeError("加密清单分节必须是字节串。")
    abe_raw = bytes(abe_ciphertext_bytes)
    manifest_raw = bytes(manifest_ciphertext_bytes)
    if len(abe_raw) != header.abe_ciphertext.length:
        raise ABEEnvelopeError("ABE 密文分节长度与公开头不一致。")
    if len(manifest_raw) != header.encrypted_manifest.length:
        raise ABEEnvelopeError("加密清单分节长度与公开头不一致。")

    target = Path(path).expanduser().resolve()
    if target.exists() and not overwrite:
        raise FileExistsError("目标密文包已存在，拒绝覆盖。")
    header_bytes = header.to_bytes()
    if len(header_bytes) > MAX_HEADER_BYTES:
        raise ABEEnvelopeError("公开头超过大小限制。")
    parent = target.parent
    if not parent.is_dir():
        raise FileNotFoundError("密文包目标目录不存在。")
    fd, temp_name = tempfile.mkstemp(
        dir=parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(MAGIC)
            handle.write(struct.pack(">I", len(header_bytes)))
            handle.write(header_bytes)
            handle.write(abe_raw)
            handle.write(manifest_raw)
            file_section_start = handle.tell()
            write_file_chunks(handle)
            file_section_length = handle.tell() - file_section_start
            if file_section_length != header.file_chunks.length:
                raise ABEEnvelopeError("文件分块分节写入长度与公开头不一致。")
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists() and not overwrite:
            raise FileExistsError("目标密文包已存在，拒绝覆盖。")
        os.replace(temp_path, target)
    except BaseException:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise
    return target


def list_envelope_paths(directory: str | Path) -> list[Path]:
    """列出目录中可扫描的密文包；忽略临时文件和非 .cfvabe 文件。"""
    root = Path(directory)
    if not root.is_dir():
        raise FileNotFoundError("分发目录不存在。")
    return sorted(
        (
            item
            for item in root.iterdir()
            if item.is_file() and item.suffix == ENVELOPE_SUFFIX
        ),
        key=lambda item: item.name,
    )


__all__ = [
    "ENVELOPE_FORMAT",
    "ENVELOPE_FORMAT_VERSION",
    "SUITE",
    "MAGIC",
    "ENVELOPE_SUFFIX",
    "MAX_HEADER_BYTES",
    "ABE_CIPHERTEXT_FORMAT_VERSION",
    "SectionRange",
    "EnvelopeHeader",
    "ParsedEnvelope",
    "compute_header_digest",
    "parse_header_bytes",
    "read_header",
    "read_section",
    "serialize_abe_ciphertext",
    "deserialize_abe_ciphertext",
    "write_envelope",
    "list_envelope_paths",
]
