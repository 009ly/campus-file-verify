"""属性、属性字典与发送条件模型。

本模块包含两类内容：

* 图 4 KP-ABE 的属性 ``Attribute``（名称 + 值）及无歧义编码；
* 面向业务层的 :class:`AttributeSchema`（版本化属性字典）和
  :class:`SenderCondition`（每个维度选择具体值或“不限”的合取条件）。

属性字典的维度顺序是密文属性集合、接收者策略分支和密文分量的共同顺序。
该顺序不能被 UI 或调用方重新排列，因此对跨进程的密文/密钥兼容性至关重要。
"""

from __future__ import annotations

import json
import os
import tempfile
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ABEValidationError, InvalidAttributeError

# 固定长度前缀：4 字节大端长度 + UTF-8 字节，避免 (name, value) 拼接歧义。
_FIELD_LENGTH_BYTES = 4

# 内部通配属性值。它绝不能出现在发送条件或属性字典的允许值中，也不公开。
ANY_VALUE = "__ANY__"

SCHEMA_FORMAT = "cfv-abe-schema"
SCHEMA_FORMAT_VERSION = 1
_MAX_SCHEMA_FILE_BYTES = 1024 * 1024


def normalize_text(text: str) -> str:
    """对文本做 Unicode NFC 规范化。"""
    if not isinstance(text, str):
        raise InvalidAttributeError("属性文本必须是 str。")
    return unicodedata.normalize("NFC", text)


def encode_text_field(text: str) -> bytes:
    """把单个字符串编码为可无歧义拼接的字节串。"""
    if not isinstance(text, str):
        raise InvalidAttributeError("属性文本必须是 str。")
    raw = normalize_text(text).encode("utf-8")
    return len(raw).to_bytes(_FIELD_LENGTH_BYTES, "big") + raw


@dataclass(frozen=True, slots=True)
class Attribute:
    """一个密码学属性。

    图 4 KP-ABE 把属性当作带结构的 ``(name, value)`` 对：``name`` 是属性
    名称，``value`` 是属性值。对于仅用于算法测试的无值属性，可以使用空
    字符串值；本模块的 ``AttributeSchema`` 为每个维度提供受控值。

    名称和值均做 NFC 规范化并拒绝空名称，避免同一逻辑属性因 Unicode
    分解形式或空名称产生歧义。
    """

    name: str
    value: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise InvalidAttributeError("属性名称必须是 str。")
        if not isinstance(self.value, str):
            raise InvalidAttributeError("属性值必须是 str。")
        name = normalize_text(self.name)
        value = normalize_text(self.value)
        if not name.strip():
            raise InvalidAttributeError("属性名称不能为空。")
        if "\x00" in name or "\x00" in value:
            raise InvalidAttributeError("属性名称或属性值不能包含 NUL 字符。")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "value", value)

    def canonical_bytes(self) -> bytes:
        """返回属性名称和值的无歧义字节编码。"""
        return encode_text_field(self.name) + encode_text_field(self.value)

    def __str__(self) -> str:
        if self.value == "":
            return self.name
        return f"{self.name}={self.value}"


def _normalize_schema_text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise InvalidAttributeError(f"{label}必须是 str。")
    normalized = normalize_text(value)
    if not normalized.strip():
        raise InvalidAttributeError(f"{label}不能为空。")
    if "\x00" in normalized:
        raise InvalidAttributeError(f"{label}不能包含 NUL 字符。")
    return normalized


@dataclass(frozen=True, slots=True)
class SchemaDimension:
    """一个属性维度及其允许值，顺序即公开/密文维度顺序。"""

    name: str
    values: tuple[str, ...]

    def __post_init__(self) -> None:
        name = _normalize_schema_text(self.name, "属性维度名称")
        if not isinstance(self.values, (tuple, list)):
            raise InvalidAttributeError("属性维度的允许值必须是字符串序列。")
        raw_values = tuple(self.values)
        values = tuple(
            _normalize_schema_text(value, f"属性“{name}”的允许值") for value in raw_values
        )
        if not values:
            raise InvalidAttributeError(f"属性维度“{name}”至少需要一个允许值。")
        if ANY_VALUE in values:
            raise InvalidAttributeError(
                f"属性维度“{name}”的允许值不能使用内部保留值 {ANY_VALUE!r}。"
            )
        if len(set(values)) != len(values):
            raise InvalidAttributeError(f"属性维度“{name}”包含重复的允许值。")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "values", values)

    def allows(self, value: str) -> bool:
        if not isinstance(value, str):
            return False
        return normalize_text(value) in self.values


@dataclass(frozen=True, slots=True)
class SenderSelection:
    """发送条件转换后的属性集合 S 和公开受限属性名称。"""

    schema_version: int
    attributes: tuple[Attribute, ...]
    restricted_names: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.schema_version, int)
            or isinstance(self.schema_version, bool)
            or self.schema_version <= 0
        ):
            raise ABEValidationError("发送选择的属性字典版本必须是正整数。")
        if not isinstance(self.attributes, tuple):
            raise ABEValidationError("发送选择的属性集合必须是 tuple。")
        if any(not isinstance(attribute, Attribute) for attribute in self.attributes):
            raise InvalidAttributeError("发送选择的属性集合只能包含 Attribute。")
        if not isinstance(self.restricted_names, tuple):
            raise ABEValidationError("公开属性名称必须是 tuple。")
        if any(not isinstance(name, str) or not name for name in self.restricted_names):
            raise ABEValidationError("公开属性名称必须是非空字符串。")
        if len(set(self.restricted_names)) != len(self.restricted_names):
            raise ABEValidationError("公开属性名称不能重复。")

        attributes_by_name = {attribute.name: attribute for attribute in self.attributes}
        if len(attributes_by_name) != len(self.attributes):
            raise ABEValidationError("发送选择的属性集合中每个维度只能出现一次。")
        if len(self.attributes) == 0:
            raise ABEValidationError("发送选择的属性集合不能为空。")
        restricted = set(self.restricted_names)
        for attribute in self.attributes:
            if attribute.name in restricted:
                if attribute.value == ANY_VALUE:
                    raise ABEValidationError("受限属性不能使用内部通配值。")
            elif attribute.value != ANY_VALUE:
                raise ABEValidationError(
                    "未公开的属性必须使用内部通配属性，避免属性值泄漏。"
                )
        if not restricted.issubset(attributes_by_name):
            raise ABEValidationError("公开属性名称必须出现在发送属性集合中。")

    @property
    def all_unrestricted(self) -> bool:
        return not self.restricted_names

    @property
    def attribute_names(self) -> tuple[str, ...]:
        return tuple(attribute.name for attribute in self.attributes)


@dataclass(frozen=True, slots=True)
class SenderCondition:
    """各属性维度取具体值或“不限”（None）的合取条件。

    ``values`` 的顺序必须与创建它的属性字典维度顺序一致。条件对象本身不
    保存属性值以外的公开元数据；发送者发布时，公开头只取受限名称。
    """

    schema_version: int
    values: tuple[str | None, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.schema_version, int)
            or isinstance(self.schema_version, bool)
            or self.schema_version <= 0
        ):
            raise ABEValidationError("发送条件的属性字典版本必须是正整数。")
        if not isinstance(self.values, tuple):
            raise ABEValidationError("发送条件必须以 tuple 保存各维度选择。")
        for value in self.values:
            if value is None:
                continue
            if not isinstance(value, str):
                raise InvalidAttributeError("发送条件值必须是 str 或 None。")
            if not value.strip():
                raise InvalidAttributeError("发送条件值不能为空。")
            if value == ANY_VALUE:
                raise InvalidAttributeError("发送条件不能直接选择内部通配值。")

    @classmethod
    def from_mapping(
        cls,
        schema: "AttributeSchema",
        selections: Mapping[str, str | None],
    ) -> "SenderCondition":
        """从各维度选择构造条件；未给出的维度按“不限”处理。"""
        if not isinstance(schema, AttributeSchema):
            raise ABEValidationError("发送条件需要 AttributeSchema。")
        if not isinstance(selections, Mapping):
            raise InvalidAttributeError("发送条件选择必须是名称到值/None 的映射。")
        return cls(
            schema_version=schema.version,
            values=schema._normalize_condition_values(selections),
        )

    @property
    def all_unrestricted(self) -> bool:
        return all(value is None for value in self.values)

    def to_selection(self, schema: "AttributeSchema") -> SenderSelection:
        """按属性字典顺序生成密文属性集合 S 与公开受限名称。"""
        if not isinstance(schema, AttributeSchema):
            raise ABEValidationError("发送条件需要 AttributeSchema。")
        if schema.version != self.schema_version:
            raise ABEValidationError(
                f"发送条件使用属性字典版本 {self.schema_version}，"
                f"当前属性字典版本为 {schema.version}。"
            )
        if len(self.values) != len(schema.dimensions):
            raise ABEValidationError("发送条件维度数与属性字典不一致。")
        attributes: list[Attribute] = []
        restricted: list[str] = []
        for dimension, value in zip(schema.dimensions, self.values):
            if value is None:
                attributes.append(Attribute(dimension.name, ANY_VALUE))
                continue
            normalized = normalize_text(value)
            if normalized == ANY_VALUE or normalized not in dimension.values:
                raise InvalidAttributeError(
                    f"属性“{dimension.name}”不允许发送条件值“{value}”。"
                )
            attributes.append(Attribute(dimension.name, normalized))
            restricted.append(dimension.name)
        return SenderSelection(
            schema_version=schema.version,
            attributes=tuple(attributes),
            restricted_names=tuple(restricted),
        )


@dataclass(frozen=True, slots=True)
class AttributeSchema:
    """版本化属性字典；维度顺序即密文属性分量顺序。"""

    version: int
    dimensions: tuple[SchemaDimension, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.version, int)
            or isinstance(self.version, bool)
            or self.version <= 0
        ):
            raise ABEValidationError("属性字典版本必须是正整数。")
        if not isinstance(self.dimensions, tuple):
            raise ABEValidationError("属性字典尺寸必须是 tuple。")
        if any(not isinstance(dimension, SchemaDimension) for dimension in self.dimensions):
            raise ABEValidationError("属性字典只能包含 SchemaDimension。")
        if not self.dimensions:
            raise ABEValidationError("属性字典至少需要一个维度。")
        names = [dimension.name for dimension in self.dimensions]
        if len(set(names)) != len(names):
            raise ABEValidationError("属性字典包含重复的属性维度名称。")
        # 强制各维度自己的允许值合法；SchemaDimension.__post_init__ 已做检查。
        object.__setattr__(self, "dimensions", tuple(self.dimensions))

    @classmethod
    def default(cls) -> "AttributeSchema":
        """课程演示用的 A/B/C 验收属性字典，版本 1。"""
        return cls(
            version=1,
            dimensions=(
                SchemaDimension("学校", ("JNU",)),
                SchemaDimension("学院", ("计算机学院", "网络空间安全学院")),
                SchemaDimension("培养阶段", ("本科", "研究生")),
                SchemaDimension("专业", ("密码学", "软件工程", "网络空间安全")),
            ),
        )

    @property
    def dimension_names(self) -> tuple[str, ...]:
        return tuple(dimension.name for dimension in self.dimensions)

    def get_dimension(self, name: str) -> SchemaDimension | None:
        if not isinstance(name, str):
            return None
        normalized = normalize_text(name)
        for dimension in self.dimensions:
            if dimension.name == normalized:
                return dimension
        return None

    def _normalize_condition_values(
        self, selections: Mapping[str, str | None]
    ) -> tuple[str | None, ...]:
        if not isinstance(selections, Mapping):
            raise InvalidAttributeError("发送条件选择必须是名称到值/None 的映射。")
        normalized: dict[str, str | None] = {}
        for raw_name, raw_value in selections.items():
            name = _normalize_schema_text(raw_name, "发送条件属性名")
            if name in normalized:
                raise InvalidAttributeError(f"发送条件中属性“{name}”重复。")
            normalized[name] = raw_value

        known = set(self.dimension_names)
        unknown = set(normalized) - known
        if unknown:
            raise InvalidAttributeError(
                "发送条件包含未知属性维度：" + "、".join(sorted(unknown))
            )

        values: list[str | None] = []
        for dimension in self.dimensions:
            value = normalized.get(dimension.name)
            if value is None:
                values.append(None)
                continue
            if not isinstance(value, str):
                raise InvalidAttributeError(
                    f"属性“{dimension.name}”的发送条件值必须是 str 或 None。"
                )
            normalized_value = normalize_text(value)
            if not normalized_value.strip():
                raise InvalidAttributeError(
                    f"属性“{dimension.name}”的发送条件值不能为空。"
                )
            if normalized_value == ANY_VALUE:
                raise InvalidAttributeError(
                    f"属性“{dimension.name}”不能直接选择内部通配值。"
                )
            if not dimension.allows(normalized_value):
                raise InvalidAttributeError(
                    f"属性“{dimension.name}”不允许发送条件值“{value}”。"
                )
            values.append(normalized_value)
        return tuple(values)

    def make_condition(self, selections: Mapping[str, str | None]) -> SenderCondition:
        """由维度名到值/None 的映射构造发送条件。"""
        return SenderCondition.from_mapping(self, selections)

    def validate_own_attributes(
        self, attributes: Mapping[str, str]
    ) -> tuple[Attribute, ...]:
        """校验接收者自身的已核验属性，按字典顺序返回 Attribute。

        缺失某个维度表示该接收者在这个维度没有本人值（密钥策略只保留 ANY
        分支）。未知维度、未知值、重复名称或内部通配值一律拒绝。
        """
        if not isinstance(attributes, Mapping):
            raise InvalidAttributeError("接收者属性必须是名称到值的映射。")
        normalized: dict[str, str] = {}
        for raw_name, raw_value in attributes.items():
            name = _normalize_schema_text(raw_name, "接收者属性名")
            if name in normalized:
                raise InvalidAttributeError(f"接收者属性“{name}”重复。")
            if not isinstance(raw_value, str):
                raise InvalidAttributeError(f"接收者属性“{name}”的值必须是 str。")
            normalized[name] = normalize_text(raw_value)

        known = set(self.dimension_names)
        unknown = set(normalized) - known
        if unknown:
            raise InvalidAttributeError(
                "接收者属性包含未知属性维度：" + "、".join(sorted(unknown))
            )

        result: list[Attribute] = []
        for dimension in self.dimensions:
            value = normalized.get(dimension.name)
            if value is None:
                continue
            if value == ANY_VALUE:
                raise InvalidAttributeError(
                    f"接收者属性“{dimension.name}”不能使用内部通配值。"
                )
            if not dimension.allows(value):
                raise InvalidAttributeError(
                    f"属性字典不允许“{dimension.name}={value}”。"
                )
            result.append(Attribute(dimension.name, value))
        return tuple(result)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": SCHEMA_FORMAT,
            "format_version": SCHEMA_FORMAT_VERSION,
            "schema_version": self.version,
            "dimensions": [
                {"name": dimension.name, "values": list(dimension.values)}
                for dimension in self.dimensions
            ],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "AttributeSchema":
        if not isinstance(data, Mapping):
            raise ABEValidationError("属性字典 JSON 顶层必须是对象。")
        expected = {"format", "format_version", "schema_version", "dimensions"}
        if set(data) != expected:
            raise ABEValidationError("属性字典包含缺少或未知的顶层字段。")
        if data.get("format") != SCHEMA_FORMAT:
            raise ABEValidationError("属性字典格式标识不匹配。")
        if data.get("format_version") != SCHEMA_FORMAT_VERSION:
            raise ABEValidationError(
                f"不支持属性字典格式版本 {data.get('format_version')!r}。"
            )
        version = data.get("schema_version")
        if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
            raise ABEValidationError("属性字典版本必须是正整数。")
        dimensions_data = data.get("dimensions")
        if not isinstance(dimensions_data, list) or not dimensions_data:
            raise ABEValidationError("属性字典 dimensions 必须是非空数组。")
        dimensions: list[SchemaDimension] = []
        for item in dimensions_data:
            if not isinstance(item, Mapping):
                raise ABEValidationError("属性字典的每个维度必须是对象。")
            if set(item) != {"name", "values"}:
                raise ABEValidationError("属性字典维度包含缺少或未知字段。")
            values = item.get("values")
            if not isinstance(values, list):
                raise ABEValidationError("属性维度 values 必须是数组。")
            dimensions.append(SchemaDimension(item.get("name"), tuple(values)))
        return cls(version=version, dimensions=tuple(dimensions))

    def to_json_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, data: bytes) -> "AttributeSchema":
        if not isinstance(data, (bytes, bytearray)):
            raise ABEValidationError("属性字典内容必须是字节串。")
        if len(data) > _MAX_SCHEMA_FILE_BYTES:
            raise ABEValidationError("属性字典文件超过大小限制。")
        try:
            parsed = json.loads(bytes(data).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ABEValidationError("属性字典不是有效的 UTF-8 JSON。") from exc
        return cls.from_dict(parsed)

    def save(self, path: str | Path) -> None:
        """原子写出属性字典 JSON；失败不留下半成品。"""
        target = Path(path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_json_bytes()
        fd, temp_name = tempfile.mkstemp(
            dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, target)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    @classmethod
    def load(cls, path: str | Path) -> "AttributeSchema":
        target = Path(path).expanduser().resolve()
        size = target.stat().st_size
        if size > _MAX_SCHEMA_FILE_BYTES:
            raise ABEValidationError("属性字典文件超过大小限制。")
        return cls.from_json_bytes(target.read_bytes())


__all__ = [
    "ANY_VALUE",
    "SCHEMA_FORMAT",
    "SCHEMA_FORMAT_VERSION",
    "SchemaDimension",
    "AttributeSchema",
    "SenderCondition",
    "SenderSelection",
    "Attribute",
    "normalize_text",
    "encode_text_field",
]
