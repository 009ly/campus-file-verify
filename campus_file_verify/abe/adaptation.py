"""发送条件适配、接收者 own/ANY 身份策略和 A2BE 分支解密。

FABESA 图 4 的密文绑定属性集合 S、密钥绑定访问策略 A。本系统按计划
§3.3 做如下确定性适配：

* 接收者密钥策略：``AND_d (d=本人值 OR d=ANY)``（无本人值的维度只有 ANY）；
* 发送者密文属性集合：受限维度使用具体值，未受限维度使用内部 ANY；
* 公开头只公开受限维度名称，不公开属性值；
* 接收者根据受限名称确定每个维度使用 own 行还是 ANY 行，再把策略行与
  相同维度顺序的 ct1 分量配对解密。

属性值不匹配时，解密得到的 GT 消息不是发送者的 M；混合加密层的 AEAD
清单认证失败后统一报“无法解密”，不在公共通道暴露具体失败原因。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import (
    ABEValidationError,
    InvalidAttributeError,
    InvalidPolicyError,
    InvalidPublicHeaderError,
    PolicyNotSatisfiedError,
)
from .kpabe import (
    CiphertextBlocks,
    SecretKey,
    decrypt_with_selected_rows,
)
from .msp import (
    AccessPolicy,
    AndGate,
    OrGate,
    PolicyLeaf,
    policy_node_from_dict,
    policy_node_to_dict,
)
from .schema import (
    ANY_VALUE,
    Attribute,
    AttributeSchema,
    normalize_text,
)

_RECIPIENT_POLICY_KEYS = {"schema_version", "formula", "branches"}
_RECIPIENT_BRANCH_KEYS = {"dimension", "own_row", "any_row"}


def _validate_text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ABEValidationError(f"{label}必须是 str。")
    normalized = normalize_text(value)
    if not normalized.strip():
        raise ABEValidationError(f"{label}不能为空。")
    if "\x00" in normalized:
        raise ABEValidationError(f"{label}不能包含 NUL 字符。")
    return normalized


def _validate_row_index(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ABEValidationError(f"{label}必须是非负整数。")
    return value


@dataclass(frozen=True, slots=True)
class RecipientBranch:
    """一个属性维度在接收者策略中对应的 own/ANY 行。"""

    dimension: str
    own_row: int | None
    any_row: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "dimension", _validate_text(self.dimension, "接收者分支维度")
        )
        any_row = _validate_row_index(self.any_row, "接收者 ANY 分支行号")
        object.__setattr__(self, "any_row", any_row)
        if self.own_row is not None:
            object.__setattr__(
                self,
                "own_row",
                _validate_row_index(self.own_row, "接收者 own 分支行号"),
            )

    def __str__(self) -> str:
        own = "-" if self.own_row is None else str(self.own_row)
        return f"{self.dimension}:own={own},any={self.any_row}"


@dataclass(frozen=True, slots=True)
class RecipientPolicy:
    """接收者身份策略及其维度分支映射。"""

    schema_version: int
    policy: AccessPolicy
    branches: tuple[RecipientBranch, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.schema_version, int)
            or isinstance(self.schema_version, bool)
            or self.schema_version <= 0
        ):
            raise ABEValidationError("接收者策略的属性字典版本必须是正整数。")
        if not isinstance(self.policy, AccessPolicy):
            raise ABEValidationError("接收者策略必须是 AccessPolicy。")
        if not isinstance(self.branches, tuple) or not self.branches:
            raise ABEValidationError("接收者策略至少需要一个维度分支。")
        if any(not isinstance(branch, RecipientBranch) for branch in self.branches):
            raise ABEValidationError("接收者策略分支类型错误。")

        dimension_names = [branch.dimension for branch in self.branches]
        if len(set(dimension_names)) != len(dimension_names):
            raise ABEValidationError("接收者策略包含重复的属性维度。")

        attribute_to_row = {
            attribute: row_index
            for row_index, attribute in enumerate(self.policy.attributes)
        }
        covered_rows: set[int] = set()
        for branch in self.branches:
            any_row = attribute_to_row.get(Attribute(branch.dimension, ANY_VALUE))
            if any_row is None or any_row != branch.any_row:
                raise ABEValidationError(
                    f"维度“{branch.dimension}”的 ANY 行映射不一致。"
                )
            covered_rows.add(any_row)
            if branch.own_row is None:
                continue
            if branch.own_row >= self.policy.row_count:
                raise ABEValidationError(
                    f"维度“{branch.dimension}”的 own 行越界。"
                )
            own_attribute = self.policy.attributes[branch.own_row]
            if own_attribute.name != branch.dimension:
                raise ABEValidationError(
                    f"维度“{branch.dimension}”的 own 行维度不一致。"
                )
            if own_attribute.value == ANY_VALUE:
                raise ABEValidationError(
                    f"维度“{branch.dimension}”的 own 行不能是 ANY。"
                )
            covered_rows.add(branch.own_row)
        if len(covered_rows) != self.policy.row_count:
            raise ABEValidationError("接收者策略存在未映射的策略行。")

    @property
    def dimension_names(self) -> tuple[str, ...]:
        return tuple(branch.dimension for branch in self.branches)

    @property
    def own_attributes(self) -> tuple[Attribute, ...]:
        """按维度顺序返回接收者的本人属性（不含 ANY）。"""
        result: list[Attribute] = []
        for branch in self.branches:
            if branch.own_row is None:
                continue
            result.append(self.policy.attributes[branch.own_row])
        return tuple(result)

    def branch_by_dimension(self) -> dict[str, RecipientBranch]:
        return {branch.dimension: branch for branch in self.branches}


@dataclass(frozen=True, slots=True)
class RecipientKey:
    """接收者密钥文件解锁后的内存对象（密钥分量只在内存中使用）。"""

    key_id: str
    recipient_id: str
    params_id: str
    recipient_policy: RecipientPolicy
    secret_key: SecretKey

    def __post_init__(self) -> None:
        object.__setattr__(self, "key_id", _validate_text(self.key_id, "接收者密钥 ID"))
        object.__setattr__(
            self,
            "recipient_id",
            _validate_text(self.recipient_id, "接收者伪标识"),
        )
        params_id = _validate_text(self.params_id, "参数指纹")
        if len(params_id) != 64 or any(
            char not in "0123456789abcdef" for char in params_id
        ):
            raise ABEValidationError("参数指纹必须是 64 位小写十六进制字符串。")
        if not isinstance(self.recipient_policy, RecipientPolicy):
            raise ABEValidationError("接收者密钥缺少身份策略。")
        if not isinstance(self.secret_key, SecretKey):
            raise ABEValidationError("接收者密钥必须包含 ABE SecretKey。")
        if self.secret_key.policy != self.recipient_policy.policy:
            raise ABEValidationError("接收者 ABE 密钥与身份策略不一致。")

    @property
    def schema_version(self) -> int:
        return self.recipient_policy.schema_version

    @property
    def own_attributes(self) -> tuple[Attribute, ...]:
        return self.recipient_policy.own_attributes


def build_recipient_policy(
    schema: AttributeSchema,
    own_attributes: Mapping[str, str],
) -> RecipientPolicy:
    """按 ``AND_d (d=own OR d=ANY)`` 构造接收者策略和分支映射。"""
    if not isinstance(schema, AttributeSchema):
        raise ABEValidationError("接收者策略需要 AttributeSchema。")
    validated_attributes = schema.validate_own_attributes(own_attributes)
    own_values = {attribute.name: attribute.value for attribute in validated_attributes}

    dimension_nodes: list[PolicyLeaf | OrGate] = []
    for dimension in schema.dimensions:
        any_leaf = PolicyLeaf(Attribute(dimension.name, ANY_VALUE))
        value = own_values.get(dimension.name)
        if value is None:
            dimension_nodes.append(any_leaf)
        else:
            dimension_nodes.append(
                OrGate(
                    (
                        PolicyLeaf(Attribute(dimension.name, value)),
                        any_leaf,
                    )
                )
            )

    formula = (
        dimension_nodes[0]
        if len(dimension_nodes) == 1
        else AndGate(tuple(dimension_nodes))
    )
    policy = AccessPolicy.from_formula(formula)
    attribute_to_row = {
        attribute: row_index for row_index, attribute in enumerate(policy.attributes)
    }

    branches: list[RecipientBranch] = []
    for dimension in schema.dimensions:
        any_row = attribute_to_row.get(Attribute(dimension.name, ANY_VALUE))
        if any_row is None:  # pragma: no cover - 由公式构造保证
            raise InvalidPolicyError(f"维度“{dimension.name}”缺少 ANY 分支。")
        value = own_values.get(dimension.name)
        own_row = (
            attribute_to_row.get(Attribute(dimension.name, value))
            if value is not None
            else None
        )
        branches.append(
            RecipientBranch(
                dimension=dimension.name,
                own_row=own_row,
                any_row=any_row,
            )
        )
    return RecipientPolicy(
        schema_version=schema.version,
        policy=policy,
        branches=tuple(branches),
    )


def recipient_policy_to_dict(recipient_policy: RecipientPolicy) -> dict[str, Any]:
    """序列化接收者策略元数据（不含 ABE 密钥分量）。

    输出会被密钥文件的 AEAD 加密，因此其中可以包含 own 属性值；但不得把它
    直接写入数据库或日志。
    """
    if not isinstance(recipient_policy, RecipientPolicy):
        raise ABEValidationError("recipient_policy 类型错误。")
    return {
        "schema_version": recipient_policy.schema_version,
        "formula": policy_node_to_dict(recipient_policy.policy.formula),
        "branches": [
            {
                "dimension": branch.dimension,
                "own_row": branch.own_row,
                "any_row": branch.any_row,
            }
            for branch in recipient_policy.branches
        ],
    }


def recipient_policy_from_dict(data: Any) -> RecipientPolicy:
    if not isinstance(data, Mapping) or set(data) != _RECIPIENT_POLICY_KEYS:
        raise ABEValidationError("接收者策略元数据包含缺少或未知字段。")
    schema_version = data.get("schema_version")
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version <= 0
    ):
        raise ABEValidationError("接收者策略的 schema_version 非法。")
    formula = policy_node_from_dict(data.get("formula"))
    policy = AccessPolicy.from_formula(formula)
    branches_data = data.get("branches")
    if not isinstance(branches_data, list) or not branches_data:
        raise ABEValidationError("接收者策略 branches 必须是非空数组。")
    branches: list[RecipientBranch] = []
    for item in branches_data:
        if not isinstance(item, Mapping) or set(item) != _RECIPIENT_BRANCH_KEYS:
            raise ABEValidationError("接收者策略分支包含缺少或未知字段。")
        try:
            branches.append(
                RecipientBranch(
                    dimension=item["dimension"],
                    own_row=item["own_row"],
                    any_row=item["any_row"],
                )
            )
        except (KeyError, TypeError, ABEValidationError) as exc:
            raise ABEValidationError("接收者策略分支字段非法。") from exc
    return RecipientPolicy(
        schema_version=schema_version,
        policy=policy,
        branches=tuple(branches),
    )


def select_decryption_rows(
    recipient_policy: RecipientPolicy,
    restricted_names: Sequence[str],
) -> tuple[int, ...] | None:
    """按公开受限属性名称选择每个维度的策略行。

    ``restricted_names`` 只能是接收者策略维度名称的子集；重复或未知名称是
    公开头错误，而不是“无资格”。返回行号顺序与接收者策略维度顺序一致，
    调用方应把第 k 个行号与密文 ``ct1[k]`` 对应。

    若某个受限维度在接收者策略中没有 own 行，返回 ``None``。这表示该公钥
    对应的身份策略根本不含该维度分支，无法解密密文。属性值是否真正匹配
    由密码运算和 AEAD 决定。
    """
    if not isinstance(recipient_policy, RecipientPolicy):
        raise ABEValidationError("接收者策略类型错误。")
    if not isinstance(restricted_names, Sequence) or isinstance(
        restricted_names, (str, bytes, bytearray)
    ):
        raise InvalidPublicHeaderError("公开属性名称必须是字符串序列。")
    normalized_names: list[str] = []
    for raw_name in restricted_names:
        if not isinstance(raw_name, str):
            raise InvalidPublicHeaderError("公开属性名称必须是字符串。")
        name = normalize_text(raw_name)
        if not name or "\x00" in name:
            raise InvalidPublicHeaderError("公开属性名称不合法。")
        normalized_names.append(name)
    if len(set(normalized_names)) != len(normalized_names):
        raise InvalidPublicHeaderError("公开属性名称不能重复。")
    branches_by_dimension = recipient_policy.branch_by_dimension()
    unknown = set(normalized_names) - set(branches_by_dimension)
    if unknown:
        raise InvalidPublicHeaderError(
            "公开属性名称不属于当前接收者密钥的维度：" + "、".join(sorted(unknown))
        )
    restricted = set(normalized_names)
    selected: list[int] = []
    for branch in recipient_policy.branches:
        if branch.dimension in restricted:
            if branch.own_row is None:
                return None
            selected.append(branch.own_row)
        else:
            selected.append(branch.any_row)
    return tuple(selected)


def decrypt_recipient_blocks(
    recipient_key: RecipientKey,
    restricted_names: Sequence[str],
    blocks: CiphertextBlocks,
) -> Any:
    """按接收者策略和公开受限名称执行一次 A2BE 分支解密。"""
    if not isinstance(recipient_key, RecipientKey):
        raise ABEValidationError("接收者密钥类型错误。")
    if not isinstance(blocks, CiphertextBlocks):
        raise ABEValidationError("密文分量必须是 CiphertextBlocks。")
    if len(blocks.ct1) != len(recipient_key.recipient_policy.branches):
        raise ABEValidationError("密文属性分量数量与接收者策略维度数量不一致。")
    selected_rows = select_decryption_rows(
        recipient_key.recipient_policy, restricted_names
    )
    if selected_rows is None:
        raise PolicyNotSatisfiedError("接收者密钥不包含受限维度所需的属性分支。")
    return decrypt_with_selected_rows(recipient_key.secret_key, selected_rows, blocks)


__all__ = [
    "RecipientBranch",
    "RecipientPolicy",
    "RecipientKey",
    "build_recipient_policy",
    "recipient_policy_to_dict",
    "recipient_policy_from_dict",
    "select_decryption_rows",
    "decrypt_recipient_blocks",
]
