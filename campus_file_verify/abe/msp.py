"""单调布尔公式、Lewko-Waters MSP 与重建系数求解。

本模块只处理访问策略的纯代数部分：

* :class:`PolicyLeaf` / :class:`AndGate` / :class:`OrGate` 表示单调布尔公式；
* :class:`AccessPolicy` 保存由 Lewko-Waters 方法构造的 (M, π)；
* :func:`_solve_linear_system` 在给定行集合上求解
  ``Σ_i γ_i M_i = (1, 0, ..., 0)``（模群阶）；
* :meth:`AccessPolicy.coefficients_for_attributes` 用密文属性集合找出可用行
  并求出重建系数。调用方应只在策略满足时使用返回的系数。

首版不支持同一属性在一份策略中重复出现（attribute multi-use），构造策略时
会显式拒绝；该限制与实施计划中“首版不启用附录 A 的多重复用”一致。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from .errors import ABEValidationError, InvalidPolicyError
from .pairing import ORDER, Fr, scalar
from .schema import Attribute


class PolicyNode:
    """单调布尔策略节点基类。"""

    __slots__ = ()

    def evaluate(self, attributes: Iterable[Attribute]) -> bool:
        raise NotImplementedError

    def leaf_attributes(self) -> tuple[Attribute, ...]:
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class PolicyLeaf(PolicyNode):
    """策略叶子，绑定一个属性。"""

    attribute: Attribute

    def __post_init__(self) -> None:
        if not isinstance(self.attribute, Attribute):
            raise InvalidPolicyError("策略叶子必须绑定 Attribute。")

    def evaluate(self, attributes: Iterable[Attribute]) -> bool:
        return self.attribute in set(attributes)

    def leaf_attributes(self) -> tuple[Attribute, ...]:
        return (self.attribute,)


def _validate_gate_children(children: object) -> tuple[PolicyNode, ...]:
    try:
        child_tuple = tuple(children)  # type: ignore[arg-type]
    except TypeError as exc:
        raise InvalidPolicyError("AND/OR 门的 children 必须是可迭代的节点集合。") from exc
    if len(child_tuple) < 2:
        raise InvalidPolicyError("AND/OR 门至少需要两个子节点。")
    if any(not isinstance(child, PolicyNode) for child in child_tuple):
        raise InvalidPolicyError("AND/OR 门的子节点必须是 PolicyNode。")
    return child_tuple


@dataclass(frozen=True, slots=True)
class AndGate(PolicyNode):
    """单调 AND 门。支持二元或多元子节点。"""

    children: tuple[PolicyNode, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "children", _validate_gate_children(self.children))

    def evaluate(self, attributes: Iterable[Attribute]) -> bool:
        attribute_set = set(attributes)
        return all(child.evaluate(attribute_set) for child in self.children)

    def leaf_attributes(self) -> tuple[Attribute, ...]:
        leaves: list[Attribute] = []
        for child in self.children:
            leaves.extend(child.leaf_attributes())
        return tuple(leaves)


@dataclass(frozen=True, slots=True)
class OrGate(PolicyNode):
    """单调 OR 门。支持二元或多元子节点。"""

    children: tuple[PolicyNode, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "children", _validate_gate_children(self.children))

    def evaluate(self, attributes: Iterable[Attribute]) -> bool:
        attribute_set = set(attributes)
        return any(child.evaluate(attribute_set) for child in self.children)

    def leaf_attributes(self) -> tuple[Attribute, ...]:
        leaves: list[Attribute] = []
        for child in self.children:
            leaves.extend(child.leaf_attributes())
        return tuple(leaves)


def _binarize(node: PolicyNode) -> PolicyNode:
    """把多元门右结合二叉化，以便直接套用 Lewko-Waters 递归。

    该转换保持叶子顺序和语义，不改变现有一元/二元节点。
    """
    if isinstance(node, PolicyLeaf):
        return node
    children = tuple(_binarize(child) for child in node.children)
    if len(children) == 2:
        return type(node)(children)
    result: PolicyNode = children[-1]
    for child in reversed(children[:-1]):
        result = type(node)((child, result))
    return result


def _pad_row(row: tuple[int, ...], width: int) -> tuple[int, ...]:
    if len(row) > width:
        raise InvalidPolicyError("内部错误：MSP 行宽度超过最终列数。")
    return row + (0,) * (width - len(row))


def _and_vectors(
    parent: tuple[int, ...], column: int
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """按 Lewko-Waters 方法为 AND 门产生两个子向量。

    右子节点继承父向量并在新列放 +1；左子节点在新列放 -1，其余为 0。
    这样只有同时获得左右子节点的份额时才能消去新列。
    """
    width = column + 1
    if len(parent) > width:
        raise InvalidPolicyError("内部错误：AND 门父向量超出列数。")
    left = [0] * width
    left[column] = -1
    right = [0] * width
    right[: len(parent)] = parent
    right[column] = 1
    return tuple(left), tuple(right)


def _build_rows(
    node: PolicyNode,
    vector: tuple[int, ...],
    column: int,
) -> tuple[list[tuple[int, ...]], list[Attribute], int]:
    if isinstance(node, PolicyLeaf):
        if len(vector) > column:
            raise InvalidPolicyError("内部错误：叶子向量长度大于列数。")
        row = tuple(vector) + (0,) * (column - len(vector))
        return [row], [node.attribute], column

    left, right = node.children[0], node.children[1]
    if isinstance(node, AndGate):
        vector_left, vector_right = _and_vectors(vector, column)
        left_rows, left_attrs, next_column = _build_rows(left, vector_left, column + 1)
        right_rows, right_attrs, width = _build_rows(right, vector_right, next_column)
    elif isinstance(node, OrGate):
        left_rows, left_attrs, next_column = _build_rows(left, vector, column)
        right_rows, right_attrs, width = _build_rows(right, vector, next_column)
    else:  # pragma: no cover - 由 _validate_gate_children 防御
        raise InvalidPolicyError("未知策略节点类型。")

    rows = [_pad_row(row, width) for row in left_rows]
    rows.extend(_pad_row(row, width) for row in right_rows)
    return rows, left_attrs + right_attrs, width


def _solve_linear_system(
    matrix: Sequence[Sequence[int]],
    target_width: int,
    modulus: int,
) -> tuple[int, ...] | None:
    """求解 ``A x = e1``（模 ``modulus``），其中 A 的列是选中矩阵行。

    ``matrix`` 的每个元素是一个列向量（原 MSP 中的一行转置），长度必须为
    ``target_width``。返回长度等于列数的解；无解返回 ``None``。
    采用高斯消元并回约化为行最简形，自由变量取 0，从而得到一个确定解。
    """
    variable_count = len(matrix)
    if variable_count == 0 or target_width <= 0:
        return None
    augmented: list[list[int]] = []
    for equation in range(target_width):
        row = [matrix[var][equation] % modulus for var in range(variable_count)]
        row.append(1 if equation == 0 else 0)
        augmented.append(row)

    pivot_columns: list[int] = []
    pivot_row = 0
    for column in range(variable_count):
        pivot = None
        for candidate in range(pivot_row, target_width):
            if augmented[candidate][column] % modulus != 0:
                pivot = candidate
                break
        if pivot is None:
            continue
        augmented[pivot_row], augmented[pivot] = augmented[pivot], augmented[pivot_row]
        inverse = pow(augmented[pivot_row][column] % modulus, -1, modulus)
        pivot_combination = augmented[pivot_row]
        augmented[pivot_row] = [
            (value * inverse) % modulus for value in pivot_combination
        ]
        for row_index in range(target_width):
            if row_index == pivot_row:
                continue
            factor = augmented[row_index][column] % modulus
            if factor:
                pivot_combination = augmented[pivot_row]
                augmented[row_index] = [
                    (augmented[row_index][index] - factor * pivot_combination[index])
                    % modulus
                    for index in range(variable_count + 1)
                ]
        pivot_columns.append(column)
        pivot_row += 1
        if pivot_row == target_width:
            break

    for row in augmented:
        if all(value == 0 for value in row[:variable_count]) and row[variable_count] != 0:
            return None

    solution = [0] * variable_count
    for row_index, column in enumerate(pivot_columns):
        solution[column] = augmented[row_index][variable_count]
    return tuple(solution)


@dataclass(frozen=True, slots=True)
class AccessPolicy:
    """由布尔公式导出的单调跨度程序访问策略 ``(M, π)``。"""

    formula: PolicyNode
    matrix: tuple[tuple[int, ...], ...]
    attributes: tuple[Attribute, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.formula, PolicyNode):
            raise InvalidPolicyError("formula 必须是 PolicyNode。")
        if not self.matrix:
            raise InvalidPolicyError("MSP 矩阵不能为空。")
        width = len(self.matrix[0])
        if width < 1:
            raise InvalidPolicyError("MSP 矩阵至少需要一列。")
        if any(len(row) != width for row in self.matrix):
            raise InvalidPolicyError("MSP 矩阵各行长度必须一致。")
        if len(self.attributes) != len(self.matrix):
            raise InvalidPolicyError("属性映射数量必须与 MSP 行数一致。")
        if any(not isinstance(attribute, Attribute) for attribute in self.attributes):
            raise InvalidPolicyError("属性映射只能包含 Attribute。")
        if len(set(self.attributes)) != len(self.attributes):
            raise InvalidPolicyError("MSP 策略中不允许重复属性。")
        if self.formula.leaf_attributes() != self.attributes:
            raise InvalidPolicyError("策略公式的叶子属性与 MSP 行映射不一致。")

    @classmethod
    def from_formula(cls, formula: PolicyNode) -> "AccessPolicy":
        """把单调布尔公式转换为 Lewko-Waters MSP。"""
        if not isinstance(formula, PolicyNode):
            raise InvalidPolicyError("formula 必须是 PolicyNode。")
        leaf_attributes = formula.leaf_attributes()
        if len(set(leaf_attributes)) != len(leaf_attributes):
            raise InvalidPolicyError(
                "同一属性不能在一份策略中重复出现（首版不支持 attribute multi-use）。"
            )
        rows, attributes, width = _build_rows(_binarize(formula), (1,), 1)
        if any(len(row) != width for row in rows):
            raise InvalidPolicyError("内部错误：MSP 行宽度不一致。")
        policy = cls(
            formula=formula,
            matrix=tuple(rows),
            attributes=tuple(attributes),
        )
        return policy

    @property
    def ncols(self) -> int:
        return len(self.matrix[0])

    @property
    def row_count(self) -> int:
        return len(self.matrix)

    def satisfies(self, attributes: Iterable[Attribute]) -> bool:
        return self.formula.evaluate(attributes)

    def available_rows(self, attributes: Iterable[Attribute]) -> tuple[int, ...]:
        attribute_set = set(attributes)
        return tuple(
            index
            for index, attribute in enumerate(self.attributes)
            if attribute in attribute_set
        )

    def coefficients_for_rows(
        self, row_indices: Iterable[int]
    ) -> tuple[tuple[int, Fr], ...] | None:
        """对“恰好使用这些策略行”的情形求解重建系数。

        该接口供接收者分支选择和解密使用：算法先确定要使用的行，再由这里
        求解系数；它不会额外检查这些行的属性是否真的满足某个属性集合。
        """
        indices = tuple(row_indices)
        if len(set(indices)) != len(indices):
            raise ABEValidationError("重建系数求解的行索引不能重复。")
        if any(
            not isinstance(index, int) or isinstance(index, bool)
            or index < 0 or index >= self.row_count
            for index in indices
        ):
            raise ABEValidationError("重建系数的行索引越界。")
        if not indices:
            return None
        selected = [self.matrix[index] for index in indices]
        # 每个被选中的策略行是一个变量在所有方程中的系数向量；求解 A x = e1。
        solution = _solve_linear_system(selected, self.ncols, ORDER)
        if solution is None:
            return None
        return tuple(
            (row_index, scalar(value))
            for row_index, value in zip(indices, solution)
            if value != 0
        )

    def coefficients_for_attributes(
        self, attributes: Iterable[Attribute]
    ) -> tuple[tuple[int, Fr], ...] | None:
        """用属性集合中可用的策略行求出满足性及重建系数。

        若属性集合不满足策略，返回 ``None``。首版策略中每个属性至多出现
        一次，因此可用行集合唯一且无需搜索。
        """
        return self.coefficients_for_rows(self.available_rows(attributes))


def policy_node_to_dict(node: PolicyNode) -> dict[str, Any]:
    """把单调布尔公式树转换为可 JSON 序列化的字典。"""
    if isinstance(node, PolicyLeaf):
        return {
            "type": "leaf",
            "attribute": {"name": node.attribute.name, "value": node.attribute.value},
        }
    if isinstance(node, AndGate):
        return {
            "type": "and",
            "children": [policy_node_to_dict(child) for child in node.children],
        }
    if isinstance(node, OrGate):
        return {
            "type": "or",
            "children": [policy_node_to_dict(child) for child in node.children],
        }
    raise InvalidPolicyError("未知策略节点类型。")


def policy_node_from_dict(data: Any) -> PolicyNode:
    """从 JSON 字典恢复策略公式树，并严格校验结构。"""
    if not isinstance(data, Mapping):
        raise InvalidPolicyError("策略节点必须是 JSON 对象。")
    node_type = data.get("type")
    if node_type == "leaf":
        if set(data) != {"type", "attribute"}:
            raise InvalidPolicyError("策略叶子包含缺少或未知字段。")
        attribute_data = data.get("attribute")
        if not isinstance(attribute_data, Mapping):
            raise InvalidPolicyError("策略叶子的 attribute 必须是对象。")
        if set(attribute_data) != {"name", "value"}:
            raise InvalidPolicyError("策略叶子的属性包含缺少或未知字段。")
        try:
            attribute = Attribute(attribute_data["name"], attribute_data["value"])
        except Exception as exc:
            raise InvalidPolicyError("策略叶子的属性不合法。") from exc
        return PolicyLeaf(attribute)

    if node_type in {"and", "or"}:
        if set(data) != {"type", "children"}:
            raise InvalidPolicyError("策略门包含缺少或未知字段。")
        children_data = data.get("children")
        if not isinstance(children_data, list):
            raise InvalidPolicyError("策略门的 children 必须是数组。")
        children = tuple(policy_node_from_dict(child) for child in children_data)
        return AndGate(children) if node_type == "and" else OrGate(children)

    raise InvalidPolicyError("策略节点类型未知。")


__all__ = [
    "PolicyNode",
    "PolicyLeaf",
    "AndGate",
    "OrGate",
    "AccessPolicy",
    "policy_node_to_dict",
    "policy_node_from_dict",
]
