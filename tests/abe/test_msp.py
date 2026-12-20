"""Lewko-Waters MSP 转换、策略评估与重建系数求解测试。"""

from __future__ import annotations

from itertools import combinations

import pytest

from campus_file_verify.abe.errors import ABEValidationError, InvalidPolicyError
from campus_file_verify.abe.msp import AccessPolicy, AndGate, OrGate, PolicyLeaf
from campus_file_verify.abe.pairing import ORDER, scalar_to_int
from campus_file_verify.abe.schema import Attribute

A, B, C, D = (Attribute(name) for name in "ABCD")
LEAF_A, LEAF_B, LEAF_C, LEAF_D = (
    PolicyLeaf(attribute) for attribute in (A, B, C, D)
)


def _target(policy: AccessPolicy) -> list[int]:
    return [1] + [0] * (policy.ncols - 1)


def test_simple_and_matrix() -> None:
    policy = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B)))
    assert policy.matrix == ((0, -1), (1, 1))
    assert policy.attributes == (A, B)
    assert policy.formula == AndGate((LEAF_A, LEAF_B))


def test_simple_or_matrix() -> None:
    policy = AccessPolicy.from_formula(OrGate((LEAF_A, LEAF_B)))
    assert policy.matrix == ((1,), (1,))
    assert policy.attributes == (A, B)


def test_leaf_policy() -> None:
    policy = AccessPolicy.from_formula(LEAF_A)
    assert policy.matrix == ((1,),)
    assert policy.attributes == (A,)

    assert policy.satisfies({A})
    assert not policy.satisfies(set())
    coefficients = policy.coefficients_for_attributes({A})
    assert coefficients is not None
    assert [(index, scalar_to_int(value)) for index, value in coefficients] == [(0, 1)]


def test_nested_formula_matrices() -> None:
    a_and_b_or_c = AccessPolicy.from_formula(
        AndGate((LEAF_A, OrGate((LEAF_B, LEAF_C))))
    )
    assert a_and_b_or_c.matrix == ((0, -1), (1, 1), (1, 1))
    assert a_and_b_or_c.attributes == (A, B, C)

    a_or_b_and_c = AccessPolicy.from_formula(
        AndGate((OrGate((LEAF_A, LEAF_B)), LEAF_C))
    )
    assert a_or_b_and_c.matrix == ((0, -1), (0, -1), (1, 1))
    assert a_or_b_and_c.attributes == (A, B, C)

    or_of_and = AccessPolicy.from_formula(
        OrGate((AndGate((LEAF_A, LEAF_B)), LEAF_C))
    )
    assert or_of_and.matrix == ((0, -1), (1, 1), (1, 0))


def test_nary_gates_behave_like_nested_and_or() -> None:
    nary_and = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B, LEAF_C)))
    nested_and = AccessPolicy.from_formula(
        AndGate((LEAF_A, AndGate((LEAF_B, LEAF_C))))
    )
    nary_or = AccessPolicy.from_formula(OrGate((LEAF_A, LEAF_B, LEAF_C)))
    nested_or = AccessPolicy.from_formula(
        OrGate((LEAF_A, OrGate((LEAF_B, LEAF_C))))
    )

    for attrs in ({A, B, C}, {A, B}, {A, C}, {B, C}, set()):
        assert nary_and.satisfies(attrs) == nested_and.satisfies(attrs)
        assert nary_or.satisfies(attrs) == nested_or.satisfies(attrs)
    assert nary_and.satisfies({A, B, C})
    assert not nary_and.satisfies({A, B})
    assert nary_or.satisfies({C})
    assert not nary_or.satisfies(set())


@pytest.mark.parametrize(
    "formula",
    [
        PolicyLeaf(A),
        AndGate((LEAF_A, LEAF_B)),
        OrGate((LEAF_A, LEAF_B)),
        AndGate((LEAF_A, OrGate((LEAF_B, LEAF_C)))),
        OrGate((AndGate((LEAF_A, LEAF_B)), AndGate((LEAF_C, LEAF_D)))),
        AndGate((OrGate((LEAF_A, LEAF_B)), OrGate((LEAF_C, LEAF_D)))),
        AndGate((LEAF_A, LEAF_B, OrGate((LEAF_C, LEAF_D)))),
    ],
)
def test_satisfaction_and_reconstruction_agree_for_all_subsets(formula) -> None:
    policy = AccessPolicy.from_formula(formula)
    leaf_attributes = policy.formula.leaf_attributes()

    for size in range(len(leaf_attributes) + 1):
        for subset in combinations(leaf_attributes, size):
            attrs = set(subset)
            coefficients = policy.coefficients_for_attributes(attrs)
            assert (coefficients is not None) == policy.satisfies(attrs)

            if coefficients is None:
                continue
            available = set(policy.available_rows(attrs))
            assert all(index in available for index, _ in coefficients)

            accumulated = [0] * policy.ncols
            for index, gamma in coefficients:
                g = scalar_to_int(gamma)
                for column, value in enumerate(policy.matrix[index]):
                    accumulated[column] = (
                        accumulated[column] + g * value
                    ) % ORDER
            assert accumulated == _target(policy)


def test_extra_attributes_do_not_change_satisfaction() -> None:
    policy = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B)))
    assert policy.satisfies({A, B, C})
    assert policy.coefficients_for_attributes({A, B, C}) is not None
    assert policy.coefficients_for_attributes({A, B, C}) == policy.coefficients_for_attributes(
        {A, B}
    )


def test_missing_attributes_no_satisfaction() -> None:
    policy = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B)))
    assert not policy.satisfies({A})
    assert policy.coefficients_for_attributes({A}) is None
    assert policy.coefficients_for_attributes(set()) is None


def test_coefficients_for_explicit_rows() -> None:
    and_policy = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B)))
    assert and_policy.coefficients_for_rows([0, 1]) is not None
    assert and_policy.coefficients_for_rows([0]) is None
    assert and_policy.coefficients_for_rows([1]) is None
    assert and_policy.coefficients_for_rows([]) is None

    or_policy = AccessPolicy.from_formula(OrGate((LEAF_A, LEAF_B)))
    assert or_policy.coefficients_for_rows([0]) is not None
    assert or_policy.coefficients_for_rows([1]) is not None
    assert or_policy.coefficients_for_rows([0, 1]) is not None


def test_coefficients_for_rows_rejects_invalid_indices() -> None:
    policy = AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_B)))
    with pytest.raises(ABEValidationError):
        policy.coefficients_for_rows([0, 0])
    with pytest.raises(ABEValidationError):
        policy.coefficients_for_rows([-1])
    with pytest.raises(ABEValidationError):
        policy.coefficients_for_rows([policy.row_count])
    with pytest.raises(ABEValidationError):
        policy.coefficients_for_rows([True])


def test_invalid_formula_nodes() -> None:
    with pytest.raises(InvalidPolicyError):
        PolicyLeaf("A")  # type: ignore[arg-type]
    with pytest.raises(InvalidPolicyError):
        AndGate((LEAF_A,))
    with pytest.raises(InvalidPolicyError):
        OrGate(())
    with pytest.raises(InvalidPolicyError):
        AndGate((LEAF_A, "B"))  # type: ignore[arg-type]


def test_duplicate_attribute_in_policy_is_rejected() -> None:
    with pytest.raises(InvalidPolicyError):
        AccessPolicy.from_formula(AndGate((LEAF_A, LEAF_A)))
    with pytest.raises(InvalidPolicyError):
        AccessPolicy.from_formula(OrGate((LEAF_B, LEAF_A, LEAF_B)))


def test_policy_construction_rejects_invalid_mapping() -> None:
    with pytest.raises(InvalidPolicyError):
        AccessPolicy(
            formula=AndGate((LEAF_A, LEAF_B)),
            matrix=((0, -1), (1, 1)),
            attributes=(A, C),
        )
    with pytest.raises(InvalidPolicyError):
        AccessPolicy(
            formula=AndGate((LEAF_A, LEAF_B)),
            matrix=((0, -1), (1,)),
            attributes=(A, B),
        )
    with pytest.raises(InvalidPolicyError):
        AccessPolicy(
            formula=AndGate((LEAF_A, LEAF_B)),
            matrix=((0, -1), (1, 1)),
            attributes=(A,),
        )
