"""图 4 KP-ABE 的 Setup/KeyGen/Enc/Dec 测试。"""

from __future__ import annotations

from dataclasses import replace

import pytest

from campus_file_verify.abe import kpabe
from campus_file_verify.abe.errors import (
    ABEValidationError,
    InvalidAttributeError,
    InvalidPolicyError,
    PolicyNotSatisfiedError,
)
from campus_file_verify.abe.msp import AccessPolicy, AndGate, OrGate, PolicyLeaf
from campus_file_verify.abe.pairing import (
    G1,
    G2,
    GT,
    g1_generator,
    g2_generator,
    gt_identity,
    pairing,
    random_gt,
)
from campus_file_verify.abe.schema import Attribute

A, B, C, D = (Attribute(name) for name in "ABCD")
LEAF_A = PolicyLeaf(A)
LEAF_B = PolicyLeaf(B)
LEAF_C = PolicyLeaf(C)
AND_AB = AndGate((LEAF_A, LEAF_B))
OR_AB = OrGate((LEAF_A, LEAF_B))
AND_AB_OR_C = AndGate((LEAF_A, OrGate((LEAF_B, LEAF_C))))


def _message(rng_factory, seed: int = 91) -> GT:
    return random_gt(rng_factory(seed))


def _setup(rng_factory, seed: int = 1):
    return kpabe.setup(rng=rng_factory(seed))


def _key(pk, msk, policy, rng_factory, seed: int = 2):
    return kpabe.keygen(pk, msk, policy, rng=rng_factory(seed))


def _encrypt(pk, attributes, message, rng_factory, seed: int = 3):
    return kpabe.encrypt(pk, attributes, message, rng=rng_factory(seed))


def test_setup_public_and_master_key_are_consistent(rng_factory) -> None:
    pk, msk = _setup(rng_factory, 8)

    assert isinstance(pk.g2_b1, G2)
    assert isinstance(pk.g2_b2, G2)
    assert isinstance(pk.egg_alpha, GT)
    assert pk.g2_b1 == g2_generator() * msk.b1
    assert pk.g2_b2 == g2_generator() * msk.b2
    assert pk.egg_alpha == pairing(g1_generator(), g2_generator()).pow(msk.alpha)
    assert all(not value.is_zero() for value in (msk.alpha, msk.b1, msk.b2))
    assert kpabe.SUITE_ID == "fabesa-fig4-kpabe-mcl-bn254-v1"


def test_setup_randomness_changes_keys(rng_factory) -> None:
    pk_one, msk_one = _setup(rng_factory, 1)
    pk_two, msk_two = _setup(rng_factory, 2)
    assert pk_one != pk_two
    assert msk_one != msk_two


def test_keygen_and_encrypt_accept_policy_node_and_access_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)

    key_from_node = _key(pk, msk, AND_AB, rng_factory, 4)
    policy = AccessPolicy.from_formula(AND_AB)
    key_from_policy = _key(pk, msk, policy, rng_factory, 5)

    for key in (key_from_node, key_from_policy):
        assert isinstance(key.policy, AccessPolicy)
        assert key.policy.matrix == policy.matrix
        assert len(key.sk2) == len(key.sk3) == len(key.sk4) == policy.row_count
        assert isinstance(key.sk1, G2)
        assert all(isinstance(value, G1) for value in key.sk2)
        ciphertext = _encrypt(pk, [A, B], message, rng_factory)
        assert kpabe.decrypt(ciphertext, key) == message


def test_fig4_roundtrip_for_and_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)

    ciphertext = _encrypt(pk, [A, B], message, rng_factory)

    assert isinstance(ciphertext.ct1, tuple)
    assert len(ciphertext.ct1) == 2
    assert ciphertext.attributes == (A, B)
    assert kpabe.decrypt(ciphertext, key) == message


def test_extra_ciphertext_attribute_does_not_break_satisfied_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)
    ciphertext = _encrypt(pk, [A, B, C], message, rng_factory)

    assert kpabe.decrypt(ciphertext, key) == message


def test_or_policy_accepts_either_branch(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, OR_AB, rng_factory)

    for attributes in ([A], [B], [A, C]):
        ciphertext = _encrypt(pk, attributes, message, rng_factory)
        assert kpabe.decrypt(ciphertext, key) == message

    ciphertext_c = _encrypt(pk, [C], message, rng_factory)
    with pytest.raises(PolicyNotSatisfiedError):
        kpabe.decrypt(ciphertext_c, key)


def test_nested_policy_requires_all_required_branches(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB_OR_C, rng_factory)

    for attributes in ([A, B], [A, C], [A, B, D]):
        ciphertext = _encrypt(pk, attributes, message, rng_factory)
        assert kpabe.decrypt(ciphertext, key) == message

    ciphertext_bc = _encrypt(pk, [B, C], message, rng_factory)
    with pytest.raises(PolicyNotSatisfiedError):
        kpabe.decrypt(ciphertext_bc, key)


def test_single_attribute_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, LEAF_A, rng_factory)
    ciphertext = _encrypt(pk, [A], message, rng_factory)

    assert kpabe.decrypt(ciphertext, key) == message


def test_multiple_recipients_can_use_the_same_ciphertext(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    and_key = _key(pk, msk, AND_AB, rng_factory, 11)
    or_key = _key(pk, msk, OR_AB, rng_factory, 12)
    unrelated_key = _key(pk, msk, AndGate((LEAF_A, LEAF_C)), rng_factory, 13)
    ciphertext = _encrypt(pk, [A, B], message, rng_factory)

    assert kpabe.decrypt(ciphertext, and_key) == message
    assert kpabe.decrypt(ciphertext, or_key) == message
    with pytest.raises(PolicyNotSatisfiedError):
        kpabe.decrypt(ciphertext, unrelated_key)


def test_different_randomness_produces_different_ciphertexts(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)
    first = _encrypt(pk, [A, B], message, rng_factory, 6)
    second = _encrypt(pk, [A, B], message, rng_factory, 7)

    assert first != second
    assert kpabe.decrypt(first, key) == message
    assert kpabe.decrypt(second, key) == message


def test_same_injected_randomness_reproduces_results(rng_factory) -> None:
    first_pk, first_msk = _setup(rng_factory, 21)
    second_pk, second_msk = _setup(rng_factory, 21)
    assert first_pk == second_pk
    assert first_msk == second_msk

    first_key = _key(first_pk, first_msk, AND_AB, rng_factory, 22)
    second_key = _key(second_pk, second_msk, AND_AB, rng_factory, 22)
    assert first_key == second_key

    message = _message(rng_factory, 23)
    first_ct = _encrypt(first_pk, [A, B], message, rng_factory, 24)
    second_ct = _encrypt(second_pk, [A, B], message, rng_factory, 24)
    assert first_ct == second_ct


def test_different_randomness_produces_different_keys(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    first = _key(pk, msk, AND_AB, rng_factory, 31)
    second = _key(pk, msk, AND_AB, rng_factory, 32)
    assert first != second


def test_keygen_rejects_mismatched_public_and_master_secret(rng_factory) -> None:
    pk, _ = _setup(rng_factory, 41)
    _, other_msk = _setup(rng_factory, 42)
    with pytest.raises(ABEValidationError):
        _key(pk, other_msk, AND_AB, rng_factory)


def test_keygen_rejects_invalid_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    with pytest.raises(InvalidPolicyError):
        _key(pk, msk, "A AND B", rng_factory)  # type: ignore[arg-type]
    with pytest.raises(InvalidPolicyError):
        _key(pk, msk, AndGate((LEAF_A, LEAF_A)), rng_factory)


@pytest.mark.parametrize("attributes", [[], [A, A], ["A"]])
def test_encrypt_rejects_invalid_attribute_sets(rng_factory, attributes) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    with pytest.raises(InvalidAttributeError):
        _encrypt(pk, attributes, message, rng_factory)


def test_encrypt_rejects_non_gt_and_zero_message(rng_factory) -> None:
    pk, _ = _setup(rng_factory)
    with pytest.raises(ABEValidationError):
        _encrypt(pk, [A], 123, rng_factory)  # type: ignore[arg-type]
    with pytest.raises(ABEValidationError):
        _encrypt(pk, [A], GT(), rng_factory)


def test_decrypt_rejects_unsatisfied_policy(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)
    ciphertext = _encrypt(pk, [A], message, rng_factory)

    with pytest.raises(PolicyNotSatisfiedError):
        kpabe.decrypt(ciphertext, key)


def test_decrypt_validates_ciphertext_shape(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)
    ciphertext = _encrypt(pk, [A, B], message, rng_factory)

    with pytest.raises(ABEValidationError):
        kpabe.decrypt(replace(ciphertext, ct1=ciphertext.ct1[:-1]), key)
    with pytest.raises(ABEValidationError):
        kpabe.decrypt(replace(ciphertext, attributes=(A, A)), key)
    with pytest.raises(ABEValidationError):
        kpabe.decrypt(replace(ciphertext, ct5="not a GT"), key)  # type: ignore[arg-type]


def test_decrypt_validates_secret_key_shape(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory)
    key = _key(pk, msk, AND_AB, rng_factory)
    ciphertext = _encrypt(pk, [A, B], message, rng_factory)

    with pytest.raises(ABEValidationError):
        kpabe.decrypt(ciphertext, replace(key, sk2=key.sk2[:-1]))
    with pytest.raises(ABEValidationError):
        kpabe.decrypt(ciphertext, replace(key, sk1=object()))  # type: ignore[arg-type]


def test_tampered_ct5_does_not_recover_original_message(rng_factory) -> None:
    """ABE 本身是 IND-CPA 而非 CCA；篡改不会必然抛异常，但不能还原原消息。"""
    pk, msk = _setup(rng_factory)
    message = _message(rng_factory, 51)
    replacement = _message(rng_factory, 52)
    key = _key(pk, msk, AND_AB, rng_factory)
    ciphertext = _encrypt(pk, [A, B], message, rng_factory)

    tampered = replace(ciphertext, ct5=replacement)
    recovered = kpabe.decrypt(tampered, key)
    assert recovered != message


def test_attribute_hash_domains_are_distinct(rng_factory) -> None:
    attrs = [A, B, Attribute("学院", "计算机学院")]
    for attribute in attrs:
        h = kpabe.attribute_hash(attribute)
        h_zero = kpabe.attribute_hash_zero(attribute)
        h_one = kpabe.attribute_hash_one(attribute)
        assert h != h_zero and h != h_one and h_zero != h_one
        assert kpabe.attribute_hash(attribute) == h
        assert all(point.valid() and point.valid_order() for point in (h, h_zero, h_one))


def test_message_space_contains_gt_identity(rng_factory) -> None:
    pk, msk = _setup(rng_factory)
    key = _key(pk, msk, LEAF_A, rng_factory)
    message = gt_identity()
    ciphertext = _encrypt(pk, [A], message, rng_factory)
    assert kpabe.decrypt(ciphertext, key) == message
