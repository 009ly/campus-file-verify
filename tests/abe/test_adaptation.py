"""阶段 3：属性字典、发送条件、接收者 own/ANY 策略与 A/B/C 矩阵。"""

from __future__ import annotations

import json

import pytest

from campus_file_verify.abe import kpabe
from campus_file_verify.abe.adaptation import (
    RecipientKey,
    build_recipient_policy,
    decrypt_recipient_blocks,
    recipient_policy_from_dict,
    recipient_policy_to_dict,
    select_decryption_rows,
)
from campus_file_verify.abe.errors import (
    ABEValidationError,
    InvalidAttributeError,
    InvalidPublicHeaderError,
    PolicyNotSatisfiedError,
)
from campus_file_verify.abe.pairing import GT, random_gt
from campus_file_verify.abe.schema import (
    ANY_VALUE,
    Attribute,
    AttributeSchema,
    SenderCondition,
    SchemaDimension,
)

A_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
B_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "软件工程",
}
C_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "本科",
    "专业": "密码学",
}

CONDITION_GRADUATE = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}
CONDITION_CRYPTO = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
CONDITION_OTHER_COLLEGE = {
    "学校": "JNU",
    "学院": "网络空间安全学院",
}


def _schema() -> AttributeSchema:
    return AttributeSchema.default()


def _build_keys(rng_factory):
    schema = _schema()
    pk, msk = kpabe.setup(rng=rng_factory(10))
    params_id = kpabe.public_key_fingerprint(pk)
    recipients: dict[str, RecipientKey] = {}
    for index, (name, attributes) in enumerate(
        (("A", A_ATTRIBUTES), ("B", B_ATTRIBUTES), ("C", C_ATTRIBUTES)),
        start=20,
    ):
        recipient_policy = build_recipient_policy(schema, attributes)
        secret_key = kpabe.keygen(
            pk,
            msk,
            recipient_policy.policy,
            rng=rng_factory(index),
        )
        recipients[name] = RecipientKey(
            key_id=f"test-key-{name}",
            recipient_id=name,
            params_id=params_id,
            recipient_policy=recipient_policy,
            secret_key=secret_key,
        )
    return schema, pk, msk, recipients


def _message_and_ciphertext(pk, schema, condition, rng_factory, seed=30):
    message = random_gt(rng_factory(seed))
    sender_condition = SenderCondition.from_mapping(schema, condition)
    selection = sender_condition.to_selection(schema)
    ciphertext = kpabe.encrypt(
        pk,
        selection.attributes,
        message,
        rng=rng_factory(seed + 1),
    )
    return message, selection, ciphertext


def _attempt_decrypt(recipient_key, restricted_names, blocks):
    try:
        return decrypt_recipient_blocks(recipient_key, restricted_names, blocks)
    except PolicyNotSatisfiedError:
        return None


# ------------------------------------------------------------------ schema


def test_schema_json_roundtrip_and_default_dimensions() -> None:
    schema = AttributeSchema.default()
    serialized = schema.to_json_bytes()
    loaded = AttributeSchema.from_json_bytes(serialized)
    assert loaded == schema
    assert loaded.dimension_names == ("学校", "学院", "培养阶段", "专业")
    assert AttributeSchema.from_dict(schema.to_dict()) == schema


def test_schema_rejects_bad_dimensions_and_values() -> None:
    with pytest.raises(InvalidAttributeError):
        SchemaDimension("", ("A",))
    with pytest.raises(InvalidAttributeError):
        SchemaDimension("学院", ())
    with pytest.raises(InvalidAttributeError):
        SchemaDimension("学院", ("计算机学院", "计算机学院"))
    with pytest.raises(InvalidAttributeError):
        SchemaDimension("学院", (ANY_VALUE,))
    with pytest.raises(ABEValidationError):
        AttributeSchema(version=0, dimensions=(SchemaDimension("A", ("v",)),))
    with pytest.raises(ABEValidationError):
        AttributeSchema(
            version=1,
            dimensions=(
                SchemaDimension("A", ("v",)),
                SchemaDimension("A", ("w",)),
            ),
        )
    with pytest.raises(ABEValidationError):
        AttributeSchema.from_dict(
            {
                "format": "cfv-abe-schema",
                "format_version": 1,
                "schema_version": 1,
                "dimensions": [],
            }
        )
    with pytest.raises(ABEValidationError):
        AttributeSchema.from_json_bytes(b"not json")


def test_schema_save_and_load(tmp_path) -> None:
    schema = _schema()
    path = tmp_path / "schema.json"
    schema.save(path)
    assert AttributeSchema.load(path) == schema
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["dimensions"][0]["name"] == "学校"


def test_schema_rejects_unknown_or_bad_recipient_attributes() -> None:
    schema = _schema()
    with pytest.raises(InvalidAttributeError):
        schema.validate_own_attributes({"未知维度": "x"})
    with pytest.raises(InvalidAttributeError):
        schema.validate_own_attributes({"学院": "不存在学院"})
    with pytest.raises(InvalidAttributeError):
        schema.validate_own_attributes({"学院": ANY_VALUE})
    with pytest.raises(InvalidAttributeError):
        schema.validate_own_attributes({"学院": 123})
    assert schema.validate_own_attributes({}) == ()
    assert schema.validate_own_attributes({"学院": "计算机学院"}) == (
        Attribute("学院", "计算机学院"),
    )


def test_sender_condition_maps_values_to_any_without_leaking_names() -> None:
    schema = _schema()
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    selection = condition.to_selection(schema)

    assert not condition.all_unrestricted
    assert selection.restricted_names == ("学校", "学院", "培养阶段")
    assert [attribute.name for attribute in selection.attributes] == [
        "学校",
        "学院",
        "培养阶段",
        "专业",
    ]
    assert selection.attributes[-1] == Attribute("专业", ANY_VALUE)
    assert all(
        attribute.value != ANY_VALUE
        for attribute in selection.attributes
        if attribute.name in selection.restricted_names
    )
    assert ANY_VALUE not in selection.restricted_names
    assert all(
        value not in selection.restricted_names
        for value in ("JNU", "计算机学院", "研究生", ANY_VALUE)
    )


def test_sender_condition_validation() -> None:
    schema = _schema()
    with pytest.raises(InvalidAttributeError):
        SenderCondition.from_mapping(schema, {"学院": "不存在学院"})
    with pytest.raises(InvalidAttributeError):
        SenderCondition.from_mapping(schema, {"学院": ANY_VALUE})
    with pytest.raises(InvalidAttributeError):
        SenderCondition.from_mapping(schema, {"未知": "x"})
    with pytest.raises(ABEValidationError):
        SenderCondition(schema_version=0, values=(None, None, None, None))
    with pytest.raises(ABEValidationError):
        SenderCondition.from_mapping(schema, {"学院": "计算机学院"}).to_selection(
            AttributeSchema(version=2, dimensions=schema.dimensions)
        )

    empty = SenderCondition.from_mapping(schema, {})
    assert empty.all_unrestricted
    empty_selection = empty.to_selection(schema)
    assert empty_selection.restricted_names == ()
    assert all(attribute.value == ANY_VALUE for attribute in empty_selection.attributes)


# ------------------------------------------------------------- recipient policy


def test_recipient_policy_contains_own_and_any_branches() -> None:
    schema = _schema()
    recipient_policy = build_recipient_policy(schema, A_ATTRIBUTES)

    assert recipient_policy.schema_version == 1
    assert recipient_policy.dimension_names == schema.dimension_names
    for branch in recipient_policy.branches:
        assert branch.own_row is not None
        assert branch.own_row != branch.any_row
        assert recipient_policy.policy.attributes[branch.any_row] == Attribute(
            branch.dimension, ANY_VALUE
        )
        assert recipient_policy.policy.attributes[branch.own_row].name == branch.dimension

    own_names = {attribute.name for attribute in recipient_policy.own_attributes}
    assert own_names == set(A_ATTRIBUTES)
    assert all(
        attribute.value != ANY_VALUE for attribute in recipient_policy.own_attributes
    )


def test_recipient_with_missing_dimension_only_has_any_branch() -> None:
    schema = _schema()
    recipient_policy = build_recipient_policy(
        schema,
        {"学校": "JNU", "学院": "计算机学院", "培养阶段": "研究生"},
    )
    branch = recipient_policy.branch_by_dimension()["专业"]
    assert branch.own_row is None
    assert branch.any_row >= 0
    assert recipient_policy.own_attributes == (
        Attribute("学校", "JNU"),
        Attribute("学院", "计算机学院"),
        Attribute("培养阶段", "研究生"),
    )


def test_recipient_policy_rejects_invalid_own_attributes() -> None:
    schema = _schema()
    with pytest.raises(InvalidAttributeError):
        build_recipient_policy(schema, {"学院": "不存在"})
    with pytest.raises(InvalidAttributeError):
        build_recipient_policy(schema, {"学院": ANY_VALUE})


def test_recipient_policy_serialization_roundtrip() -> None:
    recipient_policy = build_recipient_policy(_schema(), A_ATTRIBUTES)
    restored = recipient_policy_from_dict(recipient_policy_to_dict(recipient_policy))
    assert restored == recipient_policy
    assert restored.branches == recipient_policy.branches

    invalid = recipient_policy_to_dict(recipient_policy)
    invalid["branches"][0]["any_row"] = 999
    with pytest.raises(ABEValidationError):
        recipient_policy_from_dict(invalid)
    with pytest.raises(ABEValidationError):
        recipient_policy_from_dict({"schema_version": 1})


def test_select_decryption_rows_uses_own_for_restricted_any_for_unrestricted() -> None:
    schema = _schema()
    recipient_policy = build_recipient_policy(schema, A_ATTRIBUTES)
    by_name = recipient_policy.branch_by_dimension()
    rows = select_decryption_rows(
        recipient_policy,
        ("学校", "学院", "培养阶段"),
    )
    assert rows is not None
    assert rows == (
        by_name["学校"].own_row,
        by_name["学院"].own_row,
        by_name["培养阶段"].own_row,
        by_name["专业"].any_row,
    )

    all_rows = select_decryption_rows(recipient_policy, ())
    assert all_rows == tuple(branch.any_row for branch in recipient_policy.branches)


def test_select_decryption_rows_returns_none_when_required_own_branch_missing() -> None:
    schema = _schema()
    recipient_policy = build_recipient_policy(
        schema,
        {"学校": "JNU", "学院": "计算机学院", "培养阶段": "研究生"},
    )
    assert select_decryption_rows(recipient_policy, ("专业",)) is None
    assert select_decryption_rows(recipient_policy, ("学院",)) is not None


def test_select_decryption_rows_rejects_unknown_or_duplicate_public_names() -> None:
    recipient_policy = build_recipient_policy(_schema(), A_ATTRIBUTES)
    with pytest.raises(InvalidPublicHeaderError):
        select_decryption_rows(recipient_policy, ("未知",))
    with pytest.raises(InvalidPublicHeaderError):
        select_decryption_rows(recipient_policy, ("学院", "学院"))
    with pytest.raises(InvalidPublicHeaderError):
        select_decryption_rows(recipient_policy, "学院")  # type: ignore[arg-type]


# ------------------------------------------------------------ A/B/C matrix


@pytest.mark.parametrize(
    "condition, expected_success",
    [
        (CONDITION_GRADUATE, {"A": True, "B": True, "C": False}),
        (CONDITION_CRYPTO, {"A": True, "B": False, "C": False}),
        (CONDITION_OTHER_COLLEGE, {"A": False, "B": False, "C": False}),
    ],
)
def test_abc_condition_matrix(rng_factory, condition, expected_success) -> None:
    schema, pk, _msk, recipients = _build_keys(rng_factory)
    message, selection, ciphertext = _message_and_ciphertext(
        pk, schema, condition, rng_factory
    )
    blocks = ciphertext.blocks

    for name, recipient_key in recipients.items():
        recovered = _attempt_decrypt(
            recipient_key,
            selection.restricted_names,
            blocks,
        )
        if expected_success[name]:
            assert recovered == message
        else:
            assert recovered != message


def test_public_restricted_names_per_condition(rng_factory) -> None:
    schema, pk, _msk, _recipients = _build_keys(rng_factory)
    expected = {
        id(CONDITION_GRADUATE): ("学校", "学院", "培养阶段"),
        id(CONDITION_CRYPTO): ("学校", "学院", "培养阶段", "专业"),
        id(CONDITION_OTHER_COLLEGE): ("学校", "学院"),
    }
    for condition, names in (
        (CONDITION_GRADUATE, expected[id(CONDITION_GRADUATE)]),
        (CONDITION_CRYPTO, expected[id(CONDITION_CRYPTO)]),
        (CONDITION_OTHER_COLLEGE, expected[id(CONDITION_OTHER_COLLEGE)]),
    ):
        _message, selection, _ciphertext = _message_and_ciphertext(
            pk, schema, condition, rng_factory
        )
        assert selection.restricted_names == names
        assert "专业" not in names or condition.get("专业") is not None
        assert all(value not in names for value in condition.values() if value is not None)


def test_full_restricted_condition_recovers_correct_message_for_a(rng_factory) -> None:
    schema, pk, _msk, recipients = _build_keys(rng_factory)
    message, selection, ciphertext = _message_and_ciphertext(
        pk, schema, CONDITION_CRYPTO, rng_factory
    )
    recovered = decrypt_recipient_blocks(
        recipients["A"],
        selection.restricted_names,
        ciphertext.blocks,
    )
    assert isinstance(recovered, GT)
    assert recovered == message


def test_recipient_missing_own_branch_cannot_decrypt_restricted_dimension(
    rng_factory,
) -> None:
    schema = _schema()
    pk, msk = kpabe.setup(rng=rng_factory(70))
    params_id = kpabe.public_key_fingerprint(pk)
    recipient_policy = build_recipient_policy(
        schema,
        {"学校": "JNU", "学院": "计算机学院", "培养阶段": "研究生"},
    )
    secret_key = kpabe.keygen(pk, msk, recipient_policy.policy, rng=rng_factory(71))
    recipient = RecipientKey(
        key_id="missing-major",
        recipient_id="D",
        params_id=params_id,
        recipient_policy=recipient_policy,
        secret_key=secret_key,
    )
    message, selection, ciphertext = _message_and_ciphertext(
        pk, schema, CONDITION_CRYPTO, rng_factory
    )
    with pytest.raises(PolicyNotSatisfiedError):
        decrypt_recipient_blocks(
            recipient,
            selection.restricted_names,
            ciphertext.blocks,
        )


def test_all_unrestricted_condition_allows_all_any_branches(rng_factory) -> None:
    schema, pk, _msk, recipients = _build_keys(rng_factory)
    condition = SenderCondition.from_mapping(schema, {})
    selection = condition.to_selection(schema)
    message = random_gt(rng_factory(80))
    ciphertext = kpabe.encrypt(pk, selection.attributes, message, rng=rng_factory(81))

    for recipient in recipients.values():
        assert (
            decrypt_recipient_blocks(
                recipient,
                selection.restricted_names,
                ciphertext.blocks,
            )
            == message
        )


def test_recipient_key_requires_matching_policy_and_params_id(rng_factory) -> None:
    schema, pk, msk, recipients = _build_keys(rng_factory)
    recipient = recipients["A"]
    with pytest.raises(ABEValidationError):
        RecipientKey(
            key_id="x",
            recipient_id="A",
            params_id="not-a-fingerprint",
            recipient_policy=recipient.recipient_policy,
            secret_key=recipient.secret_key,
        )
    other_policy = build_recipient_policy(schema, B_ATTRIBUTES)
    other_key = kpabe.keygen(pk, msk, other_policy.policy, rng=rng_factory(90))
    with pytest.raises(ABEValidationError):
        RecipientKey(
            key_id="x",
            recipient_id="A",
            params_id=recipient.params_id,
            recipient_policy=recipient.recipient_policy,
            secret_key=other_key,
        )
