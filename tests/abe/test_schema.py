"""属性编码与规范化测试。"""

from __future__ import annotations

import pytest

from campus_file_verify.abe.errors import InvalidAttributeError
from campus_file_verify.abe.schema import Attribute, encode_text_field, normalize_text


def test_attribute_encoding_is_unambiguous() -> None:
    assert Attribute("ab", "c").canonical_bytes() != Attribute("a", "bc").canonical_bytes()
    assert Attribute("a", "b").canonical_bytes() == Attribute("a", "b").canonical_bytes()
    assert Attribute("A").canonical_bytes() == b"\x00\x00\x00\x01A\x00\x00\x00\x00"


def test_unicode_normalization_is_stable() -> None:
    composed = Attribute("e\u0301", "v")
    precomposed = Attribute("\u00e9", "v")
    assert composed == precomposed
    assert composed.canonical_bytes() == precomposed.canonical_bytes()
    assert normalize_text("e\u0301") == "\u00e9"


def test_attribute_validation() -> None:
    with pytest.raises(InvalidAttributeError):
        Attribute("")
    with pytest.raises(InvalidAttributeError):
        Attribute("   ")
    with pytest.raises(InvalidAttributeError):
        Attribute("a\x00b")
    with pytest.raises(InvalidAttributeError):
        Attribute("a", "b\x00c")
    with pytest.raises(InvalidAttributeError):
        Attribute(123)  # type: ignore[arg-type]
    with pytest.raises(InvalidAttributeError):
        Attribute("a", 123)  # type: ignore[arg-type]


def test_empty_value_is_the_short_form_of_a_label() -> None:
    label_only = Attribute("学院")
    with_value = Attribute("学院", "")
    with_value_nonempty = Attribute("学院", "计算机学院")

    assert label_only == with_value  # 空值即“无值标签”的简写
    assert label_only != with_value_nonempty
    assert str(label_only) == "学院"
    assert str(with_value_nonempty) == "学院=计算机学院"


def test_attribute_is_hashable_for_sets() -> None:
    attributes = {Attribute("A"), Attribute("A"), Attribute("B")}
    assert len(attributes) == 2


def test_text_field_has_length_prefix() -> None:
    raw = encode_text_field("学院")
    assert raw[:4] == len("学院".encode("utf-8")).to_bytes(4, "big")
    assert raw[4:].decode("utf-8") == "学院"
