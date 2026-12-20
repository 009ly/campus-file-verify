"""配对后端、哈希到 G1、随机源和群元素编码测试。"""

from __future__ import annotations

import importlib.metadata
import shutil
from pathlib import Path

import pytest

from campus_file_verify.abe import pairing
from campus_file_verify.abe.errors import (
    ABEBackendError,
    ABEValidationError,
    InvalidEncodingError,
    RandomnessError,
)


def test_mcl_loader_is_idempotent() -> None:
    assert pairing._load_mcl() is pairing._load_mcl()


def test_mcl_loader_rejects_missing_or_wrong_version(monkeypatch) -> None:
    monkeypatch.setattr(pairing, "_MCL_IMPLEMENTATION", None)

    def wrong_version(_name: str) -> str:
        return "9.9.9"

    monkeypatch.setattr(pairing.importlib.metadata, "version", wrong_version)
    with pytest.raises(ABEBackendError) as wrong:
        pairing._load_mcl()
    assert pairing.EXPECTED_MCLBN256_VERSION in str(wrong.value)

    def missing(_name: str) -> str:
        raise importlib.metadata.PackageNotFoundError("mclbn256")

    monkeypatch.setattr(pairing.importlib.metadata, "version", missing)
    with pytest.raises(ABEBackendError) as absent:
        pairing._load_mcl()
    assert "mclbn256" in str(absent.value)


def test_deferred_temporary_directory_keeps_mcl_dll_path() -> None:
    with pairing._DeferredTemporaryDirectory() as directory:
        path = Path(directory.name)
        marker = path / "loaded-dll-marker"
        marker.write_text("x", encoding="utf-8")
    assert marker.is_file()
    shutil.rmtree(path)


def test_group_order_and_identity() -> None:
    g1 = pairing.g1_generator()
    g2 = pairing.g2_generator()

    assert g1.valid() and g1.valid_order()
    assert g2.valid() and g2.valid_order()
    assert pairing.g1_identity().zero()
    assert pairing.g2_identity().zero()
    assert (g1 * pairing.scalar(pairing.ORDER - 1) + g1) == pairing.g1_identity()
    assert (g2 * pairing.scalar(pairing.ORDER - 1) + g2) == pairing.g2_identity()


def test_pairing_is_bilinear_and_nondegenerate() -> None:
    g1 = pairing.g1_generator()
    g2 = pairing.g2_generator()
    a = pairing.scalar(7)
    b = pairing.scalar(11)

    egg = pairing.pairing(g1, g2)
    assert egg == pairing.pairing(g1, g2)
    assert egg != pairing.gt_identity()
    assert pairing.pairing(g1 * a, g2 * b) == egg.pow(a * b)
    assert pairing.pairing(g1, g2 * a) == egg.pow(a)


@pytest.mark.parametrize(
    "serialize, deserialize, point",
    [
        (pairing.serialize_g1, pairing.deserialize_g1, lambda: pairing.g1_generator()),
        (pairing.serialize_g1, pairing.deserialize_g1, pairing.g1_identity),
        (pairing.serialize_g2, pairing.deserialize_g2, lambda: pairing.g2_generator()),
        (pairing.serialize_g2, pairing.deserialize_g2, pairing.g2_identity),
        (
            pairing.serialize_gt,
            pairing.deserialize_gt,
            lambda: pairing.pairing(
                pairing.g1_generator(), pairing.g2_generator()
            ),
        ),
        (pairing.serialize_gt, pairing.deserialize_gt, pairing.gt_identity),
    ],
)
def test_group_serialization_roundtrip(serialize, deserialize, point) -> None:
    value = point()
    encoded = serialize(value)
    assert isinstance(encoded, bytes)
    assert deserialize(encoded) == value


def test_group_serialization_lengths() -> None:
    assert len(pairing.serialize_g1(pairing.g1_generator())) == pairing.G1_BYTES == 32
    assert len(pairing.serialize_g2(pairing.g2_generator())) == pairing.G2_BYTES == 64
    assert (
        len(
            pairing.serialize_gt(
                pairing.pairing(pairing.g1_generator(), pairing.g2_generator())
            )
        )
        == pairing.GT_BYTES
        == 384
    )


def test_scalar_serialization_roundtrip() -> None:
    for value in (0, 1, 123456789, pairing.ORDER - 1):
        scalar = pairing.scalar(value)
        encoded = pairing.serialize_scalar(scalar)
        assert len(encoded) == pairing.SCALAR_BYTES == 32
        assert pairing.scalar_to_int(pairing.deserialize_scalar(encoded)) == value


@pytest.mark.parametrize(
    "deserialize, data",
    [
        (pairing.deserialize_g1, b""),
        (pairing.deserialize_g1, b"\x00" * 31),
        (pairing.deserialize_g1, b"\x00" * 33),
        (pairing.deserialize_g1, b"\xff" * 32),
        (pairing.deserialize_g2, b""),
        (pairing.deserialize_g2, b"\x00" * 63),
        (pairing.deserialize_g2, b"\xff" * 64),
        (pairing.deserialize_gt, b""),
        (pairing.deserialize_gt, b"\x00" * 383),
        (pairing.deserialize_gt, bytes(pairing.GT_BYTES)),
        (pairing.deserialize_scalar, b"\x00"),
    ],
)
def test_serialization_rejects_bad_encoding(deserialize, data) -> None:
    with pytest.raises(InvalidEncodingError):
        deserialize(data)


def test_serialization_rejects_wrong_type() -> None:
    with pytest.raises(ABEValidationError):
        pairing.serialize_g1(pairing.g2_generator())
    with pytest.raises(ABEValidationError):
        pairing.deserialize_g1("not-bytes")  # type: ignore[arg-type]


def test_gt_zero_is_not_group_identity() -> None:
    assert pairing.gt_is_zero(pairing.GT())
    assert not pairing.gt_is_zero(pairing.gt_identity())
    with pytest.raises(ABEValidationError):
        pairing.serialize_gt(pairing.GT())


def test_hash_to_g1_is_deterministic_and_valid() -> None:
    first = pairing.hash_to_g1(b"domain", b"message")
    second = pairing.hash_to_g1(b"domain", b"message")
    assert first == second
    assert first.valid() and first.valid_order() and not first.zero()


def test_hash_to_g1_domain_and_message_separation() -> None:
    values = [
        pairing.hash_to_g1(b"domain-a", b"message"),
        pairing.hash_to_g1(b"domain-b", b"message"),
        pairing.hash_to_g1(b"domain-a", b"other"),
        # 长度前缀必须使两种拆分产生不同结果。
        pairing.hash_to_g1(b"ab", b"c"),
        pairing.hash_to_g1(b"a", b"bc"),
    ]
    for first in range(len(values)):
        for second in range(first + 1, len(values)):
            assert values[first] != values[second]


def test_hash_to_g1_requires_bytes() -> None:
    with pytest.raises(ABEValidationError):
        pairing.hash_to_g1("domain", b"message")  # type: ignore[arg-type]
    with pytest.raises(ABEValidationError):
        pairing.hash_to_g1(b"domain", "message")  # type: ignore[arg-type]


def test_random_scalar_default_uses_system_source() -> None:
    value = pairing.random_scalar()
    assert isinstance(value, pairing.Fr)
    assert 0 <= pairing.scalar_to_int(value) < pairing.ORDER


def test_random_scalar_custom_source() -> None:
    seen: list[int] = []

    def source(bound: int) -> int:
        seen.append(bound)
        return 7

    assert pairing.scalar_to_int(pairing.random_scalar(source)) == 7
    assert seen == [pairing.ORDER]


def test_random_nonzero_scalar_retries_zero() -> None:
    outputs = iter([0, 0, 42])

    def source(bound: int) -> int:
        return next(outputs)

    assert pairing.scalar_to_int(pairing.random_nonzero_scalar(source)) == 42


def test_random_sources_reject_invalid_output() -> None:
    with pytest.raises(RandomnessError):
        pairing.random_scalar(lambda bound: bound)
    with pytest.raises(RandomnessError):
        pairing.random_scalar(lambda bound: -1)
    with pytest.raises(RandomnessError):
        pairing.random_nonzero_scalar(lambda bound: 0)


def test_random_gt_is_pairing_power_of_scalar() -> None:
    source = lambda bound: 19
    expected = pairing.pairing(
        pairing.g1_generator(), pairing.g2_generator()
    ).pow(pairing.scalar(19))
    assert pairing.random_gt(source) == expected
