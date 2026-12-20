"""阶段 4：混合加密、清单、ABE 密文编码和密文包公开格式测试。"""

from __future__ import annotations

import hashlib
import io
import json
import struct
from pathlib import Path

import pytest

from campus_file_verify.abe import envelope, hybrid, kpabe
from campus_file_verify.abe.errors import (
    ABEEnvelopeError,
    ABEHybridError,
    ABEValidationError,
)
from campus_file_verify.abe.pairing import random_gt
from campus_file_verify.abe.schema import Attribute
from campus_file_verify.timeutil import format_timestamp


def _file_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_plan(tmp_path: Path, data: bytes):
    source = tmp_path / "source.bin"
    source.write_bytes(data)
    plan = hybrid.plan_file(len(data))
    return source, plan


def _ciphertext_blocks(rng_factory):
    schema = Attribute("学院", "计算机学院")
    pk, msk = kpabe.setup(rng=rng_factory(101))
    ciphertext = kpabe.encrypt(
        pk,
        [schema],
        random_gt(rng_factory(102)),
        rng=rng_factory(103),
    )
    return pk, msk, ciphertext.blocks


# ------------------------------------------------------------------ plans


def test_plan_default_padding_buckets_and_chunk_counts() -> None:
    assert hybrid.plan_file(0).padded_size == 64 * 1024
    assert hybrid.plan_file(1).padded_size == 64 * 1024
    assert hybrid.plan_file(64 * 1024).padded_size == 64 * 1024
    assert hybrid.plan_file(64 * 1024 + 1).padded_size == 256 * 1024
    plan = hybrid.plan_file(10 * 1024 * 1024)
    assert plan.padded_size == 16 * 1024 * 1024
    assert plan.chunk_count == 4
    assert plan.ciphertext_size == plan.padded_size + 4 * hybrid.TAG_BYTES
    assert plan.chunk_plaintext_size(3) == 4 * 1024 * 1024
    custom = hybrid.plan_file(0, chunk_size=8, buckets=(10, 32))
    assert custom.padded_size == 10
    assert custom.chunk_count == 2
    assert custom.chunk_plaintext_size(0) == 8
    assert custom.chunk_plaintext_size(1) == 2


def test_plan_over_max_bucket_rounds_to_largest_bucket() -> None:
    plan = hybrid.plan_file(hybrid.MAX_PADDING_BUCKET + 1)
    assert plan.padded_size == 2 * hybrid.MAX_PADDING_BUCKET


def test_file_name_sanitization_and_validation() -> None:
    assert hybrid.sanitize_file_name("实验报告-定稿.pdf") == "实验报告-定稿.pdf"
    assert hybrid.sanitize_file_name("../evil/报告.txt") == "报告.txt"
    assert hybrid.sanitize_file_name("a<b>c?.txt") == "a_b_c_.txt"
    assert hybrid.sanitize_file_name("CON") == "_CON"
    assert hybrid.validate_public_file_name("实验报告-定稿.pdf") == "实验报告-定稿.pdf"
    for bad in ("", ".", "..", "a/b", "a\\b", "a\nb", "a\x00b", "x" * 256):
        with pytest.raises(ABEValidationError):
            hybrid.validate_public_file_name(bad)


# -------------------------------------------------------------- hybrid


def test_hybrid_key_derivation_domain_separation(rng_factory) -> None:
    message = random_gt(rng_factory(1))
    package_id = bytes(range(16))
    file_key, manifest_key = hybrid.derive_hybrid_keys(message, package_id)
    assert len(file_key) == len(manifest_key) == 32
    assert file_key != manifest_key
    assert hybrid.derive_hybrid_keys(message, package_id) == (file_key, manifest_key)
    assert hybrid.derive_hybrid_keys(
        random_gt(rng_factory(2)), package_id
    ) != (file_key, manifest_key)
    assert hybrid.derive_hybrid_keys(
        message, bytes(reversed(range(16)))
    ) != (file_key, manifest_key)


def test_nonce_derivation_is_purpose_and_index_separated() -> None:
    package_id = bytes(range(16))
    manifest_nonce = hybrid.derive_nonce(package_id, b"manifest", 0)
    first_chunk = hybrid.derive_nonce(package_id, b"file", 0)
    second_chunk = hybrid.derive_nonce(package_id, b"file", 1)
    assert len(manifest_nonce) == len(first_chunk) == len(second_chunk) == 12
    assert len({manifest_nonce, first_chunk, second_chunk}) == 3


def test_manifest_roundtrip_and_tamper_detection(tmp_path) -> None:
    source, plan = _make_plan(tmp_path, b"secret content")
    manifest = hybrid.build_manifest(
        file_name="定稿.txt",
        original_size=plan.original_size,
        file_sha256_hex=hybrid.file_sha256(source),
        plan=plan,
        created_at="2026-12-17 18:00:00",
    )
    key = hashlib.sha256(b"manifest-key").digest()
    package_id = bytes(range(16))
    header_digest = hashlib.sha256(b"header").digest()
    ciphertext = hybrid.encrypt_manifest(manifest, key, package_id, header_digest)
    assert len(ciphertext) == hybrid.manifest_ciphertext_length(manifest)
    assert hybrid.decrypt_manifest(ciphertext, key, package_id, header_digest) == manifest

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(ABEHybridError):
        hybrid.decrypt_manifest(bytes(tampered), key, package_id, header_digest)
    with pytest.raises(ABEHybridError):
        hybrid.decrypt_manifest(ciphertext, key, package_id, b"x" * 32)


def test_manifest_validation_rejects_bad_or_unknown_fields(tmp_path) -> None:
    source, plan = _make_plan(tmp_path, b"data")
    manifest = hybrid.build_manifest(
        file_name="a.txt",
        original_size=plan.original_size,
        file_sha256_hex=hybrid.file_sha256(source),
        plan=plan,
        created_at=format_timestamp(),
    )
    with pytest.raises(ABEHybridError):
        hybrid.validate_manifest({**manifest, "unknown": 1})
    with pytest.raises(ABEHybridError):
        hybrid.validate_manifest({**manifest, "chunk_count": 999})
    with pytest.raises(ABEHybridError):
        hybrid.validate_manifest({**manifest, "chunk_size": 1})
    with pytest.raises(ABEHybridError):
        hybrid.validate_manifest({**manifest, "padding": "no"})
    with pytest.raises(ABEHybridError):
        hybrid.validate_manifest({**manifest, "sha256": "z" * 64})


def test_manifest_checksum_and_padding_consistency(tmp_path) -> None:
    source, plan = _make_plan(tmp_path, b"data")
    manifest = hybrid.build_manifest(
        file_name="a.txt",
        original_size=plan.original_size,
        file_sha256_hex=hybrid.file_sha256(source),
        plan=plan,
        created_at="2026-12-17 18:00:00",
    )
    assert manifest["padded_size"] == plan.padded_size
    assert manifest["chunk_count"] == plan.chunk_count
    assert manifest["sha256"] == _file_hash(b"data")


@pytest.mark.parametrize("size", [0, 1, 7, 8, 10, 11, 32, 33])
def test_file_chunk_roundtrip_with_custom_small_plan(tmp_path, size) -> None:
    data = bytes(index % 251 for index in range(size))
    source = tmp_path / f"file-{size}.bin"
    source.write_bytes(data)
    plan = hybrid.plan_file(size, chunk_size=8, buckets=(10, 32))
    package_id = bytes(range(16))
    header_digest = hashlib.sha256(b"public header").digest()
    key = hashlib.sha256(b"file key").digest()
    sink = io.BytesIO()
    actual_hash = hybrid.encrypt_file_chunks(
        source,
        sink,
        key,
        package_id,
        header_digest,
        plan,
    )
    assert actual_hash == _file_hash(data)
    ciphertext = sink.getvalue()
    assert len(ciphertext) == plan.ciphertext_size

    recovered_hash = hybrid.verify_file_chunks(
        io.BytesIO(ciphertext),
        key,
        package_id,
        header_digest,
        plan,
        _file_hash(data),
    )
    assert recovered_hash == _file_hash(data)

    output = io.BytesIO()
    hybrid.decrypt_file_chunks_to_stream(
        io.BytesIO(ciphertext),
        key,
        package_id,
        header_digest,
        plan,
        _file_hash(data),
        output,
    )
    assert output.getvalue() == data


def test_file_chunk_tamper_and_truncation_are_rejected(tmp_path) -> None:
    data = b"0123456789abcdef" * 2
    source = tmp_path / "tamper.bin"
    source.write_bytes(data)
    plan = hybrid.plan_file(len(data), chunk_size=16, buckets=(32,))
    package_id = bytes(range(16))
    header_digest = hashlib.sha256(b"header").digest()
    key = hashlib.sha256(b"key").digest()
    sink = io.BytesIO()
    hybrid.encrypt_file_chunks(source, sink, key, package_id, header_digest, plan)
    ciphertext = sink.getvalue()

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(ABEHybridError):
        hybrid.verify_file_chunks(
            io.BytesIO(bytes(tampered)),
            key,
            package_id,
            header_digest,
            plan,
            _file_hash(data),
        )
    with pytest.raises(ABEHybridError):
        hybrid.verify_file_chunks(
            io.BytesIO(ciphertext[:-1]),
            key,
            package_id,
            header_digest,
            plan,
            _file_hash(data),
        )
    with pytest.raises(ABEHybridError):
        hybrid.verify_file_chunks(
            io.BytesIO(ciphertext),
            key,
            package_id,
            header_digest,
            plan,
            "0" * 64,
        )


# ------------------------------------------------------------ envelope


def _dummy_header(
    *,
    abe_length: int = 10,
    manifest_length: int = 20,
    file_length: int = 30,
    **overrides,
) -> envelope.EnvelopeHeader:
    defaults = {
        "params_id": "0" * 64,
        "schema_version": 1,
        "package_id": "1" * 32,
        "file_name": "报告.txt",
        "required_attribute_names": ("学院",),
        "abe_ciphertext": envelope.SectionRange(0, abe_length),
        "encrypted_manifest": envelope.SectionRange(abe_length, manifest_length),
        "file_chunks": envelope.SectionRange(
            abe_length + manifest_length, file_length
        ),
    }
    defaults.update(overrides)
    return envelope.EnvelopeHeader(**defaults)


def test_header_roundtrip_and_public_field_validation() -> None:
    header = _dummy_header()
    raw = header.to_bytes()
    assert envelope.parse_header_bytes(raw) == header
    parsed = json.loads(raw.decode("utf-8"))
    assert set(parsed) == {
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
    assert parsed["format"] == "cfv-abe-envelope"
    assert parsed["required_attribute_names"] == ["学院"]

    pretty = json.dumps(parsed, ensure_ascii=False, indent=2).encode("utf-8")
    with pytest.raises(ABEEnvelopeError):
        envelope.parse_header_bytes(pretty)
    with pytest.raises(ABEEnvelopeError):
        envelope.EnvelopeHeader.from_dict({**parsed, "extra": 1})
    with pytest.raises(ABEEnvelopeError):
        envelope.EnvelopeHeader.from_dict({**parsed, "file_name": "../evil.txt"})
    with pytest.raises(ABEEnvelopeError):
        envelope.EnvelopeHeader.from_dict({**parsed, "version": 2})
    with pytest.raises(ABEEnvelopeError):
        envelope.EnvelopeHeader.from_dict(
            {**parsed, "required_attribute_names": ["学院", "学院"]}
        )
    with pytest.raises(ABEEnvelopeError):
        envelope.EnvelopeHeader.from_dict(
            {
                **parsed,
                "sections": {
                    "abe_ciphertext": {"offset": 1, "length": 10},
                    "encrypted_manifest": {"offset": 11, "length": 20},
                    "file_chunks": {"offset": 31, "length": 30},
                },
            }
        )


def test_abe_ciphertext_serialization_roundtrip_and_negative_cases(rng_factory) -> None:
    _pk, _msk, blocks = _ciphertext_blocks(rng_factory)
    encoded = envelope.serialize_abe_ciphertext(blocks)
    assert envelope.deserialize_abe_ciphertext(encoded) == blocks
    # 属性值/名称和 ANY 都不进入二进制 ABE 密文分节。
    for fragment in (b"JNU", "计算机学院".encode("utf-8"), b"__ANY__"):
        assert fragment not in encoded

    tampered = bytearray(encoded)
    tampered[0] = 2
    with pytest.raises(ABEEnvelopeError):
        envelope.deserialize_abe_ciphertext(bytes(tampered))
    with pytest.raises(ABEEnvelopeError):
        envelope.deserialize_abe_ciphertext(encoded[:-1])
    with pytest.raises(ABEEnvelopeError):
        envelope.deserialize_abe_ciphertext(encoded + b"\x00")
    with pytest.raises(ABEEnvelopeError):
        envelope.deserialize_abe_ciphertext(b"\x01")


def test_write_envelope_atomic_and_failure_cleanup(tmp_path) -> None:
    header = _dummy_header(abe_length=1, manifest_length=1, file_length=1)
    target = tmp_path / "package.cfvabe"

    def write_chunks(_handle) -> None:
        _handle.write(b"z")

    envelope.write_envelope(
        target,
        header,
        b"a",
        b"m",
        write_chunks,
    )
    parsed = envelope.read_header(target)
    assert parsed.header == header
    assert envelope.read_section(target, parsed, "abe_ciphertext") == b"a"
    assert envelope.read_section(target, parsed, "encrypted_manifest") == b"m"

    def fail_chunks(_handle) -> None:
        raise RuntimeError("simulated failure")

    second = tmp_path / "failure.cfvabe"
    with pytest.raises(RuntimeError):
        envelope.write_envelope(second, header, b"a", b"m", fail_chunks)
    assert not second.exists()
    assert not [item for item in tmp_path.iterdir() if item.suffix == ".tmp"]

    with pytest.raises(FileExistsError):
        envelope.write_envelope(target, header, b"a", b"m", write_chunks)


def test_read_header_rejects_bad_magic_and_length(tmp_path) -> None:
    header = _dummy_header(abe_length=1, manifest_length=1, file_length=1)
    target = tmp_path / "package.cfvabe"
    envelope.write_envelope(target, header, b"a", b"m", lambda handle: handle.write(b"z"))
    raw = bytearray(target.read_bytes())
    raw[0] ^= 0x01
    bad = tmp_path / "bad.cfvabe"
    bad.write_bytes(bytes(raw))
    with pytest.raises(ABEEnvelopeError):
        envelope.read_header(bad)

    raw2 = bytearray(target.read_bytes())
    raw2[-1] = 0
    truncated = tmp_path / "short.cfvabe"
    truncated.write_bytes(bytes(raw2[:-1]))
    with pytest.raises(ABEEnvelopeError):
        envelope.read_header(truncated)


def test_header_max_size_limit() -> None:
    names = tuple(f"属性维度{i:05d}" for i in range(10000))
    header = _dummy_header(required_attribute_names=names)
    with pytest.raises(ABEEnvelopeError):
        header.to_bytes()


def test_file_plan_rejects_inconsistent_values(tmp_path) -> None:
    with pytest.raises(ABEValidationError):
        hybrid.FilePlan(
            original_size=10,
            padded_size=10,
            chunk_size=4,
            chunk_count=1,
        )
    with pytest.raises(ABEValidationError):
        hybrid.FilePlan(
            original_size=11,
            padded_size=10,
            chunk_size=4,
            chunk_count=3,
        )


def test_suite_identifier_matches_plan_header_contract() -> None:
    assert kpabe.SUITE_ID == "fabesa-fig4-kpabe-mcl-bn254-v1"
    assert envelope.SUITE == kpabe.SUITE_ID
