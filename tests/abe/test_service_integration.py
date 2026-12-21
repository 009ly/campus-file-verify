"""阶段 4–6（纯服务层）：发布、公开列表、A/B/C 解密与篡改检测。"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from campus_file_verify.abe import envelope, hybrid, kpabe, service
from campus_file_verify.abe.adaptation import RecipientKey, build_recipient_policy
from campus_file_verify.abe.errors import (
    ABEDecryptError,
    ABEEnvelopeError,
    ABEFileError,
    ABEHybridError,
    ABEServiceError,
)
from campus_file_verify.abe.pairing import random_gt
from campus_file_verify.abe.schema import AttributeSchema, SenderCondition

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


def _setup(rng_factory, *, schema: AttributeSchema | None = None):
    schema = schema or AttributeSchema.default()
    pk, msk = kpabe.setup(rng=rng_factory(1000))
    params_id = kpabe.public_key_fingerprint(pk)
    recipients: dict[str, RecipientKey] = {}
    for index, (name, attrs) in enumerate(
        (("A", A_ATTRIBUTES), ("B", B_ATTRIBUTES), ("C", C_ATTRIBUTES)),
        start=1010,
    ):
        recipient_policy = build_recipient_policy(schema, attrs)
        secret_key = kpabe.keygen(
            pk,
            msk,
            recipient_policy.policy,
            rng=rng_factory(index),
        )
        recipients[name] = RecipientKey(
            key_id=f"service-key-{name}",
            recipient_id=name,
            params_id=params_id,
            recipient_policy=recipient_policy,
            secret_key=secret_key,
        )
    return schema, pk, msk, recipients


def _publish(
    *,
    schema,
    pk,
    source: Path,
    condition: dict[str, str | None],
    distribution_dir: Path,
    package_id: bytes,
    rng_factory,
    confirm: bool = False,
    created_at: str | None = None,
    progress=None,
):
    condition_obj = SenderCondition.from_mapping(schema, condition)
    return service.publish_package(
        source,
        pk,
        schema,
        condition_obj,
        distribution_dir,
        package_id=package_id,
        rng=rng_factory(2000 + int.from_bytes(package_id, "big") % 1000),
        created_at=created_at or "2026-12-17 18:00:00",
        confirm_all_unrestricted=confirm,
        progress=progress,
    )


def _source(tmp_path: Path, name: str = "定稿.txt", data: bytes = b"secret content\n") -> Path:
    source = tmp_path / name
    source.write_bytes(data)
    return source


def _output_path(tmp_path: Path, stem: str) -> Path:
    output_dir = tmp_path / "outputs"
    output_dir.mkdir(exist_ok=True)
    return output_dir / stem


def _try_decrypt(package: Path, recipient: RecipientKey, output: Path):
    try:
        return service.decrypt_package(package, recipient, output)
    except ABEDecryptError as exc:
        return exc


def test_same_file_reencrypted_produces_different_package_bytes(
    tmp_path, rng_factory
) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path, data=b"same file, different ciphertext")
    dist = tmp_path / "dist"
    dist.mkdir()
    first = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x25" * 16,
        rng_factory=rng_factory,
    )
    second = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x26" * 16,
        rng_factory=rng_factory,
    )
    assert first.package_id != second.package_id
    assert first.package_path.read_bytes() != second.package_path.read_bytes()
    for index, package in enumerate((first, second)):
        out = _output_path(tmp_path, f"reencrypt-{index}.txt")
        service.decrypt_package(package.package_path, recipients["A"], out)
        assert out.read_bytes() == source.read_bytes()


def test_publish_list_and_decrypt_full_roundtrip(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    data = b"secret content\n" * 100
    source = _source(tmp_path, data=data)
    dist = tmp_path / "dist"
    dist.mkdir()
    events: list[tuple[str, int, int]] = []
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=bytes([1]) * 16,
        rng_factory=rng_factory,
        progress=lambda stage, done, total: events.append((stage, done, total)),
    )
    assert result.package_path.exists()
    assert result.package_path.suffix == ".cfvabe"
    assert result.file_name == source.name
    assert result.required_attribute_names == ("学校", "学院", "培养阶段")
    assert any(stage == "正在计算文件摘要" for stage, _done, _total in events)
    assert any(stage == "正在加密文件" for stage, _done, _total in events)
    assert source.read_bytes() == data

    listing = service.scan_distribution(dist)
    assert listing.skipped_count == 0
    assert len(listing.packages) == 1
    assert listing.packages[0].file_name == source.name
    assert listing.packages[0].required_attribute_names == ("学校", "学院", "培养阶段")
    assert listing.packages[0].package_id == "01" * 16

    parsed = envelope.read_header(result.package_path)
    for value in ("JNU", "计算机学院", "研究生", "密码学"):
        assert value.encode("utf-8") not in parsed.header_bytes
    raw_package = result.package_path.read_bytes()
    assert b"secret content\n" not in raw_package
    assert b"JNU" not in raw_package

    for name in ("A", "B"):
        out = _output_path(tmp_path, f"decrypted-{name}.txt")
        events = []
        decrypt_result = service.decrypt_package(
            result.package_path,
            recipients[name],
            out,
            progress=lambda stage, done, total: events.append((stage, done, total)),
        )
        assert out.read_bytes() == data
        assert decrypt_result.file_name == source.name
        assert decrypt_result.original_size == len(data)
        assert decrypt_result.sha256 == hashlib.sha256(data).hexdigest()
        assert any(stage == "正在验证密文完整性" for stage, _done, _total in events)
        assert any(stage == "正在保存解密文件" for stage, _done, _total in events)

    c_out = _output_path(tmp_path, "decrypted-C.txt")
    error = _try_decrypt(result.package_path, recipients["C"], c_out)
    assert isinstance(error, ABEDecryptError)
    assert error.category in {"integrity", "policy_or_ciphertext"}
    assert str(error) == "无法解密，可能属性不满足或密文损坏。"
    assert not c_out.exists()


def test_abc_full_envelope_matrix(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    cases = [
        (CONDITION_GRADUATE, {"A": True, "B": True, "C": False}),
        (CONDITION_CRYPTO, {"A": True, "B": False, "C": False}),
        (CONDITION_OTHER_COLLEGE, {"A": False, "B": False, "C": False}),
    ]
    for package_index, (condition, expected) in enumerate(cases, start=1):
        result = _publish(
            schema=schema,
            pk=pk,
            source=source,
            condition=condition,
            distribution_dir=dist,
            package_id=package_index.to_bytes(16, "big"),
            rng_factory=rng_factory,
        )
        for recipient_name, recipient in recipients.items():
            out = _output_path(
                tmp_path, f"matrix-{package_index}-{recipient_name}.txt"
            )
            outcome = _try_decrypt(result.package_path, recipient, out)
            if expected[recipient_name]:
                assert not isinstance(outcome, Exception)
                assert out.read_bytes() == source.read_bytes()
            else:
                assert isinstance(outcome, ABEDecryptError)
                assert str(outcome) == "无法解密，可能属性不满足或密文损坏。"
                assert not out.exists()


def test_package_import_export_roundtrip_and_no_overwrite(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path, data=b"import-export package body")
    dist = tmp_path / "dist"
    dist.mkdir()
    produced = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x07" * 16,
        rng_factory=rng_factory,
    )

    exported = service.export_package_file(
        produced.package_path,
        tmp_path / "exported.cfvabe",
    )
    assert exported.parent == tmp_path
    assert exported.read_bytes() == produced.package_path.read_bytes()
    with pytest.raises(ABEFileError):
        service.export_package_file(produced.package_path, exported)
    with pytest.raises(ABEFileError):
        service.export_package_file(
            produced.package_path,
            tmp_path / "missing-parent" / "exported.cfvabe",
        )

    dist2 = tmp_path / "dist2"
    dist2.mkdir()
    imported = service.import_package_file(exported, dist2)
    assert imported.package_id == produced.package_id
    assert imported.path == dist2 / f"{produced.package_id}.cfvabe"
    out = _output_path(tmp_path, "imported-output.txt")
    service.decrypt_package(imported.path, recipients["A"], out)
    assert out.read_bytes() == source.read_bytes()

    with pytest.raises(ABEFileError):
        service.import_package_file(exported, dist2)
    # 已在分发目录中的同一文件不复制也不报错。
    same = service.import_package_file(imported.path, dist2)
    assert same.path == imported.path
    bad = tmp_path / "bad.cfvabe"
    bad.write_bytes(b"not a package")
    with pytest.raises(ABEEnvelopeError):
        service.import_package_file(bad, dist2)


def test_public_list_skips_bad_and_temporary_files(tmp_path, rng_factory) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x02" * 16,
        rng_factory=rng_factory,
    )
    (dist / "broken.cfvabe").write_bytes(b"not a package")
    (dist / "ignored.tmp").write_bytes(b"temporary")
    listing = service.scan_distribution(dist)
    assert len(listing.packages) == 1
    assert listing.skipped_count == 1


def test_all_unrestricted_requires_confirmation(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist_a = tmp_path / "dist-a"
    dist_a.mkdir()
    with pytest.raises(ABEServiceError):
        _publish(
            schema=schema,
            pk=pk,
            source=source,
            condition={},
            distribution_dir=dist_a,
            package_id=b"\x03" * 16,
            rng_factory=rng_factory,
        )
    assert list(dist_a.iterdir()) == []
    dist_b = tmp_path / "dist-b"
    dist_b.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition={},
        distribution_dir=dist_b,
        package_id=b"\x04" * 16,
        rng_factory=rng_factory,
        confirm=True,
    )
    parsed = envelope.read_header(result.package_path)
    assert parsed.header.required_attribute_names == ()
    out = _output_path(tmp_path, "all-unrestricted.txt")
    service.decrypt_package(result.package_path, recipients["C"], out)
    assert out.read_bytes() == source.read_bytes()


def test_publish_rejects_existing_package_and_does_not_overwrite(tmp_path, rng_factory) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    params = {
        "package_id": b"\x05" * 16,
        "condition": CONDITION_GRADUATE,
    }
    _publish(
        schema=schema,
        pk=pk,
        source=source,
        distribution_dir=dist,
        rng_factory=rng_factory,
        **params,
    )
    before = list(dist.iterdir())
    with pytest.raises(ABEFileError):
        _publish(
            schema=schema,
            pk=pk,
            source=source,
            distribution_dir=dist,
            rng_factory=rng_factory,
            **params,
        )
    assert list(dist.iterdir()) == before


def test_publish_rejects_missing_distribution_directory(tmp_path, rng_factory) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = _source(tmp_path)
    with pytest.raises(ABEFileError):
        _publish(
            schema=schema,
            pk=pk,
            source=source,
            condition=CONDITION_GRADUATE,
            distribution_dir=tmp_path / "missing-dist",
            package_id=b"\x08" * 16,
            rng_factory=rng_factory,
        )


def test_package_transfer_write_failure_removes_temporary_file(
    tmp_path, rng_factory, monkeypatch
) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    produced = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x09" * 16,
        rng_factory=rng_factory,
    )
    export_dir = tmp_path / "export"
    export_dir.mkdir()
    target = export_dir / "exported.cfvabe"

    def deny_commit(*args, **kwargs):
        raise PermissionError("simulated permission denied")

    from campus_file_verify import fileops

    monkeypatch.setattr(fileops, "_commit_temporary", deny_commit)
    with pytest.raises(ABEFileError):
        service.export_package_file(produced.package_path, target)
    assert not target.exists()
    assert list(export_dir.iterdir()) == []


def test_publish_failure_leaves_no_valid_or_temporary_package(
    tmp_path, rng_factory, monkeypatch
) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()

    def fail_file_encryption(*args, **kwargs):
        raise ABEHybridError("simulated write failure")

    monkeypatch.setattr(hybrid, "encrypt_file_chunks", fail_file_encryption)
    with pytest.raises(ABEHybridError):
        _publish(
            schema=schema,
            pk=pk,
            source=source,
            condition=CONDITION_GRADUATE,
            distribution_dir=dist,
            package_id=b"\x06" * 16,
            rng_factory=rng_factory,
        )
    assert list(dist.iterdir()) == []


def test_empty_and_one_byte_files_roundtrip(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    dist = tmp_path / "dist"
    dist.mkdir()
    for index, data in enumerate((b"", b"x")):
        source = _source(tmp_path, name=f"small-{index}.bin", data=data)
        result = _publish(
            schema=schema,
            pk=pk,
            source=source,
            condition=CONDITION_GRADUATE,
            distribution_dir=dist,
            package_id=(0x10 + index).to_bytes(16, "big"),
            rng_factory=rng_factory,
        )
        out = _output_path(tmp_path, f"small-out-{index}.bin")
        service.decrypt_package(result.package_path, recipients["A"], out)
        assert out.read_bytes() == data


def test_ten_mib_file_streaming_roundtrip(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    data = (b"0123456789abcdef" * (10 * 1024 * 1024 // 16))
    source = _source(tmp_path, name="large.bin", data=data)
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x20" * 16,
        rng_factory=rng_factory,
    )
    parsed = envelope.read_header(result.package_path)
    assert parsed.header.file_chunks.length == 16 * 1024 * 1024 + 4 * 16
    out = _output_path(tmp_path, "large-out.bin")
    service.decrypt_package(result.package_path, recipients["A"], out)
    assert out.stat().st_size == len(data)
    assert hashlib.sha256(out.read_bytes()).hexdigest() == hashlib.sha256(data).hexdigest()


def test_decrypt_rejects_existing_output_without_overwriting(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x21" * 16,
        rng_factory=rng_factory,
    )
    out = _output_path(tmp_path, "existing.bin")
    out.write_bytes(b"keep me")
    with pytest.raises(ABEFileError):
        service.decrypt_package(result.package_path, recipients["A"], out)
    assert out.read_bytes() == b"keep me"


def test_second_pass_write_failure_leaves_no_final_or_temp_output(
    tmp_path, rng_factory, monkeypatch
) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x23" * 16,
        rng_factory=rng_factory,
    )
    out = _output_path(tmp_path, "second-pass-failure.bin")

    def fail_second_pass(
        stream,
        file_key,
        package_id,
        header_digest,
        plan,
        expected_sha256,
        output,
        *,
        progress=None,
    ):
        output.write(b"partial plaintext before failure")
        raise ABEHybridError("模拟第二遍写出失败")

    monkeypatch.setattr(
        service.hybrid,
        "decrypt_file_chunks_to_stream",
        fail_second_pass,
    )
    with pytest.raises(ABEDecryptError):
        service.decrypt_package(result.package_path, recipients["A"], out)
    assert not out.exists()
    assert not [item for item in out.parent.iterdir() if item.suffix == ".tmp"]


def test_parameter_mismatch_reports_specific_safe_error(tmp_path, rng_factory) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x22" * 16,
        rng_factory=rng_factory,
    )
    mismatched_key = replace(recipients["A"], params_id="f" * 64)
    out = _output_path(tmp_path, "mismatch-params.bin")
    with pytest.raises(ABEDecryptError) as exc_info:
        service.decrypt_package(result.package_path, mismatched_key, out)
    assert exc_info.value.category == "parameter_mismatch"
    assert "参数" in str(exc_info.value)
    assert not out.exists()

    schema_v2 = AttributeSchema(version=2, dimensions=schema.dimensions)
    v2_policy = build_recipient_policy(schema_v2, A_ATTRIBUTES)
    v2_secret = kpabe.keygen(pk, _msk, v2_policy.policy, rng=rng_factory(3000))
    v2_key = RecipientKey(
        key_id="schema-v2",
        recipient_id="A",
        params_id=recipients["A"].params_id,
        recipient_policy=v2_policy,
        secret_key=v2_secret,
    )
    out2 = _output_path(tmp_path, "mismatch-schema.bin")
    with pytest.raises(ABEDecryptError) as exc_info:
        service.decrypt_package(result.package_path, v2_key, out2)
    assert exc_info.value.category == "parameter_mismatch"
    assert not out2.exists()


def _tamper_package(
    package: Path,
    destination: Path,
    mutate,
) -> Path:
    raw = bytearray(package.read_bytes())
    parsed = envelope.read_header(package)
    mutate(raw, parsed)
    destination.write_bytes(bytes(raw))
    return destination


def test_tampered_header_manifest_abe_and_file_chunks_are_rejected(
    tmp_path, rng_factory
) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path, name="report.txt", data=b"tamper-check")
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x23" * 16,
        rng_factory=rng_factory,
    )
    parsed = envelope.read_header(result.package_path)
    package = result.package_path
    header_start = len(envelope.MAGIC) + envelope.HEADER_LENGTH_BYTES
    payload_start = parsed.payload_offset

    def flip_section(raw: bytearray, name: str, position: int = 0) -> None:
        section_range = parsed.section(name)
        raw[payload_start + section_range.offset + position] ^= 0x01

    cases = []

    def header_change(raw, _parsed) -> None:
        name_index = _parsed.header_bytes.index(b"report.txt")
        raw[header_start + name_index : header_start + name_index + len(b"report.txt")] = b"repOrt.txt"

    cases.append(("header", header_change))

    def manifest_change(raw, _parsed) -> None:
        flip_section(raw, "encrypted_manifest")

    cases.append(("manifest", manifest_change))

    def file_change(raw, _parsed) -> None:
        flip_section(raw, "file_chunks")

    cases.append(("file", file_change))

    def abe_ct5_change(raw, _parsed) -> None:
        section_range = _parsed.section("abe_ciphertext")
        start = payload_start + section_range.offset
        raw_abe = bytes(raw[start : start + section_range.length])
        blocks = envelope.deserialize_abe_ciphertext(raw_abe)
        new_blocks = replace(blocks, ct5=random_gt(rng_factory(4000)))
        new_abe = envelope.serialize_abe_ciphertext(new_blocks)
        assert len(new_abe) == section_range.length
        raw[start : start + section_range.length] = new_abe

    cases.append(("abe", abe_ct5_change))

    for name, mutate in cases:
        tampered = _tamper_package(
            package,
            tmp_path / f"tampered-{name}.cfvabe",
            mutate,
        )
        out = _output_path(tmp_path, f"tampered-{name}.out")
        error = _try_decrypt(tampered, recipients["A"], out)
        assert isinstance(error, ABEDecryptError), name
        assert str(error) == "无法解密，可能属性不满足或密文损坏。"
        assert not out.exists(), name

    # 截断包也不能产生部分输出。
    truncated = tmp_path / "truncated.cfvabe"
    truncated.write_bytes(package.read_bytes()[:-1])
    out = _output_path(tmp_path, "truncated.out")
    error = _try_decrypt(truncated, recipients["A"], out)
    assert isinstance(error, ABEDecryptError)
    assert not out.exists()


def test_unicode_filename_roundtrip(tmp_path, rng_factory) -> None:
    """验证中文文件名和中文属性值在真实密文包中的最终往返。"""
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = _source(tmp_path, name="报告.txt", data="中文内容".encode("utf-8"))
    dist = tmp_path / "dist"
    dist.mkdir()
    result = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x24" * 16,
        rng_factory=rng_factory,
    )
    out = _output_path(tmp_path, "报告-decrypted.txt")
    service.decrypt_package(result.package_path, recipients["A"], out)
    assert out.read_bytes() == source.read_bytes()
