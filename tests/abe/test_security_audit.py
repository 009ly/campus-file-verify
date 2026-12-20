"""阶段 7 安全回归：合谋拼接、统一错误、资源边界与公开面泄漏扫描。"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from campus_file_verify.abe import envelope, hybrid, keyfiles, kpabe, service
from campus_file_verify.abe.adaptation import (
    RecipientKey,
    build_recipient_policy,
)
from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.errors import (
    ABEDecryptError,
    ABEEnvelopeError,
    ABEValidationError,
)
from campus_file_verify.abe.schema import (
    Attribute,
    AttributeSchema,
    SchemaDimension,
    SenderCondition,
)
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths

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
CONDITION_COMBINED = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "本科",
    "专业": "软件工程",
}
GENERIC_DECRYPT_ERROR = "无法解密，可能属性不满足或密文损坏。"


def _setup(rng_factory):
    schema = AttributeSchema.default()
    pk, msk = kpabe.setup(rng=rng_factory(7000))
    params_id = kpabe.public_key_fingerprint(pk)
    recipients: dict[str, RecipientKey] = {}
    for index, (name, attrs) in enumerate(
        (("A", A_ATTRIBUTES), ("B", B_ATTRIBUTES), ("C", C_ATTRIBUTES)),
        start=7010,
    ):
        recipient_policy = build_recipient_policy(schema, attrs)
        secret_key = kpabe.keygen(
            pk,
            msk,
            recipient_policy.policy,
            rng=rng_factory(index),
        )
        recipients[name] = RecipientKey(
            key_id=f"security-key-{name}",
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
):
    return service.publish_package(
        source,
        pk,
        schema,
        SenderCondition.from_mapping(schema, condition),
        distribution_dir,
        package_id=package_id,
        rng=rng_factory(8000 + int.from_bytes(package_id, "big") % 1000),
        created_at="2026-12-20 12:00:00",
    )


def _try_decrypt(package: Path, recipient: RecipientKey, output: Path):
    try:
        return service.decrypt_package(package, recipient, output)
    except ABEDecryptError as exc:
        return exc


def _splice_row(secret_key, target_row, donor_secret, donor_row):
    # 只替换某一策略行在 sk2/sk3/sk4 中的分量；这是可构造的朴素拼接尝试。
    sk2 = list(secret_key.sk2)
    sk3 = list(secret_key.sk3)
    sk4 = list(secret_key.sk4)
    sk2[target_row] = donor_secret.sk2[donor_row]
    sk3[target_row] = donor_secret.sk3[donor_row]
    sk4[target_row] = donor_secret.sk4[donor_row]
    return kpabe.SecretKey(
        policy=secret_key.policy,
        sk1=secret_key.sk1,
        sk2=tuple(sk2),
        sk3=tuple(sk3),
        sk4=tuple(sk4),
    )


def test_cross_recipient_row_splicing_cannot_combine_missing_attributes(
    tmp_path, rng_factory
) -> None:
    """B 与 C 各缺少一个条件维度；尝试拼接对方缺失维度的密钥行仍应失败。"""
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = tmp_path / "报告.txt"
    source.write_bytes(b"collusion check")
    dist = tmp_path / "dist"
    dist.mkdir()

    produced = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_COMBINED,
        distribution_dir=dist,
        package_id=b"\x60" * 16,
        rng_factory=rng_factory,
    )

    for name in ("A", "B", "C"):
        out = tmp_path / f"single-{name}.txt"
        error = _try_decrypt(produced.package_path, recipients[name], out)
        assert isinstance(error, ABEDecryptError), name
        assert not out.exists()

    b = recipients["B"]
    c = recipients["C"]
    b_attrs = tuple(b.recipient_policy.policy.attributes)
    c_attrs = tuple(c.recipient_policy.policy.attributes)

    # 攻击尝试 1：B 有 专业=软件工程，缺少 培养阶段=本科；换入 C 的
    # 培养阶段 own 行分量后，B 的策略与随机化状态不再匹配。
    b_stage_row = b_attrs.index(Attribute("培养阶段", "研究生"))
    c_stage_row = c_attrs.index(Attribute("培养阶段", "本科"))
    forged_b = RecipientKey(
        key_id="forged-b",
        recipient_id="B",
        params_id=b.params_id,
        recipient_policy=b.recipient_policy,
        secret_key=_splice_row(
            b.secret_key,
            b_stage_row,
            c.secret_key,
            c_stage_row,
        ),
    )
    out_b = tmp_path / "forged-b.txt"
    error_b = _try_decrypt(produced.package_path, forged_b, out_b)
    assert isinstance(error_b, ABEDecryptError)
    assert not out_b.exists()

    # 攻击尝试 2：C 有 培养阶段=本科，缺少 专业=软件工程；换入 B 的
    # 专业 own 行分量后同样不能恢复文件。
    c_major_row = c_attrs.index(Attribute("专业", "密码学"))
    b_major_row = b_attrs.index(Attribute("专业", "软件工程"))
    forged_c = RecipientKey(
        key_id="forged-c",
        recipient_id="C",
        params_id=c.params_id,
        recipient_policy=c.recipient_policy,
        secret_key=_splice_row(
            c.secret_key,
            c_major_row,
            b.secret_key,
            b_major_row,
        ),
    )
    out_c = tmp_path / "forged-c.txt"
    error_c = _try_decrypt(produced.package_path, forged_c, out_c)
    assert isinstance(error_c, ABEDecryptError)
    assert not out_c.exists()


def test_wrong_attributes_and_tampered_ciphertext_have_same_public_error(
    tmp_path, rng_factory
) -> None:
    schema, pk, _msk, recipients = _setup(rng_factory)
    source = tmp_path / "report.txt"
    source.write_bytes(b"oracle check")
    dist = tmp_path / "dist"
    dist.mkdir()
    produced = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_CRYPTO,
        distribution_dir=dist,
        package_id=b"\x61" * 16,
        rng_factory=rng_factory,
    )

    wrong_out = tmp_path / "wrong-attributes.txt"
    wrong_error = _try_decrypt(produced.package_path, recipients["C"], wrong_out)
    assert isinstance(wrong_error, ABEDecryptError)
    assert str(wrong_error) == GENERIC_DECRYPT_ERROR
    assert not wrong_out.exists()

    tampered = tmp_path / "tampered.cfvabe"
    raw = bytearray(produced.package_path.read_bytes())
    raw[-1] ^= 0x01
    tampered.write_bytes(bytes(raw))
    tampered_out = tmp_path / "tampered.txt"
    tampered_error = _try_decrypt(tampered, recipients["A"], tampered_out)
    assert isinstance(tampered_error, ABEDecryptError)
    assert str(tampered_error) == str(wrong_error) == GENERIC_DECRYPT_ERROR
    assert not tampered_out.exists()


def test_oversized_section_declaration_and_path_like_names_are_rejected(
    tmp_path, rng_factory
) -> None:
    schema, pk, _msk, _recipients = _setup(rng_factory)
    source = tmp_path / "report.txt"
    source.write_bytes(b"bounds check")
    dist = tmp_path / "dist"
    dist.mkdir()
    produced = _publish(
        schema=schema,
        pk=pk,
        source=source,
        condition=CONDITION_GRADUATE,
        distribution_dir=dist,
        package_id=b"\x62" * 16,
        rng_factory=rng_factory,
    )
    parsed = envelope.read_header(produced.package_path)
    header_dict = json.loads(parsed.header_bytes.decode("utf-8"))
    header_dict["sections"]["file_chunks"]["length"] = 1 << 40
    fake_header = json.dumps(
        header_dict,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    fake = tmp_path / "oversized.cfvabe"
    fake.write_bytes(
        envelope.MAGIC
        + struct.pack(">I", len(fake_header))
        + fake_header
        + produced.package_path.read_bytes()[parsed.payload_offset :]
    )
    with pytest.raises(ABEEnvelopeError):
        envelope.read_header(fake)

    for name in ("../evil.txt", "a/b.txt", r"C:\evil.txt", "bad\x00name", "."):
        with pytest.raises(ABEValidationError):
            hybrid.validate_public_file_name(name)


def _private_marker_schema() -> tuple[AttributeSchema, dict[str, str]]:
    values = {
        "学校": "SECRET-SCHOOL-7f3a9c11",
        "学院": "SECRET-COLLEGE-a1b2c3d4",
        "培养阶段": "SECRET-STAGE-5d6e7f80",
        "专业": "SECRET-MAJOR-9081a2b3",
    }
    schema = AttributeSchema(
        version=1,
        dimensions=tuple(
            SchemaDimension(name, (value,)) for name, value in values.items()
        ),
    )
    return schema, values


def test_public_header_package_audit_db_and_key_file_do_not_leak_private_data(
    tmp_path, rng_factory
) -> None:
    schema, attributes = _private_marker_schema()
    admin_password = "ADMIN-PASSWORD-MARKER-51e2"
    key_password = "KEY-PASSWORD-MARKER-9a7c"
    content_marker = b"FILE-CONTENT-MARKER-4c1d8e2a"
    dist = tmp_path / "dist"
    dist.mkdir()
    paths = AppPaths(tmp_path / "data", distribution_dir=dist)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    authority = AbeAuthority(paths, store)
    service_obj = AbeService(paths, store, authority)
    authority.initialize(admin_password, schema=schema, rng=rng_factory(9000))
    issued = authority.issue_recipient_key(
        "A",
        attributes,
        admin_password,
        key_password,
        rng=rng_factory(9001),
    )
    source = tmp_path / "报告.txt"
    source.write_bytes(content_marker)
    produced = service_obj.publish(
        source,
        SenderCondition.from_mapping(schema, attributes),
        package_id=b"\x63" * 16,
        rng=rng_factory(9002),
    )

    private_values = tuple(attributes.values())
    secrets = (
        *private_values,
        content_marker.decode("ascii"),
        admin_password,
        key_password,
    )
    public_header = envelope.read_header(produced.package_path).header_bytes
    package_bytes = produced.package_path.read_bytes()
    key_file_bytes = issued.key_file_path.read_bytes()
    database_bytes = paths.abe_db_path.read_bytes()
    loaded_msk = authority.unlock_master_secret(admin_password)
    msk_payload = keyfiles.master_secret_key_to_dict(
        loaded_msk.master_secret_key
    )

    for value in private_values:
        assert value.encode("utf-8") not in public_header
        assert value.encode("utf-8") not in package_bytes
        assert value.encode("utf-8") not in database_bytes
        assert value.encode("utf-8") not in key_file_bytes
    assert content_marker not in public_header
    assert content_marker not in package_bytes
    assert content_marker not in database_bytes
    assert content_marker not in key_file_bytes
    for password in (admin_password, key_password):
        assert password.encode("utf-8") not in database_bytes
        assert password.encode("utf-8") not in key_file_bytes
    assert b"cfv-abe-master-secret-key" not in key_file_bytes
    for name in ("alpha", "b1", "b2"):
        assert msk_payload[name].encode("ascii") not in key_file_bytes
    assert all(path.suffix == ".cfvabe" for path in dist.iterdir())
