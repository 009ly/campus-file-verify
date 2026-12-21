"""v2 密文包发送者签名的绑定范围与篡改检测测试。"""

from __future__ import annotations

from dataclasses import replace

import pytest

from campus_file_verify.abe import envelope, hybrid, package_signature
from campus_file_verify.abe.errors import ABEPackageSignatureError
from campus_file_verify.crypto import generate_key_pair
from campus_file_verify.signing import RsaSigner


def _header(*, version: int = 2) -> envelope.EnvelopeHeader:
    return envelope.EnvelopeHeader(
        params_id="0" * 64,
        schema_version=1,
        package_id="1" * 32,
        file_name="报告.txt",
        required_attribute_names=("学院",),
        abe_ciphertext=envelope.SectionRange(0, 10),
        encrypted_manifest=envelope.SectionRange(10, 20),
        file_chunks=envelope.SectionRange(30, 30),
        version=version,
    )


def test_signed_manifest_binds_header_abe_and_file_fields() -> None:
    signer = RsaSigner.from_private_key(generate_key_pair())
    plan = hybrid.plan_file(100)
    base = hybrid.build_manifest(
        file_name="报告.txt",
        original_size=100,
        file_sha256_hex="ab" * 32,
        plan=plan,
        created_at="2026-12-21 10:00:00",
    )
    skeleton = package_signature.build_signed_manifest_skeleton(
        base,
        schema_sha256="cd" * 32,
        signer=signer,
    )
    header = _header(version=2)
    header_digest = envelope.compute_header_digest(header.to_bytes())
    abe_digest = "ef" * 32
    manifest = package_signature.finalize_signed_manifest(
        skeleton,
        signer=signer,
        header=header,
        header_digest=header_digest,
        abe_ciphertext_sha256=abe_digest,
    )
    assert hybrid.validate_manifest(manifest)["version"] == 2
    assert hybrid.manifest_to_bytes(manifest)

    verified = package_signature.verify_package_signature(
        manifest,
        header=header,
        header_digest=header_digest,
        abe_ciphertext_sha256=abe_digest,
    )
    assert verified.key_id == signer.key_id
    assert verified.public_key_pem == signer.public_key_pem

    tampered_manifest = dict(manifest)
    tampered_manifest["file_name"] = "篡改.txt"
    with pytest.raises(ABEPackageSignatureError):
        package_signature.verify_package_signature(
            tampered_manifest,
            header=header,
            header_digest=header_digest,
            abe_ciphertext_sha256=abe_digest,
        )

    changed_header = replace(header, file_name="篡改.txt")
    changed_header_digest = envelope.compute_header_digest(changed_header.to_bytes())
    with pytest.raises(ABEPackageSignatureError):
        package_signature.verify_package_signature(
            manifest,
            header=changed_header,
            header_digest=changed_header_digest,
            abe_ciphertext_sha256=abe_digest,
        )

    with pytest.raises(ABEPackageSignatureError):
        package_signature.verify_package_signature(
            manifest,
            header=header,
            header_digest=header_digest,
            abe_ciphertext_sha256="00" * 32,
        )


def test_v2_manifest_is_not_accepted_with_v1_header() -> None:
    signer = RsaSigner.from_private_key(generate_key_pair())
    plan = hybrid.plan_file(100)
    base = hybrid.build_manifest(
        file_name="报告.txt",
        original_size=100,
        file_sha256_hex="ab" * 32,
        plan=plan,
        created_at="2026-12-21 10:00:00",
    )
    skeleton = package_signature.build_signed_manifest_skeleton(
        base,
        schema_sha256="cd" * 32,
        signer=signer,
    )
    header = _header(version=2)
    header_digest = envelope.compute_header_digest(header.to_bytes())
    manifest = package_signature.finalize_signed_manifest(
        skeleton,
        signer=signer,
        header=header,
        header_digest=header_digest,
        abe_ciphertext_sha256="ef" * 32,
    )
    v1_header = replace(header, version=1)
    with pytest.raises(ABEPackageSignatureError):
        package_signature.verify_package_signature(
            manifest,
            header=v1_header,
            header_digest=envelope.compute_header_digest(v1_header.to_bytes()),
            abe_ciphertext_sha256="ef" * 32,
        )
