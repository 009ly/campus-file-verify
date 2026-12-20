"""摘要、签名与密钥单元的测试。"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest

from campus_file_verify.crypto import (
    generate_key_pair,
    load_private_key,
    load_public_key,
    private_key_to_pem,
    public_key_fingerprint,
    public_key_to_pem,
    sha256_bytes,
    sha256_file,
    sign_digest,
    verify_digest,
)
from campus_file_verify.errors import SignatureDataError


def test_sha256_known_vectors() -> None:
    assert sha256_bytes(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_file_uses_complete_raw_bytes(sample_file: Path) -> None:
    expected = hashlib.sha256(sample_file.read_bytes()).hexdigest()
    actual = sha256_file(sample_file)
    assert actual == expected
    assert len(actual) == 64
    assert actual == actual.lower()


def test_sha256_file_handles_binary_content(tmp_path: Path) -> None:
    path = tmp_path / "binary.bin"
    content = bytes(range(256)) + b"\x00\xff"
    path.write_bytes(content)
    assert sha256_file(path) == hashlib.sha256(content).hexdigest()


def test_sign_and_verify_roundtrip() -> None:
    private_key = generate_key_pair()
    public_key = private_key.public_key()
    digest = sha256_bytes(b"original content")

    signature = sign_digest(private_key, digest)

    assert isinstance(signature, str)
    assert verify_digest(public_key, digest, signature) is True
    # 同一摘要重复签名使用 PSS 随机盐，签名不同但均应通过。
    assert verify_digest(public_key, digest, sign_digest(private_key, digest)) is True


def test_modified_content_fails_verification() -> None:
    private_key = generate_key_pair()
    public_key = private_key.public_key()
    signature = sign_digest(private_key, sha256_bytes(b"original content"))

    assert verify_digest(public_key, sha256_bytes(b"original contenT"), signature) is False


def test_other_public_key_fails_verification() -> None:
    private_key = generate_key_pair()
    other_public_key = generate_key_pair().public_key()
    digest = sha256_bytes(b"original content")
    signature = sign_digest(private_key, digest)

    assert verify_digest(private_key.public_key(), digest, signature) is True
    assert verify_digest(other_public_key, digest, signature) is False


def test_key_serialization_and_fingerprint_are_stable() -> None:
    private_key = generate_key_pair()
    private_again = load_private_key(private_key_to_pem(private_key))
    public_again = load_public_key(public_key_to_pem(private_key.public_key()))

    assert public_key_fingerprint(private_again.public_key()) == public_key_fingerprint(
        private_key.public_key()
    )
    assert public_key_fingerprint(public_again) == public_key_fingerprint(
        private_key.public_key()
    )
    assert len(public_key_fingerprint(public_again)) == 64


def test_malformed_signature_is_reported_explicitly() -> None:
    public_key = generate_key_pair().public_key()
    digest = sha256_bytes(b"content")

    with pytest.raises(SignatureDataError):
        verify_digest(public_key, digest, "not-base64!!!")
    with pytest.raises(SignatureDataError):
        verify_digest(public_key, digest, "")


def test_verify_rejects_invalid_signature_bytes() -> None:
    public_key = generate_key_pair().public_key()
    digest = sha256_bytes(b"content")
    invalid = base64.b64encode(b"not a real RSA signature").decode("ascii")

    assert verify_digest(public_key, digest, invalid) is False
