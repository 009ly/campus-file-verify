"""FR-22 历史快照存储：加密、完整性、防覆盖和密钥可用性测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import sha256_file
from campus_file_verify.errors import SnapshotError, SnapshotIntegrityError
from campus_file_verify.snapshots import (
    SNAPSHOT_MAGIC,
    SNAPSHOT_EXTENSION,
    SnapshotStore,
)


def _store(tmp_path: Path) -> tuple[AppPaths, SnapshotStore]:
    paths = AppPaths(tmp_path / "data")
    paths.ensure()
    return paths, SnapshotStore(paths)


def test_snapshot_save_verify_and_restore_without_plaintext(tmp_path: Path) -> None:
    paths, store = _store(tmp_path)
    source = tmp_path / "versioned.txt"
    source.write_bytes("历史版本内容 marker-content-123\n".encode("utf-8"))
    digest = sha256_file(source)

    written = store.save_from_file(source, digest)
    assert written.created is True
    assert written.digest == digest
    assert written.size == source.stat().st_size
    assert written.path.name == digest + SNAPSHOT_EXTENSION
    assert written.path.read_bytes().startswith(SNAPSHOT_MAGIC)
    assert b"marker-content-123" not in written.path.read_bytes()
    assert paths.snapshot_vault_path.is_file()

    verified = store.verify_snapshot(digest)
    assert verified.size == source.stat().st_size
    assert verified.digest == digest

    duplicate = store.save_from_file(source, digest)
    assert duplicate.created is False
    assert duplicate.path == written.path

    target = tmp_path / "restored.txt"
    restored = store.read_to_file(digest, target)
    assert restored == target.resolve()
    assert target.read_bytes() == source.read_bytes()


def test_snapshot_rejects_tamper_truncation_and_preserves_existing_target(
    tmp_path: Path,
) -> None:
    _paths, store = _store(tmp_path)
    source = tmp_path / "version.txt"
    source.write_bytes(b"snapshot tamper test\n")
    digest = sha256_file(source)
    written = store.save_from_file(source, digest)
    original_snapshot = written.path.read_bytes()

    target = tmp_path / "existing.txt"
    target.write_bytes(b"keep existing")
    with pytest.raises(FileExistsError):
        store.read_to_file(digest, target)
    assert target.read_bytes() == b"keep existing"

    tampered = bytearray(original_snapshot)
    tampered[-1] ^= 1
    written.path.write_bytes(bytes(tampered))
    with pytest.raises(SnapshotIntegrityError):
        store.verify_snapshot(digest)
    with pytest.raises(SnapshotIntegrityError):
        store.read_to_file(digest, tmp_path / "would-be-restore.txt")
    assert not (tmp_path / "would-be-restore.txt").exists()

    written.path.write_bytes(original_snapshot[:-5])
    with pytest.raises(SnapshotIntegrityError):
        store.verify_snapshot(digest)


def test_snapshot_save_refuses_existing_corrupt_snapshot(tmp_path: Path) -> None:
    _paths, store = _store(tmp_path)
    source = tmp_path / "version.txt"
    source.write_bytes(b"duplicate content\n")
    digest = sha256_file(source)
    written = store.save_from_file(source, digest)
    data = bytearray(written.path.read_bytes())
    data[-1] ^= 1
    written.path.write_bytes(bytes(data))
    corrupt = written.path.read_bytes()
    with pytest.raises(SnapshotIntegrityError):
        store.save_from_file(source, digest)
    assert written.path.read_bytes() == corrupt


def test_snapshot_wrong_digest_does_not_publish_target(tmp_path: Path) -> None:
    _paths, store = _store(tmp_path)
    source = tmp_path / "version.txt"
    source.write_bytes(b"expected digest check\n")
    with pytest.raises(SnapshotIntegrityError):
        store.save_from_file(source, "0" * 64)
    assert not store.has_snapshot("0" * 64)


def test_snapshot_missing_vault_is_reported(tmp_path: Path) -> None:
    paths, store = _store(tmp_path)
    source = tmp_path / "version.txt"
    source.write_bytes(b"vault availability\n")
    digest = sha256_file(source)
    store.save_from_file(source, digest)
    paths.snapshot_vault_path.unlink()
    with pytest.raises(SnapshotError):
        store.verify_snapshot(digest)


def test_snapshot_streams_large_file_and_empty_file(tmp_path: Path) -> None:
    _paths, store = _store(tmp_path)
    large = tmp_path / "large.bin"
    payload = (b"0123456789abcdef" * 65536) * 5  # 5 MiB
    large.write_bytes(payload)
    digest = sha256_file(large)
    written = store.save_from_file(large, digest)
    assert written.size == len(payload)
    target = tmp_path / "large-restored.bin"
    store.read_to_file(digest, target)
    assert target.read_bytes() == payload

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    empty_digest = sha256_file(empty)
    empty_result = store.save_from_file(empty, empty_digest)
    empty_target = tmp_path / "empty-restored.bin"
    store.read_to_file(empty_digest, empty_target)
    assert empty_target.read_bytes() == b""
    assert empty_result.size == 0
