"""文件版本历史的加密快照存储。

历史快照按文件 SHA-256 内容寻址，使用 AES-256-GCM 分块加密；文件密钥由
Windows DPAPI（开发环境有明确文件回退）保护的 OS 保管库保存。只保存摘要
或只保存元数据不能恢复文件，所以每个版本必须真正保存受保护的快照字节。

容器格式（大端序，版本 1）::

    b"CFVSNAP\\0"      # 8 bytes magic
    u8  version = 1
    u32 chunk_size     # 默认 4 MiB
    bytes[8] prefix    # 每个快照随机 8 字节 nonce 前缀
    u64 plaintext_size

实际头部由 ``_HEADER_STRUCT`` 固定定义；每个普通块使用
``nonce = prefix(8) || chunk_index(4)``，AAD 绑定完整头部与块索引。
每个块密文为明文块 + 16 字节 GCM 标签。容器文件长度必须与头部声明严格
一致。快照文件不含公钥或口令，文件密钥由 OS 保管库保护的随机密钥提供。
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import AppPaths
from .errors import SnapshotError, SnapshotIntegrityError
from .fileops import atomic_output, file_lock
from .vault import (
    VaultError,
    new_vault_secret,
    read_vault,
    write_vault,
)

SNAPSHOT_EXTENSION = ".cfvsnap"
SNAPSHOT_MAGIC = b"CFVSNAP\0"
SNAPSHOT_FORMAT_VERSION = 1
SNAPSHOT_CHUNK_SIZE = 4 * 1024 * 1024
SNAPSHOT_MIN_CHUNK_SIZE = 64 * 1024
SNAPSHOT_MAX_CHUNK_SIZE = 64 * 1024 * 1024
SNAPSHOT_TAG_SIZE = 16
_VAULT_PURPOSE = "CampusFileVerify/version-snapshot-vault/v1"
_HEADER_STRUCT = struct.Struct(">8sBI8sQ")
_HEADER_SIZE = _HEADER_STRUCT.size
_MAX_CHUNKS = 2**32


@dataclass(frozen=True, slots=True)
class SnapshotWriteResult:
    path: Path
    digest: str
    size: int
    created: bool


@dataclass(frozen=True, slots=True)
class SnapshotVerificationResult:
    digest: str
    size: int


def _validate_digest(value: object) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise SnapshotError("快照摘要必须是 64 位小写十六进制字符串。")
    return value


def _chunk_count(size: int, chunk_size: int) -> int:
    return 0 if size == 0 else (size + chunk_size - 1) // chunk_size


def _read_exact(handle: object, count: int) -> bytes:
    if count <= 0:
        return b""
    pieces: list[bytes] = []
    remaining = count
    while remaining:
        piece = handle.read(remaining)  # type: ignore[attr-defined]
        if not piece:
            raise SnapshotIntegrityError("快照文件提前结束，无法读取完整密文块。")
        pieces.append(piece)
        remaining -= len(piece)
    return b"".join(pieces)


class SnapshotStore:
    """按内容摘要保存/读取加密历史快照。"""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    # ------------------------------------------------------------- 路径/锁

    def snapshot_path(self, digest: str) -> Path:
        value = _validate_digest(digest)
        return (
            self.paths.snapshots_dir
            / value[:2]
            / f"{value}{SNAPSHOT_EXTENSION}"
        )

    def has_snapshot(self, digest: str) -> bool:
        return self.snapshot_path(digest).is_file()

    def _lock(self):
        self.paths.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.paths.keys_dir.mkdir(parents=True, exist_ok=True)
        return file_lock(self.paths.snapshots_dir / ".snapshots.lock")

    def _secret(self) -> bytes:
        vault = self.paths.snapshot_vault_path
        try:
            if vault.is_file():
                return read_vault(vault, purpose=_VAULT_PURPOSE).secret
            secret = new_vault_secret()
            try:
                write_vault(
                    vault,
                    secret,
                    purpose=_VAULT_PURPOSE,
                    overwrite=False,
                )
            except FileExistsError:
                return read_vault(vault, purpose=_VAULT_PURPOSE).secret
            return secret
        except VaultError as exc:
            raise SnapshotError(
                "快照加密密钥保管库不可用；历史快照无法解密。"
                "请确认使用原 Windows 用户/计算机并恢复完整数据备份。"
            ) from exc
        except OSError as exc:
            raise SnapshotError("无法读取或创建快照加密密钥保管库。") from exc

    # ------------------------------------------------------------- 保存

    def save_from_file(
        self,
        source_path: str | Path,
        expected_digest: str,
    ) -> SnapshotWriteResult:
        """为已计算摘要的文件保存加密快照；已有同摘要快照会先验证再复用。"""
        digest = _validate_digest(expected_digest)
        try:
            source = Path(source_path).expanduser().resolve(strict=True)
        except FileNotFoundError as exc:
            raise SnapshotError("待保存快照的文件不存在。") from exc
        except OSError as exc:
            raise SnapshotError("无法访问待保存快照的文件。") from exc
        if not source.is_file():
            raise SnapshotError("待保存快照的路径不是普通文件。")
        target = self.snapshot_path(digest)
        with self._lock():
            if target.is_file():
                result = self._verify_unlocked(target, digest)
                return SnapshotWriteResult(
                    path=target,
                    digest=digest,
                    size=result.size,
                    created=False,
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            size = self._write_unlocked(source, expected_digest=digest, target=target)
            return SnapshotWriteResult(
                path=target,
                digest=digest,
                size=size,
                created=True,
            )

    def _write_unlocked(
        self,
        source: Path,
        *,
        expected_digest: str,
        target: Path,
    ) -> int:
        try:
            handle = source.open("rb")
        except OSError as exc:
            raise SnapshotError("无法读取待保存快照的文件。") from exc
        with handle:
            size = os.fstat(handle.fileno()).st_size
            chunks = _chunk_count(size, SNAPSHOT_CHUNK_SIZE)
            if chunks > _MAX_CHUNKS:
                raise SnapshotError("文件过大，超出快照分块格式限制。")
            prefix = secrets.token_bytes(8)
            header = _HEADER_STRUCT.pack(
                SNAPSHOT_MAGIC,
                SNAPSHOT_FORMAT_VERSION,
                SNAPSHOT_CHUNK_SIZE,
                prefix,
                size,
            )
            aesgcm = AESGCM(self._secret())
            hasher = hashlib.sha256()
            remaining = size
            try:
                with atomic_output(target, overwrite=False, mode=0o600) as output:
                    output.write(header)
                    for index in range(chunks):
                        wanted = min(SNAPSHOT_CHUNK_SIZE, remaining)
                        plaintext = _read_exact(handle, wanted)
                        hasher.update(plaintext)
                        nonce = prefix + index.to_bytes(4, "big")
                        aad = header + index.to_bytes(4, "big")
                        output.write(aesgcm.encrypt(nonce, plaintext, aad))
                        remaining -= wanted
                    if handle.read(1):
                        raise SnapshotIntegrityError(
                            "保存快照期间源文件大小发生变化。"
                        )
                    actual_digest = hasher.hexdigest()
                    if actual_digest != expected_digest:
                        # 仍在原子输出上下文内：抛错会删除临时文件，目标不出现。
                        raise SnapshotIntegrityError(
                            "保存快照时源文件摘要发生变化，未提交快照。"
                        )
            except SnapshotIntegrityError:
                raise
            except OSError as exc:
                raise SnapshotError("写入加密快照失败。") from exc
        return size

    # ------------------------------------------------------------- 读取/校验

    def _parse_header(
        self,
        handle: object,
        file_size: int,
    ) -> tuple[bytes, int, int, bytes]:
        header = _read_exact(handle, _HEADER_SIZE)
        magic, version, chunk_size, prefix, plaintext_size = _HEADER_STRUCT.unpack(header)
        if magic != SNAPSHOT_MAGIC:
            raise SnapshotIntegrityError("快照文件标识不正确。")
        if version != SNAPSHOT_FORMAT_VERSION:
            raise SnapshotIntegrityError("快照格式版本不受支持。")
        if not (
            SNAPSHOT_MIN_CHUNK_SIZE
            <= chunk_size
            <= SNAPSHOT_MAX_CHUNK_SIZE
        ):
            raise SnapshotIntegrityError("快照分块大小不合法。")
        chunks = _chunk_count(plaintext_size, chunk_size)
        if chunks > _MAX_CHUNKS:
            raise SnapshotIntegrityError("快照声明的分块数量过大。")
        expected_size = (
            _HEADER_SIZE
            + plaintext_size
            + chunks * SNAPSHOT_TAG_SIZE
        )
        if file_size != expected_size:
            raise SnapshotIntegrityError("快照文件长度与头部声明不一致。")
        return header, plaintext_size, chunk_size, prefix

    def _decrypt_unlocked(
        self,
        path: Path,
        expected_digest: str,
        *,
        sink: object | None = None,
    ) -> int:
        try:
            handle = path.open("rb")
        except FileNotFoundError as exc:
            raise SnapshotError("历史快照不存在，无法恢复/验证。") from exc
        except OSError as exc:
            raise SnapshotError("无法读取历史快照。") from exc
        with handle:
            try:
                file_size = os.fstat(handle.fileno()).st_size
            except OSError as exc:
                raise SnapshotError("无法读取历史快照大小。") from exc
            header, plaintext_size, chunk_size, prefix = self._parse_header(
                handle, file_size
            )
            aesgcm = AESGCM(self._secret())
            hasher = hashlib.sha256()
            remaining = plaintext_size
            chunks = _chunk_count(plaintext_size, chunk_size)
            for index in range(chunks):
                wanted = min(chunk_size, remaining)
                ciphertext = _read_exact(
                    handle,
                    wanted + SNAPSHOT_TAG_SIZE,
                )
                nonce = prefix + index.to_bytes(4, "big")
                aad = header + index.to_bytes(4, "big")
                try:
                    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                except (InvalidTag, ValueError) as exc:
                    raise SnapshotIntegrityError(
                        "历史快照认证标签失败，文件可能被篡改或损坏。"
                    ) from exc
                if len(plaintext) != wanted:
                    raise SnapshotIntegrityError("历史快照分块长度不一致。")
                hasher.update(plaintext)
                if sink is not None:
                    try:
                        sink.write(plaintext)  # type: ignore[attr-defined]
                    except OSError as exc:
                        raise SnapshotError("写出恢复文件失败。") from exc
                remaining -= wanted
            if handle.read(1):
                raise SnapshotIntegrityError("历史快照存在多余尾随数据。")
        actual_digest = hasher.hexdigest()
        if actual_digest != expected_digest:
            raise SnapshotIntegrityError(
                "历史快照解密后的文件摘要与版本摘要不一致。"
            )
        return plaintext_size

    def _verify_unlocked(
        self,
        path: Path,
        expected_digest: str,
    ) -> SnapshotVerificationResult:
        size = self._decrypt_unlocked(path, expected_digest)
        return SnapshotVerificationResult(
            digest=expected_digest,
            size=size,
        )

    def verify_snapshot(self, digest: str) -> SnapshotVerificationResult:
        value = _validate_digest(digest)
        path = self.snapshot_path(value)
        with self._lock():
            if not path.is_file():
                raise SnapshotError("该版本没有可用的加密历史快照。")
            return self._verify_unlocked(path, value)

    def read_to_file(
        self,
        digest: str,
        destination: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """把快照解密到目标文件；默认拒绝覆盖已有目标。"""
        value = _validate_digest(digest)
        target = Path(destination).expanduser().resolve()
        if target == self.snapshot_path(value):
            raise SnapshotError("恢复目标不能是快照存储文件本身。")
        if target.exists() and not overwrite:
            raise FileExistsError("恢复目标已存在，拒绝覆盖。")
        if not target.parent.is_dir():
            raise FileNotFoundError("恢复目标目录不存在。")
        path = self.snapshot_path(value)
        with self._lock():
            if not path.is_file():
                raise SnapshotError("该版本没有可用的加密历史快照。")
            with atomic_output(target, overwrite=overwrite, mode=0o600) as output:
                self._decrypt_unlocked(path, value, sink=output)
        return target


__all__ = [
    "SNAPSHOT_EXTENSION",
    "SNAPSHOT_MAGIC",
    "SNAPSHOT_FORMAT_VERSION",
    "SNAPSHOT_CHUNK_SIZE",
    "SnapshotWriteResult",
    "SnapshotVerificationResult",
    "SnapshotStore",
]
