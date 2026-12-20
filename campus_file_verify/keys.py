"""本地签名密钥管理。

首版采用受控的本地密钥目录：首次启动生成 RSA 密钥对，私钥仅以独立文件
保存在 ``data/keys``，数据库只保存公钥、公钥标识和状态。若私钥文件丢失，
程序在下次启动时轮换密钥；旧公钥仍保留，用于验证历史登记签名。
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from .config import AppPaths
from .crypto import (
    ALGORITHM,
    generate_key_pair,
    load_private_key,
    private_key_to_pem,
    public_key_fingerprint,
    public_key_to_pem,
)
from .database import Database
from .errors import KeyUnavailableError
from .models import KeyRecord
from .timeutil import format_timestamp


class KeyManager:
    """管理本机签名私钥与数据库中的可信公钥记录。"""

    def __init__(self, paths: AppPaths, database: Database) -> None:
        self.paths = paths
        self.database = database

    # ----------------------------------------------------------- 路径约定

    def private_key_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.pem"

    def public_key_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.pub.pem"

    # ----------------------------------------------------------- 对外接口

    def ensure_active_key(self) -> KeyRecord:
        """确保存在可用签名密钥；缺失或损坏时生成并登记新密钥。"""
        active = self.database.get_active_key()
        if active is not None and self._load_private_key_for(active) is not None:
            return active

        record, private_key = self._generate_key_record()
        try:
            self._write_key_files(record.key_id, private_key)
            self.database.add_key_record(
                record,
                retire_key_ids=(active.key_id,) if active is not None else (),
            )
        except Exception:
            self._delete_key_files(record.key_id)
            raise
        return record

    def get_signing_key(self) -> tuple[KeyRecord, rsa.RSAPrivateKey]:
        """取得当前签名密钥；不可用时抛出面向用户的错误，绝不自动轮换。"""
        active = self.database.get_active_key()
        if active is None:
            raise KeyUnavailableError("未找到可用于签名的本地密钥，无法生成签名。")
        private_key = self._load_private_key_for(active)
        if private_key is None:
            raise KeyUnavailableError(
                "本地签名私钥不可用，无法完成签名。请检查数据目录权限后重新启动程序。"
            )
        return active, private_key

    # --------------------------------------------------------- 内部实现

    def _generate_key_record(self) -> tuple[KeyRecord, rsa.RSAPrivateKey]:
        private_key = generate_key_pair()
        public_key = private_key.public_key()
        record = KeyRecord(
            key_id=public_key_fingerprint(public_key),
            algorithm=ALGORITHM,
            public_key_pem=public_key_to_pem(public_key).decode("ascii"),
            status="active",
            created_at=format_timestamp(),
        )
        return record, private_key

    def _write_key_files(self, key_id: str, private_key: rsa.RSAPrivateKey) -> None:
        private_path = self.private_key_path(key_id)
        public_path = self.public_key_path(key_id)

        private_pem = private_key_to_pem(private_key)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(private_path, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_pem)
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass

        try:
            public_path.write_bytes(public_key_to_pem(private_key.public_key()))
            try:
                os.chmod(public_path, 0o644)
            except OSError:
                pass
        except Exception:
            self._delete_key_files(key_id)
            raise

    def _load_private_key_for(self, record: KeyRecord) -> rsa.RSAPrivateKey | None:
        path = self.private_key_path(record.key_id)
        if not path.is_file():
            return None
        try:
            private_key = load_private_key(path.read_bytes())
        except Exception:
            return None
        if public_key_fingerprint(private_key.public_key()) != record.key_id:
            return None
        return private_key

    def _delete_key_files(self, key_id: str) -> None:
        for path in (self.private_key_path(key_id), self.public_key_path(key_id)):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
