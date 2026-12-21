"""AA 公开参数签名身份的本地保管。

AA 签名密钥独立于 ABE 主私钥（msk）和普通文件登记密钥：它不是 ABE 群私钥，
也不参与接收者密钥签发；只用于为公开参数清单提供可核验来源。私钥文件采用
PKCS#8 加密，保管口令由 Windows DPAPI（开发环境为文件回退）保管。
"""

from __future__ import annotations

from pathlib import Path

from ..config import AppPaths
from ..crypto import (
    generate_key_pair,
    load_private_key,
    private_key_to_pem,
    public_key_fingerprint,
    public_key_to_pem,
)
from ..fileops import atomic_write_bytes
from ..signing import RsaSigner
from ..vault import VaultError, new_vault_secret, read_vault, vault_document, write_vault
from .errors import ABESigningError


class AASigningStore:
    """AA 独立 RSA 签名身份；不存在时只能显式生成。"""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    @property
    def private_key_path(self) -> Path:
        return self.paths.abe_aa_signing_private_key_path

    @property
    def public_key_path(self) -> Path:
        return self.paths.abe_aa_signing_public_key_path

    @property
    def vault_path(self) -> Path:
        return self.paths.abe_aa_signing_vault_path

    def _purpose(self) -> str:
        return "CampusFileVerify/aa-signing-key-vault/v1"

    def files_present(self) -> bool:
        return any(
            path.exists()
            for path in (self.private_key_path, self.public_key_path, self.vault_path)
        )

    def complete(self) -> bool:
        return all(
            path.is_file()
            for path in (self.private_key_path, self.public_key_path, self.vault_path)
        )

    def ensure_signer(self) -> RsaSigner:
        """存在则加载，完全不存在则首次生成；部分存在时不自动重建。"""
        if self.complete():
            return self.load_signer()
        if self.files_present():
            raise ABESigningError(
                "AA 签名密钥文件不完整，拒绝自动重新生成；请从备份恢复或人工核对。"
            )
        return self.generate()

    def generate(self) -> RsaSigner:
        if self.files_present():
            raise ABESigningError("AA 签名密钥已存在，拒绝覆盖或重复生成。")
        private_key = generate_key_pair()
        public_key = private_key.public_key()
        public_pem = public_key_to_pem(public_key)
        key_id = public_key_fingerprint(public_key)
        created: list[Path] = []
        try:
            secret = new_vault_secret()
            atomic_write_bytes(
                self.vault_path,
                vault_document(secret, purpose=self._purpose()),
                overwrite=False,
                mode=0o600,
            )
            created.append(self.vault_path)
            encrypted = private_key_to_pem(private_key, secret)
            atomic_write_bytes(
                self.private_key_path, encrypted, overwrite=False, mode=0o600
            )
            created.append(self.private_key_path)
            atomic_write_bytes(
                self.public_key_path, public_pem, overwrite=False, mode=0o644
            )
            created.append(self.public_key_path)
            return RsaSigner(
                key_id=key_id,
                public_key_pem=public_pem.decode("ascii"),
                private_key=private_key,
            )
        except BaseException:
            for path in created:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def load_signer(self) -> RsaSigner:
        if not self.complete():
            raise ABESigningError("AA 签名密钥文件不完整或尚未生成。")
        try:
            secret = read_vault(self.vault_path, purpose=self._purpose()).secret
        except VaultError as exc:
            raise ABESigningError("AA 签名密钥的 OS 保管库不可用。") from exc
        try:
            private_key = load_private_key(self.private_key_path.read_bytes(), secret)
            public_pem = public_key_to_pem(private_key.public_key())
            stored_public_pem = self.public_key_path.read_bytes()
        except Exception as exc:
            raise ABESigningError("AA 签名私钥无法解锁或格式损坏。") from exc
        if stored_public_pem != public_pem:
            raise ABESigningError("AA 签名公钥文件与私钥不匹配。")
        return RsaSigner(
            key_id=public_key_fingerprint(private_key.public_key()),
            public_key_pem=public_pem.decode("ascii"),
            private_key=private_key,
        )

    def export_public_key(self, path: str | Path, *, overwrite: bool = False) -> Path:
        signer = self.ensure_signer()
        target = Path(path).expanduser().resolve()
        try:
            return atomic_write_bytes(
                target,
                signer.public_key_pem.encode("ascii"),
                overwrite=overwrite,
                mode=0o644,
            )
        except FileExistsError as exc:
            raise ABESigningError("AA 签名公钥目标文件已存在，拒绝覆盖。") from exc


__all__ = ["AASigningStore"]
