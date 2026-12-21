"""签名身份封装（复用现有 RSA-PSS + SHA-256 接口）。

本模块不新增密码算法；只把“公私钥对 + 指纹”的对象传给 AA 公开参数签名、
ABE 私有分发签名等上层协议，避免各协议重复实现密钥加载和签名调用。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import rsa

from .crypto import (
    ALGORITHM,
    load_private_key,
    public_key_fingerprint,
    public_key_to_pem,
    sign_digest,
)


class Signer(Protocol):
    """可为规范上下文生成 RSA-PSS-SHA256 签名的身份。"""

    @property
    def key_id(self) -> str: ...

    @property
    def public_key_pem(self) -> str: ...

    def sign_digest(self, digest_hex: str) -> str: ...


@dataclass(frozen=True)
class RsaSigner:
    """基于本地 RSA 私钥的签名身份（保留与现有 ALGORITHM 一致）。"""

    key_id: str
    public_key_pem: str
    private_key: rsa.RSAPrivateKey = field(repr=False, compare=False)
    algorithm: str = ALGORITHM

    @classmethod
    def from_private_key(cls, private_key: rsa.RSAPrivateKey) -> "RsaSigner":
        public_key = private_key.public_key()
        return cls(
            key_id=public_key_fingerprint(public_key),
            public_key_pem=public_key_to_pem(public_key).decode("ascii"),
            private_key=private_key,
        )

    @classmethod
    def load(cls, private_pem: bytes, password: bytes | str | None = None) -> "RsaSigner":
        return cls.from_private_key(load_private_key(private_pem, password))

    def sign_digest(self, digest_hex: str) -> str:
        return sign_digest(self.private_key, digest_hex)


__all__ = ["Signer", "RsaSigner"]
