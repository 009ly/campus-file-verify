"""可信签名公钥文件读取与登记（AA 信任锚、发送者联系人共用）。"""

from __future__ import annotations

from pathlib import Path

from ..crypto import (
    load_public_key as load_rsa_public_key,
    public_key_fingerprint,
)
from .errors import ABEAuthorityError, ABEStoreError
from .store import AbeStore, TrustedSignerRecord

_MAX_PUBLIC_KEY_FILE_BYTES = 64 * 1024


def read_public_key_file(path: str | Path) -> tuple[str, str]:
    """读取用户选择的 RSA 公钥 PEM，返回 (指纹, PEM 文本)。"""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise ABEAuthorityError("选择的签名公钥文件不存在或不是文件。")
    try:
        size = target.stat().st_size
        if size > _MAX_PUBLIC_KEY_FILE_BYTES:
            raise ABEAuthorityError("签名公钥文件超过大小限制。")
        raw = target.read_bytes()
        pem_text = raw.decode("ascii")
        public_key = load_rsa_public_key(raw)
    except ABEAuthorityError:
        raise
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ABEAuthorityError("无法读取签名公钥文件或格式不正确。") from exc
    return public_key_fingerprint(public_key), pem_text


def register_trusted_public_key(
    store: AbeStore,
    *,
    role: str,
    path: str | Path,
    label: str = "",
) -> TrustedSignerRecord:
    key_id, pem_text = read_public_key_file(path)
    try:
        record = store.add_trusted_signer(
            key_id=key_id,
            role=role,
            label=label,
            public_key_pem=pem_text,
        )
    except ABEStoreError as exc:
        raise ABEAuthorityError(str(exc)) from exc
    return record


__all__ = ["read_public_key_file", "register_trusted_public_key"]
