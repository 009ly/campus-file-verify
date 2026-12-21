"""文件摘要、数字签名与密钥编解码。

本模块不自行实现密码算法，统一使用 ``cryptography`` 库：

* 文件摘要：SHA-256，按完整字节流式计算；
* 数字签名：RSA-PSS（MGF1+SHA-256，盐长度 32 字节），签名对象为文件摘要；
* 密钥标识：公钥 SubjectPublicKeyInfo DER 编码的 SHA-256 指纹。

签名前使用 ``Prehashed`` 明确告知密码库输入已经是 SHA-256 摘要，避免二次哈希。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from .errors import SignatureDataError

ALGORITHM = "RSA-PSS-SHA256"
RSA_KEY_SIZE = 2048
CHUNK_SIZE = 1024 * 1024
_SALT_LENGTH = hashes.SHA256().digest_size


def _pss_padding() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        salt_length=_SALT_LENGTH,
    )


def sha256_bytes(data: bytes) -> str:
    """返回字节内容的 64 位小写十六进制 SHA-256 摘要。"""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    """按完整字节内容计算文件 SHA-256，避免一次性把大文件读入内存。"""
    with Path(path).open("rb") as handle:
        return stream_digest(handle, chunk_size)


def generate_key_pair() -> rsa.RSAPrivateKey:
    """生成一把新的 RSA 签名密钥。"""
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)


def private_key_to_pem(
    private_key: rsa.RSAPrivateKey,
    password: bytes | str | None = None,
) -> bytes:
    """把 RSA 私钥编码为 PKCS#8 PEM；默认不加密，调用方也可传入保护口令。"""
    if password is None:
        algorithm = serialization.NoEncryption()
    else:
        raw_password = _password_bytes(password)
        algorithm = serialization.BestAvailableEncryption(raw_password)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=algorithm,
    )


def public_key_to_pem(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _password_bytes(password: bytes | str) -> bytes:
    if isinstance(password, str):
        encoded = password.encode("utf-8")
    elif isinstance(password, (bytes, bytearray)):
        encoded = bytes(password)
    else:
        raise TypeError("私钥保护口令必须是 bytes 或 str。")
    if not encoded:
        raise ValueError("私钥保护口令不能为空。")
    return encoded


def load_private_key(
    pem: bytes,
    password: bytes | str | None = None,
) -> rsa.RSAPrivateKey:
    raw_password = None if password is None else _password_bytes(password)
    key = serialization.load_pem_private_key(pem, password=raw_password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("签名密钥必须是 RSA 私钥。")
    return key


def load_public_key(pem: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("可信公钥必须是 RSA 公钥。")
    return key


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """返回公钥指纹，用作公钥标识。"""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_bytes(der)


def _digest_bytes(digest_hex: str) -> bytes:
    if not isinstance(digest_hex, str) or len(digest_hex) != 64:
        raise ValueError("SHA-256 摘要必须是 64 个十六进制字符。")
    try:
        value = bytes.fromhex(digest_hex)
    except ValueError as exc:
        raise ValueError("SHA-256 摘要必须是 64 个十六进制字符。") from exc
    return value


def sign_digest(private_key: rsa.RSAPrivateKey, digest_hex: str) -> str:
    """对文件摘要生成 RSA-PSS 签名，返回 Base64 文本。"""
    digest = _digest_bytes(digest_hex)
    signature = private_key.sign(
        digest,
        _pss_padding(),
        utils.Prehashed(hashes.SHA256()),
    )
    return base64.b64encode(signature).decode("ascii")


def verify_digest(
    public_key: rsa.RSAPublicKey,
    digest_hex: str,
    signature_b64: str,
) -> bool:
    """使用公钥验证摘要上的签名。

    返回 ``False`` 表示密码学验签失败；签名数据本身格式错误时抛出
    :class:`SignatureDataError`，由业务层决定如何展示。
    """
    if not isinstance(signature_b64, str) or not signature_b64:
        raise SignatureDataError("登记签名数据为空。")
    try:
        signature = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise SignatureDataError("登记签名数据不是有效的 Base64 文本。") from exc
    if not signature:
        raise SignatureDataError("登记签名数据为空。")

    digest = _digest_bytes(digest_hex)
    try:
        public_key.verify(
            signature,
            digest,
            _pss_padding(),
            utils.Prehashed(hashes.SHA256()),
        )
    except InvalidSignature:
        return False
    except (ValueError, TypeError) as exc:
        raise SignatureDataError("登记签名数据格式无效。") from exc
    return True


def stream_digest(stream: BinaryIO, chunk_size: int = CHUNK_SIZE) -> str:
    """对已打开的二进制流计算摘要，供测试和扩展模块复用。"""
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()
