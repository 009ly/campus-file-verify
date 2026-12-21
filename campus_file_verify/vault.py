"""本机密钥保管：Windows DPAPI 封装的随机密钥材料。

签名私钥本身使用成熟库（cryptography）的 PKCS#8 口令加密；口令是随机生成的
32 字节保管密钥，再通过 Windows DPAPI 密封保存。这样静态私钥文件不能脱离
当前 Windows 用户的钥匙库直接加载。非 Windows 平台提供仅用于开发/测试的
文件回退实现，并在返回的保管记录中明确标注保护级别，不能作为生产安全边界。

本模块只封装 OS 密钥保管，不自行实现密码算法。
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import json
import os
import secrets
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .fileops import atomic_write_bytes

VAULT_FORMAT = "cfv-os-secret"
VAULT_VERSION = 1
VAULT_BYTES = 32
_DPAPI_ENTROPY_PREFIX = b"CampusFileVerify/v1/os-secret-vault\0"
_WINDOWS_DPAPI = "windows-dpapi"
_POSIX_FILE = "posix-file-0600"

_VAULT_KEYS = {"format", "version", "protection", "purpose", "blob"}
_SEALED_FORMAT = "cfv-os-sealed-payload"
_SEALED_KEYS = {"format", "version", "protection", "purpose", "blob"}


class VaultError(RuntimeError):
    """OS 保管库不可用、损坏或无法解密。"""


@dataclass(frozen=True, slots=True)
class SealedSecret:
    secret: bytes
    protection: str


def _dpapi_available() -> bool:
    return os.name == "nt"


if os.name == "nt":  # pragma: no cover - 仅在 Windows 导入时定义
    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    def _blob(data: bytes):
        buffer = ctypes.create_string_buffer(data, len(data))
        blob = _DataBlob(
            len(data),
            ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)),
        )
        return blob, buffer

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL
    _CRYPTPROTECT_UI_FORBIDDEN = 0x1

    def _dpapi_protect(payload: bytes, purpose: bytes) -> bytes:
        in_blob, in_buffer = _blob(payload)
        entropy_blob, entropy_buffer = _blob(_DPAPI_ENTROPY_PREFIX + purpose)
        out_blob = _DataBlob()
        ok = _crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "CampusFileVerify signing key vault",
            ctypes.byref(entropy_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            error = ctypes.get_last_error()
            raise VaultError(f"Windows DPAPI 加密失败（错误码 {error}）。")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)

    def _dpapi_unprotect(payload: bytes, purpose: bytes) -> bytes:
        in_blob, in_buffer = _blob(payload)
        entropy_blob, entropy_buffer = _blob(_DPAPI_ENTROPY_PREFIX + purpose)
        out_blob = _DataBlob()
        ok = _crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(entropy_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            error = ctypes.get_last_error()
            raise VaultError(f"Windows DPAPI 解密失败（错误码 {error}）。")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)


def new_vault_secret() -> bytes:
    return secrets.token_bytes(VAULT_BYTES)


def seal_bytes(payload: bytes, *, purpose: str) -> tuple[str, str]:
    """返回保管方式和 Base64 密文；用于迁移备份等不可直接落盘的旧密钥。"""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("待保护数据必须是字节串。")
    if not isinstance(purpose, str) or not purpose:
        raise VaultError("保管用途标签不能为空。")
    raw = bytes(payload)
    if _dpapi_available():
        protected = _dpapi_protect(raw, purpose.encode("utf-8"))
        return _WINDOWS_DPAPI, base64.b64encode(protected).decode("ascii")
    # 开发/测试回退：只有文件权限保护；明确标注，不作为生产边界。
    return _POSIX_FILE, base64.b64encode(raw).decode("ascii")


def unseal_bytes(protection: str, blob_b64: str, *, purpose: str) -> bytes:
    if protection not in {_WINDOWS_DPAPI, _POSIX_FILE}:
        raise VaultError("不支持的密钥保管方式。")
    if protection == _WINDOWS_DPAPI and not _dpapi_available():
        raise VaultError("当前平台无法使用 Windows DPAPI 保管库。")
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise VaultError("密钥保管库编码不合法。") from exc
    if protection == _WINDOWS_DPAPI:
        return _dpapi_unprotect(raw, purpose.encode("utf-8"))
    return raw


def vault_document(secret: bytes, *, purpose: str) -> bytes:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != VAULT_BYTES:
        raise VaultError("保管密钥长度错误。")
    protection, blob = seal_bytes(bytes(secret), purpose=purpose)
    document = {
        "format": VAULT_FORMAT,
        "version": VAULT_VERSION,
        "protection": protection,
        "purpose": purpose,
        "blob": blob,
    }
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sealed_document(payload: bytes, *, purpose: str) -> bytes:
    """把任意旧密钥/备份数据封装为 OS 保管的 JSON 文件。"""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("待保护数据必须是字节串。")
    if not isinstance(purpose, str) or not purpose:
        raise VaultError("保管用途标签不能为空。")
    protection, blob = seal_bytes(bytes(payload), purpose=purpose)
    document = {
        "format": _SEALED_FORMAT,
        "version": VAULT_VERSION,
        "protection": protection,
        "purpose": purpose,
        "blob": blob,
    }
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def parse_sealed_document(raw: bytes, *, expected_purpose: str) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise VaultError("封存备份必须是字节串。")
    try:
        data: Any = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("封存备份不是有效 JSON。") from exc
    if not isinstance(data, dict) or set(data) != _SEALED_KEYS:
        raise VaultError("封存备份包含缺少或未知字段。")
    if data.get("format") != _SEALED_FORMAT or data.get("version") != VAULT_VERSION:
        raise VaultError("封存备份格式或版本不受支持。")
    if data.get("purpose") != expected_purpose:
        raise VaultError("封存备份用途标签不匹配。")
    protection = data.get("protection")
    blob = data.get("blob")
    if not isinstance(protection, str) or not isinstance(blob, str):
        raise VaultError("封存备份字段类型不合法。")
    return unseal_bytes(protection, blob, purpose=expected_purpose)


def parse_vault_document(raw: bytes, *, expected_purpose: str) -> SealedSecret:
    if not isinstance(raw, (bytes, bytearray)):
        raise VaultError("保管库文件必须是字节串。")
    try:
        data: Any = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("保管库文件不是有效 JSON。") from exc
    if not isinstance(data, dict) or set(data) != _VAULT_KEYS:
        raise VaultError("保管库文件包含缺少或未知字段。")
    if data.get("format") != VAULT_FORMAT or data.get("version") != VAULT_VERSION:
        raise VaultError("保管库格式或版本不受支持。")
    if data.get("purpose") != expected_purpose:
        raise VaultError("保管库用途标签不匹配。")
    protection = data.get("protection")
    blob = data.get("blob")
    if not isinstance(protection, str) or not isinstance(blob, str):
        raise VaultError("保管库字段类型不合法。")
    secret = unseal_bytes(protection, blob, purpose=expected_purpose)
    if len(secret) != VAULT_BYTES:
        raise VaultError("保管库密钥长度不合法。")
    return SealedSecret(secret=secret, protection=protection)


def write_vault(
    path: str | Path,
    secret: bytes,
    *,
    purpose: str,
    overwrite: bool = False,
) -> Path:
    return atomic_write_bytes(
        path,
        vault_document(secret, purpose=purpose),
        overwrite=overwrite,
        mode=0o600,
    )


def read_vault(path: str | Path, *, purpose: str) -> SealedSecret:
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise VaultError("无法读取 OS 密钥保管库。") from exc
    return parse_vault_document(raw, expected_purpose=purpose)


__all__ = [
    "VAULT_FORMAT",
    "VAULT_VERSION",
    "VAULT_BYTES",
    "VaultError",
    "SealedSecret",
    "new_vault_secret",
    "seal_bytes",
    "unseal_bytes",
    "vault_document",
    "parse_vault_document",
    "sealed_document",
    "parse_sealed_document",
    "write_vault",
    "read_vault",
]
