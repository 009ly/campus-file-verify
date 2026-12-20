"""公钥、主私钥和接收者密钥文件格式。

* 公钥文件是公开 JSON，包含套件、参数指纹和三个群元素；
* msk 与接收者密钥文件使用 scrypt + AES-256-GCM 口令加密；
* 文件头的格式版本、类型、参数指纹、schema 版本、KDF 参数和 nonce
  都作为 AES-GCM AAD 的组成部分；
* 密钥文件不会包含任何明文密钥分量。
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .adaptation import (
    RecipientKey,
    recipient_policy_from_dict,
    recipient_policy_to_dict,
)
from .errors import ABEKeyFileError, ABEValidationError
from .kpabe import (
    SUITE_ID,
    MasterSecretKey,
    PublicKey,
    SecretKey,
    public_key_fingerprint,
)
from .pairing import (
    Fr,
    G1,
    G2,
    GT,
    deserialize_g1,
    deserialize_g2,
    deserialize_gt,
    deserialize_scalar,
    serialize_g1,
    serialize_g2,
    serialize_gt,
    serialize_scalar,
)
from .schema import Attribute

PUBLIC_KEY_FORMAT = "cfv-abe-public-key"
RECIPIENT_KEY_PAYLOAD_FORMAT = "cfv-abe-recipient-key"
MASTER_SECRET_PAYLOAD_FORMAT = "cfv-abe-master-secret-key"
SECRET_FILE_FORMAT = "cfv-abe-protected-secret"
SECRET_FILE_VERSION = 1

SCRYPT_NAME = "scrypt"
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32
NONCE_BYTES = 12

KIND_MSK = "msk"
KIND_RECIPIENT_KEY = "recipient-key"

_MAX_KEY_FILE_BYTES = 2 * 1024 * 1024
_MAX_PUBLIC_KEY_FILE_BYTES = 64 * 1024

_SECRET_HEADER_KEYS = {
    "format",
    "version",
    "kind",
    "params_id",
    "schema_version",
    "kdf",
    "nonce",
    "ciphertext",
}
_KDF_KEYS = {"name", "n", "r", "p", "salt", "length"}
_PUBLIC_KEY_KEYS = {
    "format",
    "version",
    "suite",
    "params_id",
    "g2_b1",
    "g2_b2",
    "egg_alpha",
}
_RECIPIENT_PAYLOAD_KEYS = {
    "format",
    "version",
    "key_id",
    "recipient_id",
    "own_attributes",
    "recipient_policy",
    "secret_key",
}
_MSK_PAYLOAD_KEYS = {"format", "version", "alpha", "b1", "b2"}


def _canonical_json(data: Any) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _validate_hex(value: Any, length: int, label: str) -> str:
    if not isinstance(value, str) or len(value) != length:
        raise ABEKeyFileError(f"{label}必须是 {length} 位小写十六进制字符串。")
    if any(char not in "0123456789abcdef" for char in value):
        raise ABEKeyFileError(f"{label}必须是 {length} 位小写十六进制字符串。")
    return value


def _validate_schema_version(value: Any) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ABEKeyFileError("schema_version 必须是正整数或 null。")
    return value


def _validate_password(password: Any) -> bytes:
    if not isinstance(password, str) or not password:
        raise ABEKeyFileError("密钥文件口令不能为空。")
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ABEKeyFileError("密钥文件口令无法编码。") from exc
    return encoded


def _atomic_write(
    path: str | Path,
    payload: bytes,
    *,
    overwrite: bool,
    mode: int,
) -> Path:
    target = Path(path).expanduser().resolve()
    if target.exists() and not overwrite:
        raise FileExistsError("目标文件已存在，拒绝覆盖。")
    if not target.parent.is_dir():
        raise FileNotFoundError("目标目录不存在。")
    fd, temp_name = tempfile.mkstemp(
        dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, mode)
        except OSError:
            pass
        if target.exists() and not overwrite:
            raise FileExistsError("目标文件已存在，拒绝覆盖。")
        os.replace(temp_path, target)
        try:
            os.chmod(target, mode)
        except OSError:
            pass
    except BaseException:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise
    return target


def _read_json_file(path: str | Path, max_bytes: int) -> Any:
    target = Path(path)
    size = target.stat().st_size
    if size > max_bytes:
        raise ABEKeyFileError("文件超过大小限制。")
    raw = target.read_bytes()
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEKeyFileError("文件不是有效的 UTF-8 JSON。") from exc


# ------------------------------------------------------------------ 公钥


def public_key_to_dict(public_key: PublicKey) -> dict[str, Any]:
    if not isinstance(public_key, PublicKey):
        raise ABEKeyFileError("公钥类型错误。")
    return {
        "format": PUBLIC_KEY_FORMAT,
        "version": 1,
        "suite": SUITE_ID,
        "params_id": public_key_fingerprint(public_key),
        "g2_b1": serialize_g2(public_key.g2_b1).hex(),
        "g2_b2": serialize_g2(public_key.g2_b2).hex(),
        "egg_alpha": serialize_gt(public_key.egg_alpha).hex(),
    }


def public_key_from_dict(data: Any) -> PublicKey:
    if not isinstance(data, Mapping) or set(data) != _PUBLIC_KEY_KEYS:
        raise ABEKeyFileError("公钥文件包含缺少或未知字段。")
    if data.get("format") != PUBLIC_KEY_FORMAT or data.get("version") != 1:
        raise ABEKeyFileError("公钥文件格式或版本不受支持。")
    if data.get("suite") != SUITE_ID:
        raise ABEKeyFileError("公钥文件的 ABE 套件不匹配。")
    params_id = _validate_hex(data.get("params_id"), 64, "公钥参数指纹")
    g2_b1 = _deserialize_hex(data.get("g2_b1"), G2, deserialize_g2, "g2^b1")
    g2_b2 = _deserialize_hex(data.get("g2_b2"), G2, deserialize_g2, "g2^b2")
    egg_alpha = _deserialize_hex(
        data.get("egg_alpha"), GT, deserialize_gt, "e(g1,g2)^α"
    )
    public_key = PublicKey(g2_b1=g2_b1, g2_b2=g2_b2, egg_alpha=egg_alpha)
    if public_key_fingerprint(public_key) != params_id:
        raise ABEKeyFileError("公钥文件内容与参数指纹不一致。")
    return public_key


def _deserialize_hex(value: Any, expected_type, deserialize, label: str):
    if not isinstance(value, str):
        raise ABEKeyFileError(f"{label} 必须是十六进制字符串。")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ABEKeyFileError(f"{label} 不是合法十六进制编码。") from exc
    try:
        result = deserialize(raw)
    except Exception as exc:
        raise ABEKeyFileError(f"{label} 群元素非法。") from exc
    if not isinstance(result, expected_type):
        raise ABEKeyFileError(f"{label} 类型错误。")
    return result


def save_public_key(
    path: str | Path,
    public_key: PublicKey,
    *,
    overwrite: bool = False,
) -> Path:
    payload = _canonical_json(public_key_to_dict(public_key))
    return _atomic_write(path, payload, overwrite=overwrite, mode=0o644)


def load_public_key(path: str | Path) -> PublicKey:
    try:
        data = _read_json_file(path, _MAX_PUBLIC_KEY_FILE_BYTES)
    except OSError as exc:
        raise ABEKeyFileError("无法读取公钥文件。") from exc
    return public_key_from_dict(data)


# ------------------------------------------------------------- 受保护文件


def _secret_header_for_aad(header: Mapping[str, Any]) -> bytes:
    return _canonical_json(
        {
            "format": header["format"],
            "version": header["version"],
            "kind": header["kind"],
            "params_id": header["params_id"],
            "schema_version": header["schema_version"],
            "kdf": header["kdf"],
            "nonce": header["nonce"],
        }
    )


def _validate_kdf(kdf: Any) -> dict[str, Any]:
    if not isinstance(kdf, Mapping) or set(kdf) != _KDF_KEYS:
        raise ABEKeyFileError("密钥文件 KDF 字段不合法。")
    if kdf.get("name") != SCRYPT_NAME:
        raise ABEKeyFileError("不支持的密钥文件 KDF。")
    if (
        kdf.get("n") != SCRYPT_N
        or kdf.get("r") != SCRYPT_R
        or kdf.get("p") != SCRYPT_P
        or kdf.get("length") != KEY_BYTES
    ):
        raise ABEKeyFileError("密钥文件 KDF 参数不受支持。")
    salt_hex = kdf.get("salt")
    if not isinstance(salt_hex, str):
        raise ABEKeyFileError("密钥文件 KDF salt 不合法。")
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as exc:
        raise ABEKeyFileError("密钥文件 KDF salt 不合法。") from exc
    if len(salt) != SALT_BYTES:
        raise ABEKeyFileError("密钥文件 KDF salt 长度不合法。")
    return dict(kdf)


def _derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(
        salt=salt,
        length=KEY_BYTES,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    ).derive(_validate_password(password))


def _save_secret_document(
    path: str | Path,
    *,
    kind: str,
    payload: bytes,
    password: str,
    params_id: str,
    schema_version: int | None,
    overwrite: bool,
    mode: int = 0o600,
) -> Path:
    if not isinstance(payload, (bytes, bytearray)):
        raise ABEKeyFileError("密钥文件明文载荷必须是字节串。")
    _validate_hex(params_id, 64, "参数指纹")
    schema_version = _validate_schema_version(schema_version)
    password_bytes = _validate_password(password)
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    kdf = {
        "name": SCRYPT_NAME,
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": salt.hex(),
        "length": KEY_BYTES,
    }
    header: dict[str, Any] = {
        "format": SECRET_FILE_FORMAT,
        "version": SECRET_FILE_VERSION,
        "kind": kind,
        "params_id": params_id,
        "schema_version": schema_version,
        "kdf": kdf,
        "nonce": nonce.hex(),
    }
    key = Scrypt(
        salt=salt,
        length=KEY_BYTES,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    ).derive(password_bytes)
    ciphertext = AESGCM(key).encrypt(
        nonce,
        bytes(payload),
        _secret_header_for_aad(header),
    )
    document = {
        **header,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    return _atomic_write(
        path,
        _canonical_json(document),
        overwrite=overwrite,
        mode=mode,
    )


def _load_secret_document(
    path: str | Path,
    password: str,
    *,
    expected_kind: str,
) -> tuple[dict[str, Any], bytes]:
    try:
        data = _read_json_file(path, _MAX_KEY_FILE_BYTES)
    except OSError as exc:
        raise ABEKeyFileError("无法读取密钥文件。") from exc
    if not isinstance(data, Mapping) or set(data) != _SECRET_HEADER_KEYS:
        raise ABEKeyFileError("密钥文件结构不合法。")
    if data.get("format") != SECRET_FILE_FORMAT:
        raise ABEKeyFileError("密钥文件格式标识不匹配。")
    if data.get("version") != SECRET_FILE_VERSION:
        raise ABEKeyFileError("密钥文件版本不受支持。")
    if data.get("kind") != expected_kind:
        raise ABEKeyFileError("密钥文件类型不匹配。")
    params_id = _validate_hex(data.get("params_id"), 64, "参数指纹")
    schema_version = _validate_schema_version(data.get("schema_version"))
    kdf = _validate_kdf(data.get("kdf"))
    nonce_hex = data.get("nonce")
    if not isinstance(nonce_hex, str):
        raise ABEKeyFileError("密钥文件 nonce 不合法。")
    try:
        nonce = bytes.fromhex(nonce_hex)
    except ValueError as exc:
        raise ABEKeyFileError("密钥文件 nonce 不合法。") from exc
    if len(nonce) != NONCE_BYTES:
        raise ABEKeyFileError("密钥文件 nonce 长度不合法。")
    try:
        ciphertext = base64.b64decode(data.get("ciphertext", ""), validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ABEKeyFileError("密钥文件密文编码不合法。") from exc
    header = {
        "format": data["format"],
        "version": data["version"],
        "kind": data["kind"],
        "params_id": params_id,
        "schema_version": schema_version,
        "kdf": kdf,
        "nonce": nonce_hex,
    }
    try:
        salt = bytes.fromhex(kdf["salt"])
        key = _derive_key(password, salt)
    except Exception as exc:
        if isinstance(exc, ABEKeyFileError):
            raise
        raise ABEKeyFileError("密钥文件口令处理失败。") from exc
    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            _secret_header_for_aad(header),
        )
    except InvalidTag as exc:
        raise ABEKeyFileError("密钥文件口令错误或文件已被篡改。") from exc
    return header, plaintext


# --------------------------------------------------------------- msk 文件


def master_secret_key_to_dict(master_secret_key: MasterSecretKey) -> dict[str, Any]:
    if not isinstance(master_secret_key, MasterSecretKey):
        raise ABEKeyFileError("主私钥类型错误。")
    return {
        "format": MASTER_SECRET_PAYLOAD_FORMAT,
        "version": 1,
        "alpha": serialize_scalar(master_secret_key.alpha).hex(),
        "b1": serialize_scalar(master_secret_key.b1).hex(),
        "b2": serialize_scalar(master_secret_key.b2).hex(),
    }


def master_secret_key_from_dict(data: Any) -> MasterSecretKey:
    if not isinstance(data, Mapping) or set(data) != _MSK_PAYLOAD_KEYS:
        raise ABEKeyFileError("主私钥载荷字段不合法。")
    if data.get("format") != MASTER_SECRET_PAYLOAD_FORMAT or data.get("version") != 1:
        raise ABEKeyFileError("主私钥载荷格式或版本不受支持。")
    scalars: list[Fr] = []
    for name in ("alpha", "b1", "b2"):
        raw_hex = data.get(name)
        if not isinstance(raw_hex, str):
            raise ABEKeyFileError("主私钥标量编码不合法。")
        try:
            raw = bytes.fromhex(raw_hex)
            scalars.append(deserialize_scalar(raw))
        except Exception as exc:
            raise ABEKeyFileError("主私钥标量编码不合法。") from exc
    alpha, b1, b2 = scalars
    if alpha.is_zero() or b1.is_zero() or b2.is_zero():
        raise ABEKeyFileError("主私钥包含零标量。")
    return MasterSecretKey(alpha=alpha, b1=b1, b2=b2)


@dataclass(frozen=True, slots=True)
class LoadedMasterSecretKey:
    params_id: str
    schema_version: int | None
    master_secret_key: MasterSecretKey


def save_master_secret_key(
    path: str | Path,
    master_secret_key: MasterSecretKey,
    password: str,
    *,
    params_id: str,
    schema_version: int | None = None,
    overwrite: bool = False,
) -> Path:
    payload = _canonical_json(master_secret_key_to_dict(master_secret_key))
    return _save_secret_document(
        path,
        kind=KIND_MSK,
        payload=payload,
        password=password,
        params_id=params_id,
        schema_version=schema_version,
        overwrite=overwrite,
    )


def load_master_secret_key(
    path: str | Path,
    password: str,
) -> LoadedMasterSecretKey:
    header, payload = _load_secret_document(
        path, password, expected_kind=KIND_MSK
    )
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEKeyFileError("主私钥载荷不是有效 JSON。") from exc
    master_secret_key = master_secret_key_from_dict(data)
    return LoadedMasterSecretKey(
        params_id=header["params_id"],
        schema_version=header["schema_version"],
        master_secret_key=master_secret_key,
    )


# ------------------------------------------------------------- 接收者密钥


def _secret_key_to_dict(secret_key: SecretKey) -> dict[str, Any]:
    if not isinstance(secret_key, SecretKey):
        raise ABEKeyFileError("ABE 私钥类型错误。")
    return {
        "sk1": serialize_g2(secret_key.sk1).hex(),
        "sk2": [serialize_g1(value).hex() for value in secret_key.sk2],
        "sk3": [serialize_g1(value).hex() for value in secret_key.sk3],
        "sk4": [serialize_g1(value).hex() for value in secret_key.sk4],
    }


def _secret_key_from_dict(data: Any, policy) -> SecretKey:
    if not isinstance(data, Mapping) or set(data) != {"sk1", "sk2", "sk3", "sk4"}:
        raise ABEKeyFileError("ABE 私钥分量字段不合法。")
    raw_sk1 = data.get("sk1")
    if not isinstance(raw_sk1, str):
        raise ABEKeyFileError("ABE 私钥 sk1 编码不合法。")
    try:
        sk1 = deserialize_g2(bytes.fromhex(raw_sk1))
    except Exception as exc:
        raise ABEKeyFileError("ABE 私钥 sk1 群元素非法。") from exc

    def decode_rows(name: str) -> tuple[G1, ...]:
        raw_rows = data.get(name)
        if not isinstance(raw_rows, list):
            raise ABEKeyFileError(f"ABE 私钥 {name} 必须是数组。")
        if len(raw_rows) != policy.row_count:
            raise ABEKeyFileError(f"ABE 私钥 {name} 行数与策略不一致。")
        rows: list[G1] = []
        for raw in raw_rows:
            if not isinstance(raw, str):
                raise ABEKeyFileError(f"ABE 私钥 {name} 元素编码不合法。")
            try:
                rows.append(deserialize_g1(bytes.fromhex(raw)))
            except Exception as exc:
                raise ABEKeyFileError(f"ABE 私钥 {name} 群元素非法。") from exc
        return tuple(rows)

    return SecretKey(
        policy=policy,
        sk1=sk1,
        sk2=decode_rows("sk2"),
        sk3=decode_rows("sk3"),
        sk4=decode_rows("sk4"),
    )


def _attributes_to_payload(attributes: tuple[Attribute, ...]) -> list[dict[str, str]]:
    return [{"name": attribute.name, "value": attribute.value} for attribute in attributes]


def _attributes_from_payload(data: Any) -> tuple[Attribute, ...]:
    if not isinstance(data, list):
        raise ABEKeyFileError("接收者属性列表不合法。")
    attributes: list[Attribute] = []
    for item in data:
        if not isinstance(item, Mapping) or set(item) != {"name", "value"}:
            raise ABEKeyFileError("接收者属性条目不合法。")
        try:
            attributes.append(Attribute(item["name"], item["value"]))
        except Exception as exc:
            raise ABEKeyFileError("接收者属性不合法。") from exc
    result = tuple(attributes)
    if len(set(result)) != len(result):
        raise ABEKeyFileError("接收者属性列表包含重复项。")
    return result


def save_recipient_key(
    path: str | Path,
    recipient_key: RecipientKey,
    password: str,
    *,
    overwrite: bool = False,
) -> Path:
    if not isinstance(recipient_key, RecipientKey):
        raise ABEKeyFileError("接收者密钥类型错误。")
    payload = {
        "format": RECIPIENT_KEY_PAYLOAD_FORMAT,
        "version": 1,
        "key_id": recipient_key.key_id,
        "recipient_id": recipient_key.recipient_id,
        "own_attributes": _attributes_to_payload(recipient_key.own_attributes),
        "recipient_policy": recipient_policy_to_dict(recipient_key.recipient_policy),
        "secret_key": _secret_key_to_dict(recipient_key.secret_key),
    }
    return _save_secret_document(
        path,
        kind=KIND_RECIPIENT_KEY,
        payload=_canonical_json(payload),
        password=password,
        params_id=recipient_key.params_id,
        schema_version=recipient_key.schema_version,
        overwrite=overwrite,
    )


def load_recipient_key(
    path: str | Path,
    password: str,
) -> RecipientKey:
    header, payload = _load_secret_document(
        path, password, expected_kind=KIND_RECIPIENT_KEY
    )
    if header["schema_version"] is None:
        raise ABEKeyFileError("接收者密钥文件缺少属性字典版本。")
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABEKeyFileError("接收者密钥载荷不是有效 JSON。") from exc
    if not isinstance(data, Mapping) or set(data) != _RECIPIENT_PAYLOAD_KEYS:
        raise ABEKeyFileError("接收者密钥载荷字段不合法。")
    if data.get("format") != RECIPIENT_KEY_PAYLOAD_FORMAT or data.get("version") != 1:
        raise ABEKeyFileError("接收者密钥载荷格式或版本不受支持。")
    key_id = data.get("key_id")
    recipient_id = data.get("recipient_id")
    if not isinstance(key_id, str) or not isinstance(recipient_id, str):
        raise ABEKeyFileError("接收者密钥标识不合法。")
    recipient_policy = recipient_policy_from_dict(data.get("recipient_policy"))
    if recipient_policy.schema_version != header["schema_version"]:
        raise ABEKeyFileError("接收者密钥文件头的属性字典版本不一致。")
    attributes = _attributes_from_payload(data.get("own_attributes"))
    if set(attributes) != set(recipient_policy.own_attributes):
        raise ABEKeyFileError("接收者密钥载荷的属性集合与策略不一致。")
    secret_key = _secret_key_from_dict(data.get("secret_key"), recipient_policy.policy)
    return RecipientKey(
        key_id=key_id,
        recipient_id=recipient_id,
        params_id=header["params_id"],
        recipient_policy=recipient_policy,
        secret_key=secret_key,
    )


__all__ = [
    "PUBLIC_KEY_FORMAT",
    "RECIPIENT_KEY_PAYLOAD_FORMAT",
    "MASTER_SECRET_PAYLOAD_FORMAT",
    "SECRET_FILE_FORMAT",
    "SECRET_FILE_VERSION",
    "SCRYPT_N",
    "SCRYPT_R",
    "SCRYPT_P",
    "KIND_MSK",
    "KIND_RECIPIENT_KEY",
    "LoadedMasterSecretKey",
    "public_key_to_dict",
    "public_key_from_dict",
    "save_public_key",
    "load_public_key",
    "master_secret_key_to_dict",
    "master_secret_key_from_dict",
    "save_master_secret_key",
    "load_master_secret_key",
    "save_recipient_key",
    "load_recipient_key",
]
