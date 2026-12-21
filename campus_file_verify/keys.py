"""本地签名密钥管理。

签名私钥静态保存为口令加密的 PKCS#8 PEM；口令是逐密钥随机生成的保管密钥，
由本机 OS 密钥保管库（Windows 为 DPAPI，开发环境为 0600 文件回退）封装。
本模块不保存明文私钥到数据库。

状态严格区分：未初始化、已锁定、旧版未加密需迁移、私钥缺失、损坏和 OS 保管库
不可用；已存在密钥记录后不会因私钥缺失或损坏而静默轮换。显式迁移和显式轮换
均保留旧公钥记录，历史登记仍用数据库中的旧公钥验证。
"""

from __future__ import annotations

import secrets
from enum import Enum
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from .config import AppPaths
from .crypto import (
    ALGORITHM,
    generate_key_pair,
    load_private_key,
    load_public_key,
    private_key_to_pem,
    public_key_fingerprint,
    public_key_to_pem,
)
from .database import Database
from .errors import KeyUnavailableError
from .fileops import atomic_write_bytes
from .models import KeyRecord
from .signing import RsaSigner
from .timeutil import format_timestamp
from .vault import (
    VaultError,
    new_vault_secret,
    parse_sealed_document,
    read_vault,
    sealed_document,
    write_vault,
    vault_document,
)

_LEGACY_HEADER = b"-----BEGIN PRIVATE KEY-----"
_RSA_LEGACY_HEADER = b"-----BEGIN RSA PRIVATE KEY-----"
_ENCRYPTED_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"


class SigningKeyState(str, Enum):
    """签名私钥可用性状态。"""

    NOT_INITIALIZED = "not_initialized"
    READY = "ready"
    LOCKED = "locked"
    LEGACY_UNENCRYPTED = "legacy_unencrypted"
    MISSING = "missing"
    CORRUPT = "corrupt"
    VAULT_UNAVAILABLE = "vault_unavailable"


class KeyManager:
    """管理本机签名私钥与数据库中的可信公钥记录。"""

    def __init__(self, paths: AppPaths, database: Database) -> None:
        self.paths = paths
        self.database = database
        self._locked = False

    # ----------------------------------------------------------- 路径约定

    def private_key_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.pem"

    def public_key_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.pub.pem"

    def vault_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.vault.json"

    def legacy_backup_path(self, key_id: str) -> Path:
        return self.paths.keys_dir / f"signing-{key_id}.pem.legacy.bak"

    # ----------------------------------------------------------- 保管用途

    def _vault_purpose(self, key_id: str) -> str:
        return f"CampusFileVerify/signing-key-vault/v1/{key_id}"

    def _legacy_backup_purpose(self, key_id: str) -> str:
        return f"CampusFileVerify/signing-key-legacy-backup/v1/{key_id}"

    # ------------------------------------------------------------- 对外接口

    def ensure_active_key(self) -> KeyRecord:
        """返回当前活动密钥记录；只在完全未初始化的新数据目录生成密钥。"""
        active = self.database.get_active_key()
        if active is not None:
            return active
        if self.database.list_key_records() or self._key_material_exists():
            raise KeyUnavailableError(
                "检测到已有的签名密钥记录或文件，但缺少当前活动密钥。"
                "程序不会自动生成或覆盖新密钥；请恢复备份，或显式执行签名密钥轮换。"
            )
        return self._create_new_active_key(retire_key_id=None)

    def get_signing_key(self) -> tuple[KeyRecord, rsa.RSAPrivateKey]:
        """取得当前签名密钥；不可用时抛出面向用户的错误，绝不自动轮换。"""
        active = self.database.get_active_key()
        if active is None:
            raise KeyUnavailableError("未找到可用于签名的本地密钥，无法生成签名。")
        if self._locked:
            raise KeyUnavailableError("本地签名私钥已锁定，请先解锁后再签名。")
        state, private_key = self._load_state(active)
        if state == SigningKeyState.READY and private_key is not None:
            return active, private_key
        if state == SigningKeyState.LEGACY_UNENCRYPTED:
            raise KeyUnavailableError(
                "检测到旧版未加密签名私钥。请先执行显式迁移流程（不会自动改写或删除旧密钥），"
                "迁移完成后才能继续签名。"
            )
        if state == SigningKeyState.MISSING:
            raise KeyUnavailableError(
                "本地签名私钥文件缺失，无法完成签名。程序不会自动生成新密钥；"
                "请从备份恢复，或显式轮换签名密钥。"
            )
        if state == SigningKeyState.VAULT_UNAVAILABLE:
            raise KeyUnavailableError(
                "本机 OS 密钥保管库不可用，签名私钥处于锁定状态；"
                "请确认以原 Windows 用户/计算机运行，或显式轮换签名密钥。"
            )
        if state == SigningKeyState.LOCKED:
            raise KeyUnavailableError("本地签名私钥已锁定，请先解锁后再签名。")
        raise KeyUnavailableError(
            "本地签名私钥损坏或与登记公钥指纹不一致，无法完成签名。"
            "请检查数据目录/保护库，或显式轮换签名密钥。"
        )

    def get_signer(self) -> RsaSigner:
        """返回当前签名身份，用于需要 RSA-PSS 的上层协议。"""
        record, private_key = self.get_signing_key()
        return RsaSigner.from_private_key(private_key)

    def export_active_public_key(
        self,
        path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """导出当前活动签名公钥，供可信联系人经独立渠道核验后导入。"""
        active = self.database.get_active_key()
        if active is None:
            raise KeyUnavailableError("尚未初始化签名密钥，无法导出签名公钥。")
        try:
            public_key = load_public_key(active.public_key_pem.encode("ascii"))
        except Exception as exc:
            raise KeyUnavailableError("活动签名公钥记录不可解析，无法导出。") from exc
        if public_key_fingerprint(public_key) != active.key_id:
            raise KeyUnavailableError("活动签名公钥记录与指纹不一致，无法导出。")
        return atomic_write_bytes(
            path,
            active.public_key_pem.encode("ascii"),
            overwrite=overwrite,
            mode=0o644,
        )

    def signing_key_state(self) -> SigningKeyState:
        """返回当前签名私钥状态，供诊断、UI 提示和迁移向导使用。"""
        active = self.database.get_active_key()
        if active is None:
            if self.database.list_key_records() or self._key_material_exists():
                return SigningKeyState.CORRUPT
            return SigningKeyState.NOT_INITIALIZED
        if self._locked:
            return SigningKeyState.LOCKED
        state, _private_key = self._load_state(active)
        return state

    def lock(self) -> None:
        """清除当前进程内的签名密钥使用状态，直到显式解锁。"""
        self._locked = True

    def unlock(self) -> KeyRecord:
        """显式解锁签名密钥（OS 保管库在当前用户下可用时）。"""
        active = self.database.get_active_key()
        if active is None:
            raise KeyUnavailableError("尚未初始化签名密钥，无法解锁。")
        self._locked = False
        state, _key = self._load_state(active)
        if state != SigningKeyState.READY:
            self._locked = True
            raise KeyUnavailableError(self._state_message(state))
        return active

    def rotate_signing_key(self) -> KeyRecord:
        """显式轮换：生成新活动密钥，旧公钥保留为 retired，旧文件不静默删除。"""
        active = self.database.get_active_key()
        if active is None:
            if self.database.list_key_records() or self._key_material_exists():
                raise KeyUnavailableError(
                    "当前没有活动密钥且已有历史密钥材料；请先恢复或人工核对后再轮换。"
                )
            return self._create_new_active_key(retire_key_id=None)
        record = self._create_new_active_key(retire_key_id=active.key_id)
        self._locked = False
        return record

    def migrate_legacy_signing_key(self) -> KeyRecord:
        """显式迁移旧版未加密 PEM 为加密 PKCS#8，并保留 OS 保护的旧密钥备份。"""
        active = self.database.get_active_key()
        if active is None:
            raise KeyUnavailableError("当前没有活动签名密钥可迁移。")
        private_path = self.private_key_path(active.key_id)
        if not private_path.is_file():
            raise KeyUnavailableError("未找到需要迁移的旧版签名私钥文件。")
        try:
            original_pem = private_path.read_bytes()
        except OSError as exc:
            raise KeyUnavailableError("无法读取旧版签名私钥文件。") from exc
        if _is_encrypted_pem(original_pem):
            state = self.signing_key_state()
            if state == SigningKeyState.READY:
                return active
            raise KeyUnavailableError(self._state_message(state))
        if not _is_legacy_pem(original_pem):
            raise KeyUnavailableError("签名私钥文件格式无法识别，不能执行旧版迁移。")

        try:
            legacy_key = load_private_key(original_pem)
        except Exception as exc:
            raise KeyUnavailableError("旧版签名私钥无法解析或已损坏。") from exc
        if public_key_fingerprint(legacy_key.public_key()) != active.key_id:
            raise KeyUnavailableError("旧版签名私钥与活动公钥指纹不一致，拒绝迁移。")

        # 旧私钥备份用 OS 保管库密封，不在磁盘上保留可无口令读取的旧 PEM。
        backup_path = self.legacy_backup_path(active.key_id)
        backup_purpose = self._legacy_backup_purpose(active.key_id)
        if backup_path.exists():
            try:
                sealed = parse_sealed_document(
                    backup_path.read_bytes(), expected_purpose=backup_purpose
                )
            except (OSError, VaultError) as exc:
                raise KeyUnavailableError("旧签名密钥备份无法读取或校验，拒绝继续迁移。") from exc
            if sealed != original_pem:
                raise KeyUnavailableError("旧签名密钥备份与当前文件不一致，拒绝继续迁移。")
        else:
            try:
                atomic_write_bytes(
                    backup_path,
                    sealed_document(original_pem, purpose=backup_purpose),
                    overwrite=False,
                    mode=0o600,
                )
            except FileExistsError:
                raise KeyUnavailableError(self._state_message(SigningKeyState.CORRUPT))
            except OSError as exc:
                raise KeyUnavailableError("无法保存旧版签名密钥的加密备份。") from exc

        vault = self.vault_path(active.key_id)
        purpose = self._vault_purpose(active.key_id)
        if vault.exists():
            try:
                secret = read_vault(vault, purpose=purpose).secret
            except VaultError as exc:
                raise KeyUnavailableError("已有签名密钥保管库不可用，不能继续迁移。") from exc
        else:
            secret = new_vault_secret()
            try:
                write_vault(vault, secret, purpose=purpose, overwrite=False)
            except FileExistsError:
                try:
                    secret = read_vault(vault, purpose=purpose).secret
                except VaultError as exc:
                    raise KeyUnavailableError("签名密钥保管库竞态读取失败。") from exc
            except (OSError, VaultError) as exc:
                raise KeyUnavailableError("无法创建签名密钥保管库。") from exc

        try:
            encrypted = private_key_to_pem(legacy_key, secret)
            loaded = load_private_key(encrypted, secret)
            if public_key_fingerprint(loaded.public_key()) != active.key_id:
                raise ValueError("迁移后指纹不一致")
        except Exception as exc:
            raise KeyUnavailableError("迁移后的加密私钥自检失败，原私钥保持不变。") from exc
        try:
            atomic_write_bytes(private_path, encrypted, overwrite=True, mode=0o600)
        except OSError as exc:
            raise KeyUnavailableError("写入加密签名私钥失败，原私钥保持不变。") from exc
        self._locked = False
        return active

    # --------------------------------------------------------- 内部实现

    def _state_message(self, state: SigningKeyState) -> str:
        messages = {
            SigningKeyState.NOT_INITIALIZED: "尚未初始化签名密钥。",
            SigningKeyState.READY: "",
            SigningKeyState.LOCKED: "本地签名私钥已锁定，请先解锁后再签名。",
            SigningKeyState.LEGACY_UNENCRYPTED: (
                "检测到旧版未加密签名私钥，请先执行显式迁移流程。"
            ),
            SigningKeyState.MISSING: "本地签名私钥文件缺失。",
            SigningKeyState.CORRUPT: "本地签名私钥损坏或与登记指纹不一致。",
            SigningKeyState.VAULT_UNAVAILABLE: "本机 OS 密钥保管库不可用。",
        }
        return messages[state]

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

    def _create_new_active_key(self, *, retire_key_id: str | None) -> KeyRecord:
        record, private_key = self._generate_key_record()
        private_path = self.private_key_path(record.key_id)
        public_path = self.public_key_path(record.key_id)
        vault_path = self.vault_path(record.key_id)
        created: list[Path] = []
        try:
            secret = new_vault_secret()
            atomic_write_bytes(
                vault_path,
                vault_document(secret, purpose=self._vault_purpose(record.key_id)),
                overwrite=False,
                mode=0o600,
            )
            created.append(vault_path)
            encrypted = private_key_to_pem(private_key, secret)
            atomic_write_bytes(private_path, encrypted, overwrite=False, mode=0o600)
            created.append(private_path)
            # 自检：静态文件不能无保管密钥直接加载。
            try:
                load_private_key(encrypted)
            except Exception:
                pass
            else:  # pragma: no cover - cryptography 行为回归防御
                raise OSError("新签名私钥未获得有效加密保护。")
            loaded = load_private_key(encrypted, secret)
            if public_key_fingerprint(loaded.public_key()) != record.key_id:
                raise OSError("新签名私钥指纹自检失败。")
            atomic_write_bytes(
                public_path,
                public_key_to_pem(private_key.public_key()),
                overwrite=False,
                mode=0o644,
            )
            created.append(public_path)
            self.database.add_key_record(
                record,
                retire_key_ids=(retire_key_id,) if retire_key_id is not None else (),
            )
        except BaseException:
            for path in created:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        return record

    def _load_state(
        self, active: KeyRecord
    ) -> tuple[SigningKeyState, rsa.RSAPrivateKey | None]:
        private_path = self.private_key_path(active.key_id)
        if not private_path.is_file():
            return SigningKeyState.MISSING, None
        try:
            pem = private_path.read_bytes()
        except OSError:
            return SigningKeyState.CORRUPT, None
        if _is_encrypted_pem(pem):
            vault = self.vault_path(active.key_id)
            try:
                secret = read_vault(vault, purpose=self._vault_purpose(active.key_id)).secret
            except VaultError:
                return SigningKeyState.VAULT_UNAVAILABLE, None
            try:
                private_key = load_private_key(pem, secret)
            except Exception:
                return SigningKeyState.CORRUPT, None
            if public_key_fingerprint(private_key.public_key()) != active.key_id:
                return SigningKeyState.CORRUPT, None
            return SigningKeyState.READY, private_key
        if _is_legacy_pem(pem):
            try:
                private_key = load_private_key(pem)
            except Exception:
                return SigningKeyState.CORRUPT, None
            if public_key_fingerprint(private_key.public_key()) != active.key_id:
                return SigningKeyState.CORRUPT, None
            return SigningKeyState.LEGACY_UNENCRYPTED, private_key
        return SigningKeyState.CORRUPT, None

    def _key_material_exists(self) -> bool:
        if not self.paths.keys_dir.is_dir():
            return False
        for pattern in (
            "signing-*.pem",
            "signing-*.pub.pem",
            "signing-*.vault.json",
            "signing-*.legacy.bak",
        ):
            if any(self.paths.keys_dir.glob(pattern)):
                return True
        return False


def _is_encrypted_pem(pem: bytes) -> bool:
    return _ENCRYPTED_HEADER in pem[:200]


def _is_legacy_pem(pem: bytes) -> bool:
    return _LEGACY_HEADER in pem[:200] or _RSA_LEGACY_HEADER in pem[:200]


__all__ = [
    "SigningKeyState",
    "KeyManager",
]
