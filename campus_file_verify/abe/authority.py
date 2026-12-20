"""属性权威（AA）操作：系统初始化、接收者签发、密钥文件与本地登记。"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..config import AppPaths
from ..timeutil import format_timestamp
from . import keyfiles, kpabe
from .adaptation import RecipientKey, build_recipient_policy
from .errors import (
    ABEAuthorityError,
    ABEStoreError,
    ABEValidationError,
)
from .keyfiles import LoadedMasterSecretKey
from .kpabe import MasterSecretKey, PublicKey
from .pairing import RandomBelow
from .schema import Attribute, AttributeSchema
from .store import AbeStore, AbeSystemRecord, IssuedKeyRecord

RECIPIENT_KEY_SUFFIX = ".cfvakey"


@dataclass(frozen=True, slots=True)
class AbePublicContext:
    """发送者/接收者检查参数时使用的公开上下文。

    ``system`` 为 ``None`` 表示当前数据目录只导入了公开参数（发送者模式），
    没有属性权威系统记录和主私钥。
    """

    params_id: str
    schema: AttributeSchema
    public_key: PublicKey
    system: AbeSystemRecord | None = None

    @property
    def schema_version(self) -> int:
        return self.schema.version

    @property
    def is_authority(self) -> bool:
        return self.system is not None


@dataclass(frozen=True, slots=True)
class InitializeResult:
    context: AbePublicContext
    schema_path: Path
    pk_path: Path
    msk_path: Path
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class IssuedKeyResult:
    key_id: str
    recipient_id: str
    key_file_path: Path
    issued_at: str
    params_id: str
    schema_version: int
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class BackupResult:
    backup_dir: Path
    audit_saved: bool = True
    audit_error: str = ""


@dataclass(frozen=True, slots=True)
class RestoreResult:
    context: AbePublicContext
    audit_saved: bool = True
    audit_error: str = ""


class AbeAuthority:
    """AA 本地操作。所有方法不依赖 Tkinter；口令只在操作期间使用。"""

    def __init__(self, paths: AppPaths, store: AbeStore) -> None:
        self.paths = paths
        self.store = store
        self.store.initialize()

    # ----------------------------------------------------------- 系统状态

    def system_record(self) -> AbeSystemRecord | None:
        return self.store.get_system()

    def _require_system(self) -> AbeSystemRecord:
        record = self.store.get_system()
        if record is None:
            raise ABEAuthorityError("ABE 系统尚未初始化。请先在属性权威页完成初始化。")
        return record

    def public_parameter_files_present(self) -> bool:
        return self.paths.abe_pk_path.exists() or self.paths.abe_schema_path.exists()

    def load_public_context(self) -> AbePublicContext:
        """读取本机公开参数。

        存在属性权威系统记录时按记录校验参数指纹和属性字典版本；没有记录但
        ``pk.json`` 与 ``schema.json`` 同时存在时，按“仅有公开参数的发送者模式”
        加载，不要求 msk。
        """
        record = self.store.get_system()
        pk_present = self.paths.abe_pk_path.exists()
        schema_present = self.paths.abe_schema_path.exists()
        if record is None and not pk_present and not schema_present:
            raise ABEAuthorityError(
                "ABE 系统尚未初始化，且本机没有已导入的公开参数。"
            )
        if record is None and not (pk_present and schema_present):
            raise ABEAuthorityError(
                "本机 ABE 公开参数不完整，需要同时具备 pk.json 和 schema.json。"
            )
        try:
            schema = AttributeSchema.load(self.paths.abe_schema_path)
            public_key = keyfiles.load_public_key(self.paths.abe_pk_path)
        except (OSError, ABEValidationError) as exc:
            raise ABEAuthorityError(
                "无法读取已保存的 ABE 公钥参数或属性字典，请检查数据目录或从备份恢复。"
            ) from exc
        if record is not None:
            if public_key_fingerprint_matches(public_key, record.params_id) is False:
                raise ABEAuthorityError("已保存公钥与系统参数指纹不一致。")
            if schema.version != record.schema_version:
                raise ABEAuthorityError("已保存属性字典版本与系统登记不一致。")
            return AbePublicContext(
                params_id=record.params_id,
                schema=schema,
                public_key=public_key,
                system=record,
            )
        params_id = kpabe.public_key_fingerprint(public_key)
        return AbePublicContext(
            params_id=params_id,
            schema=schema,
            public_key=public_key,
            system=None,
        )

    # --------------------------------------------------------------- 初始化

    def initialize(
        self,
        password: str,
        *,
        schema: AttributeSchema | None = None,
        rng: RandomBelow | None = None,
    ) -> InitializeResult:
        if not isinstance(password, str) or not password:
            raise ABEAuthorityError("管理员口令不能为空。")
        if self.store.get_system() is not None:
            raise ABEAuthorityError("ABE 系统已经初始化，不能重复初始化。")
        if schema is None:
            schema = AttributeSchema.default()
        elif not isinstance(schema, AttributeSchema):
            raise ABEValidationError("初始化属性字典类型错误。")

        for path, label in (
            (self.paths.abe_schema_path, "属性字典文件"),
            (self.paths.abe_pk_path, "公钥文件"),
            (self.paths.abe_msk_path, "主私钥文件"),
        ):
            if path.exists():
                raise ABEAuthorityError(
                    f"ABE 数据目录中已存在{label}，请先确认是否需要备份或恢复，"
                    "而不是重新初始化。"
                )

        public_key, master_secret_key = kpabe.setup(rng=rng)
        params_id = kpabe.public_key_fingerprint(public_key)
        created_at = format_timestamp()
        self.paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
        self.paths.abe_keys_dir.mkdir(parents=True, exist_ok=True)

        saved: list[Path] = []
        try:
            schema.save(self.paths.abe_schema_path)
            saved.append(self.paths.abe_schema_path)
            keyfiles.save_public_key(self.paths.abe_pk_path, public_key)
            saved.append(self.paths.abe_pk_path)
            keyfiles.save_master_secret_key(
                self.paths.abe_msk_path,
                master_secret_key,
                password,
                params_id=params_id,
                schema_version=None,
            )
            saved.append(self.paths.abe_msk_path)

            record = AbeSystemRecord(
                params_id=params_id,
                schema_version=schema.version,
                pk_file="pk.json",
                msk_file="msk.enc",
                created_at=created_at,
            )
            self.store.add_system(record)
        except BaseException:
            for path in saved:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        audit_saved, audit_error = self._audit_best_effort(
            "system_init", "success"
        )
        return InitializeResult(
            context=AbePublicContext(
                params_id=params_id,
                schema=schema,
                public_key=public_key,
                system=record,
            ),
            schema_path=self.paths.abe_schema_path,
            pk_path=self.paths.abe_pk_path,
            msk_path=self.paths.abe_msk_path,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    # ------------------------------------------------------------- 主私钥

    def unlock_master_secret(self, password: str) -> LoadedMasterSecretKey:
        record = self._require_system()
        try:
            loaded = keyfiles.load_master_secret_key(
                self.paths.abe_msk_path, password
            )
        except ABEValidationError:
            raise
        if loaded.params_id != record.params_id:
            raise ABEAuthorityError("主私钥文件与系统参数指纹不一致。")
        return loaded

    # ----------------------------------------------------------- 接收者签发

    def default_recipient_key_path(self, key_id: str) -> Path:
        return self.paths.abe_keys_dir / f"{key_id}{RECIPIENT_KEY_SUFFIX}"

    def issue_recipient_key(
        self,
        recipient_id: str,
        attributes: dict[str, str],
        admin_password: str,
        export_password: str,
        *,
        output_path: str | Path | None = None,
        rng: RandomBelow | None = None,
    ) -> IssuedKeyResult:
        if not isinstance(recipient_id, str) or not recipient_id.strip():
            raise ABEAuthorityError("接收者伪标识不能为空。")
        if "\x00" in recipient_id:
            raise ABEAuthorityError("接收者伪标识包含非法字符。")
        context = self.load_public_context()
        recipient_policy = build_recipient_policy(context.schema, attributes)
        loaded_msk = self.unlock_master_secret(admin_password)
        master_secret_key = loaded_msk.master_secret_key
        key_id = secrets.token_hex(16)
        secret_key = kpabe.keygen(
            context.public_key,
            master_secret_key,
            recipient_policy.policy,
            rng=rng,
        )
        recipient_key = RecipientKey(
            key_id=key_id,
            recipient_id=recipient_id,
            params_id=context.params_id,
            recipient_policy=recipient_policy,
            secret_key=secret_key,
        )

        if output_path is None:
            self.paths.abe_keys_dir.mkdir(parents=True, exist_ok=True)
            target = self.default_recipient_key_path(key_id)
        else:
            target = Path(output_path).expanduser().resolve()
        if is_within(target, self.paths.distribution_dir):
            raise ABEAuthorityError(
                "接收者密钥文件不能保存到分发目录；请选择分发目录之外的位置。"
            )
        if target.exists():
            raise ABEAuthorityError("目标密钥文件已存在，拒绝覆盖。")
        try:
            keyfiles.save_recipient_key(target, recipient_key, export_password)
        except FileExistsError as exc:
            raise ABEAuthorityError("目标密钥文件已存在，拒绝覆盖。") from exc
        except OSError as exc:
            raise ABEAuthorityError("无法写入接收者密钥文件。") from exc

        issued_at = format_timestamp()
        digest = recipient_attributes_digest(recipient_policy.own_attributes, context.schema)
        try:
            record = self.store.add_issued_key(
                key_id=key_id,
                recipient_id=recipient_id,
                params_id=context.params_id,
                schema_version=context.schema.version,
                attributes_digest=digest,
                issued_at=issued_at,
            )
        except BaseException:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        audit_saved, audit_error = self._audit_best_effort("key_issue", "success")
        return IssuedKeyResult(
            key_id=record.key_id,
            recipient_id=record.recipient_id,
            key_file_path=target,
            issued_at=issued_at,
            params_id=context.params_id,
            schema_version=context.schema.version,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def list_issued_keys(
        self, recipient_id: str | None = None
    ) -> tuple[IssuedKeyRecord, ...]:
        return self.store.list_issued_keys(recipient_id)

    # ----------------------------------------------------------- 公开导出

    def export_public_key(
        self,
        path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        context = self.load_public_context()
        try:
            return keyfiles.save_public_key(
                path,
                context.public_key,
                overwrite=overwrite,
            )
        except FileExistsError as exc:
            raise ABEAuthorityError("目标公钥文件已存在，拒绝覆盖。") from exc
        except OSError as exc:
            raise ABEAuthorityError("无法导出公钥文件。") from exc

    def export_schema(
        self,
        path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        context = self.load_public_context()
        target = Path(path).expanduser().resolve()
        if target.exists() and not overwrite:
            raise ABEAuthorityError("目标属性字典文件已存在，拒绝覆盖。")
        try:
            context.schema.save(target)
        except OSError as exc:
            raise ABEAuthorityError("无法导出属性字典。") from exc
        return target

    def import_public_parameters(
        self,
        pk_path: str | Path,
        schema_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> AbePublicContext:
        """把 AA 导出的公钥和属性字典导入为发送者模式。

        不创建系统记录，也不产生或接收 msk。要求当前数据目录没有属性权威
        系统记录和 msk 文件；目标 ``pk.json``/``schema.json`` 与目标文件同名。
        """
        if self.store.get_system() is not None:
            raise ABEAuthorityError(
                "当前数据目录已有属性权威系统，不能降级为仅公开参数模式。"
            )
        if self.paths.abe_msk_path.exists():
            raise ABEAuthorityError(
                "当前数据目录存在主私钥文件，不能仅导入公开参数。"
            )
        if (
            self.paths.abe_pk_path.exists() or self.paths.abe_schema_path.exists()
        ) and not overwrite:
            raise ABEAuthorityError(
                "本机已有公开参数或属性字典，如需替换请确认覆盖。"
            )
        source_pk = Path(pk_path).expanduser().resolve()
        source_schema = Path(schema_path).expanduser().resolve()
        if not source_pk.is_file():
            raise ABEAuthorityError("选择的公钥文件不存在或不是文件。")
        if not source_schema.is_file():
            raise ABEAuthorityError("选择的属性字典文件不存在或不是文件。")
        try:
            public_key = keyfiles.load_public_key(source_pk)
        except (OSError, ABEValidationError) as exc:
            raise ABEAuthorityError("无法读取公钥文件或格式不正确。") from exc
        try:
            schema = AttributeSchema.load(source_schema)
        except (OSError, ABEValidationError) as exc:
            raise ABEAuthorityError("无法读取属性字典文件或格式不正确。") from exc
        params_id = kpabe.public_key_fingerprint(public_key)
        self.paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(
                dir=str(self.paths.abe_data_dir),
                prefix=".cfv-public-import-",
            ) as temporary:
                temporary_dir = Path(temporary)
                temp_pk = temporary_dir / "pk.json"
                temp_schema = temporary_dir / "schema.json"
                keyfiles.save_public_key(temp_pk, public_key)
                schema.save(temp_schema)
                os.replace(temp_pk, self.paths.abe_pk_path)
                os.replace(temp_schema, self.paths.abe_schema_path)
        except OSError as exc:
            raise ABEAuthorityError("无法保存导入的公开参数。") from exc
        return AbePublicContext(
            params_id=params_id,
            schema=schema,
            public_key=public_key,
            system=None,
        )

    # ----------------------------------------------------------- 备份恢复

    def backup_to(self, destination_dir: str | Path) -> BackupResult:
        """备份当前 ABE 数据目录（含 pk、msk、schema、DB 和密钥文件）。"""
        self._require_system()
        source = self.paths.abe_data_dir.resolve()
        destination = Path(destination_dir).expanduser().resolve()
        if is_within(destination, source):
            raise ABEAuthorityError("备份目录不能位于当前 ABE 数据目录内。")
        if destination.exists():
            if not destination.is_dir():
                raise ABEAuthorityError("备份目标不是文件夹。")
            if any(destination.iterdir()):
                raise ABEAuthorityError("备份目标文件夹必须为空。")
        elif not destination.parent.is_dir():
            raise ABEAuthorityError("备份目标的上层目录不存在。")
        try:
            shutil.copytree(source, destination, dirs_exist_ok=True)
        except OSError as exc:
            raise ABEAuthorityError("备份 ABE 数据失败。") from exc
        audit_saved, audit_error = self._audit_best_effort("backup", "success")
        return BackupResult(
            backup_dir=destination,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def restore_from(self, backup_dir: str | Path) -> RestoreResult:
        """从备份恢复到尚无系统的本地 ABE 数据目录。

        恢复前校验备份中的系统登记、公钥指纹和属性字典版本。为避免覆盖
        正在使用的系统，目标目录中已有系统登记时拒绝恢复。
        """
        backup = Path(backup_dir).expanduser().resolve()
        if not backup.is_dir():
            raise ABEAuthorityError("备份目录不存在。")
        if self.store.get_system() is not None:
            raise ABEAuthorityError(
                "当前 ABE 系统已经初始化；请使用新的数据目录后再恢复备份。"
            )
        backup_db = backup / "abe.sqlite"
        backup_schema = backup / "schema.json"
        backup_pk = backup / "pk.json"
        backup_msk = backup / "msk.enc"
        backup_keys = backup / "keys"
        for path, label in (
            (backup_db, "ABE 数据库"),
            (backup_schema, "属性字典"),
            (backup_pk, "公钥文件"),
            (backup_msk, "主私钥文件"),
        ):
            if not path.is_file():
                raise ABEAuthorityError(f"备份缺少{label}。")
        if not backup_keys.is_dir():
            raise ABEAuthorityError("备份缺少接收者密钥目录。")

        try:
            backup_record = AbeStore(backup_db).get_system()
            if backup_record is None:
                raise ABEAuthorityError("备份数据库没有 ABE 系统登记。")
            backup_schema_obj = AttributeSchema.load(backup_schema)
            backup_public = keyfiles.load_public_key(backup_pk)
        except ABEAuthorityError:
            raise
        except Exception as exc:
            raise ABEAuthorityError("备份内容不完整或已损坏。") from exc
        if public_key_fingerprint_matches(
            backup_public, backup_record.params_id
        ) is False:
            raise ABEAuthorityError("备份公钥与系统参数指纹不一致。")
        if backup_schema_obj.version != backup_record.schema_version:
            raise ABEAuthorityError("备份属性字典版本与系统登记不一致。")

        target = self.paths.abe_data_dir.resolve()
        if is_within(backup, target) or is_within(target, backup):
            raise ABEAuthorityError("备份目录与当前 ABE 数据目录不能相互包含。")
        allowed_current = {"abe.sqlite", "keys"}
        if target.exists():
            entries = list(target.iterdir())
            if any(entry.name not in allowed_current for entry in entries):
                raise ABEAuthorityError(
                    "当前 ABE 数据目录包含未知文件，拒绝恢复；请先手动确认和清理。"
                )
            keys_dir = target / "keys"
            if keys_dir.exists() and any(keys_dir.iterdir()):
                raise ABEAuthorityError("当前 ABE 密钥目录非空，拒绝恢复。")
            for entry in entries:
                if entry.is_dir() and entry.name == "keys":
                    entry.rmdir()
                else:
                    entry.unlink()
        else:
            target.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copytree(backup, target, dirs_exist_ok=True)
        except OSError as exc:
            raise ABEAuthorityError("恢复 ABE 备份失败。") from exc
        context = self.load_public_context()
        audit_saved, audit_error = self._audit_best_effort("restore", "success")
        return RestoreResult(
            context=context,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    # --------------------------------------------------------------- 审计

    def _audit_best_effort(
        self,
        event_type: str,
        result_category: str,
        *,
        package_id: str = "",
        error_category: str = "",
    ) -> tuple[bool, str]:
        try:
            self.store.record_audit(
                event_type,
                result_category,
                package_id=package_id,
                error_category=error_category,
            )
            return True, ""
        except ABEStoreError as exc:
            return False, str(exc)


def public_key_fingerprint_matches(public_key: PublicKey, params_id: str) -> bool:
    try:
        return kpabe.public_key_fingerprint(public_key) == params_id
    except Exception:
        return False


def recipient_attributes_digest(
    attributes: tuple[Attribute, ...],
    schema: AttributeSchema,
) -> str:
    """签发记录只保存属性集合摘要，不保存属性值明文。"""
    digest = hashlib.sha256()
    digest.update(b"cfv-abe/v1/recipient-attributes\0")
    digest.update(struct.pack(">I", schema.version))
    digest.update(struct.pack(">I", len(attributes)))
    for attribute in attributes:
        digest.update(attribute.canonical_bytes())
    return digest.hexdigest()


def is_within(path: str | Path, directory: str | Path) -> bool:
    """判断路径是否等于或位于 directory 内（不要求路径实际存在）。"""
    candidate = Path(path).expanduser().resolve()
    root = Path(directory).expanduser().resolve()
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


__all__ = [
    "RECIPIENT_KEY_SUFFIX",
    "AbePublicContext",
    "InitializeResult",
    "IssuedKeyResult",
    "BackupResult",
    "RestoreResult",
    "AbeAuthority",
    "public_key_fingerprint_matches",
    "recipient_attributes_digest",
    "is_within",
]
