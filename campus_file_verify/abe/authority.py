"""属性权威（AA）操作：系统初始化、接收者签发、密钥文件与本地登记。"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import struct
from dataclasses import dataclass, replace
from functools import wraps
from pathlib import Path

from ..config import AppPaths
from ..fileops import atomic_write_bytes, file_lock
from ..path_safety import PathPolicyError, is_within as _path_is_within
from ..timeutil import format_timestamp
from . import keyfiles, kpabe, public_params
from .aa_signing import AASigningStore
from .backup import (
    BACKUP_MANIFEST_NAME,
    BackupSelection,
    BackupValidationError,
    build_backup_manifest,
    copy_validation_to_directory,
    scan_backup_root,
    snapshot_sqlite_database,
    validate_backup_directory,
    write_backup_manifest,
)
from .directories import DistributionConfig
from .adaptation import RecipientKey, build_recipient_policy
from .errors import (
    ABEAuthorityError,
    ABEKeyFileError,
    ABESigningError,
    ABEStoreError,
    ABEValidationError,
)
from .public_params import PublicParametersManifest
from .transactions import (
    PublicFileTransactionError,
    commit_public_parameter_group,
    recover_pending_public_parameter_transactions,
)
from .trust import register_trusted_public_key
from .keyfiles import LoadedMasterSecretKey
from .kpabe import MasterSecretKey, PublicKey
from .pairing import RandomBelow
from .schema import Attribute, AttributeSchema
from .store import AbeStore, AbeSystemRecord, IssuedKeyRecord

RECIPIENT_KEY_SUFFIX = ".cfvakey"


def _abe_write_locked(method):
    """对会改变 ABE 数据目录文件的操作加跨进程写锁。"""

    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with file_lock(self._abe_lock_path()):
            return method(self, *args, **kwargs)

    return wrapper


@dataclass(frozen=True, slots=True)
class AbePublicContext:
    """发送者/接收者检查参数时使用的公开上下文。

    ``system`` 为 ``None`` 表示当前数据目录只导入了公开参数（发送者模式），
    没有属性权威系统记录和主私钥。``trust_state`` 区分本机 AA
    （``aa_system``）、经可信 AA 公钥验证的签名参数（``aa_signed``）以及
    旧版未认证的 pk+schema 文件（``legacy_unsigned``）。
    """

    params_id: str
    schema: AttributeSchema
    public_key: PublicKey
    system: AbeSystemRecord | None = None
    trust_state: str = "unknown"
    system_id: str = ""
    signer_key_id: str = ""
    audit_saved: bool = True
    audit_error: str = ""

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
    msk_verified: bool = False


@dataclass(frozen=True, slots=True)
class SignedPublicParametersResult:
    manifest_path: Path
    aa_public_key_path: Path | None
    signer_key_id: str
    system_id: str
    manifest_sha256: str
    audit_saved: bool = True
    audit_error: str = ""


class AbeAuthority:
    """AA 本地操作。所有方法不依赖 Tkinter；口令只在操作期间使用。"""

    def __init__(self, paths: AppPaths, store: AbeStore) -> None:
        self.paths = paths
        self.store = store
        self.store.initialize()
        self.directories = DistributionConfig(paths, store)
        self._aa_signing = AASigningStore(paths)
        self._recover_public_parameter_transaction()

    # ----------------------------------------------------------- 系统状态

    def system_record(self) -> AbeSystemRecord | None:
        return self.store.get_system()

    def _abe_lock_path(self) -> Path:
        return self.paths.abe_data_dir.parent / f".{self.paths.abe_data_dir.name}.cfv-abe.lock"

    def _recover_public_parameter_transaction(self) -> None:
        try:
            with file_lock(self._abe_lock_path()):
                recover_pending_public_parameter_transactions(
                    self.paths.abe_data_dir
                )
        except PublicFileTransactionError as exc:
            raise ABEAuthorityError(str(exc)) from exc

    def _require_system(self) -> AbeSystemRecord:
        record = self.store.get_system()
        if record is None:
            raise ABEAuthorityError("ABE 系统尚未初始化。请先在属性权威页完成初始化。")
        return record

    def public_parameter_files_present(self) -> bool:
        return (
            self.paths.abe_pk_path.exists()
            or self.paths.abe_schema_path.exists()
            or self.paths.abe_public_parameters_manifest_path.exists()
        )

    def _trusted_aa_record(self, signer_key_id: str):
        record = self.store.get_trusted_signer(signer_key_id, role="aa")
        if record is None:
            raise ABEAuthorityError(
                "公开参数清单的签名者不是已信任的 AA。请先通过独立可信渠道导入 AA "
                "验签公钥并核对公钥指纹。"
            )
        if record.status != "trusted":
            raise ABEAuthorityError("公开参数清单的 AA 签名公钥已被撤销信任。")
        return record

    def _load_signed_manifest(self, raw: bytes) -> PublicParametersManifest:
        # 第一遍只做清单自身完整性和签名格式验证，用于取得待核对签名者指纹；
        # 第二遍必须使用本地已信任 AA 公钥验证，绝不把清单自带公钥当信任根。
        parsed = public_params.manifest_from_bytes(raw)
        trusted = self._trusted_aa_record(parsed.signer_key_id)
        try:
            return public_params.manifest_from_bytes(
                raw, trusted_public_key_pem=trusted.public_key_pem
            )
        except ABEAuthorityError as exc:
            raise ABEAuthorityError(f"已签名公开参数校验失败：{exc}") from exc

    def _aa_signing_key_id(self) -> str:
        """读取本机 AA 验签公钥指纹；不要求私钥/OS 保管库可解锁。"""
        try:
            from ..crypto import (
                load_public_key as load_rsa_public_key,
                public_key_fingerprint,
            )

            public_key = load_rsa_public_key(
                self._aa_signing.public_key_path.read_bytes()
            )
            return public_key_fingerprint(public_key)
        except Exception:
            return ""

    def _system_id(self, *, create: bool) -> str:
        stored = self.store.get_setting("system_id")
        if stored:
            if len(stored) != 32 or any(c not in "0123456789abcdef" for c in stored):
                raise ABEAuthorityError("已保存的 AA 系统 ID 格式损坏。")
            return stored
        if not create:
            return ""
        system_id = public_params.new_system_id()
        self.store.set_setting("system_id", system_id)
        return system_id

    def load_public_context(self) -> AbePublicContext:
        """读取本机公开参数。

        存在属性权威系统记录时按记录校验参数指纹和属性字典版本；没有记录时
        优先验证 AA 签名清单（``public-parameters.json``），只有旧版
        ``pk.json + schema.json`` 时以 legacy 未认证发送者模式加载。
        """
        record = self.store.get_system()
        pk_present = self.paths.abe_pk_path.exists()
        schema_present = self.paths.abe_schema_path.exists()
        manifest_present = self.paths.abe_public_parameters_manifest_path.exists()
        if record is None and not pk_present and not schema_present and not manifest_present:
            raise ABEAuthorityError(
                "ABE 系统尚未初始化，且本机没有已导入的公开参数。"
            )
        if record is None and manifest_present and not (pk_present and schema_present):
            raise ABEAuthorityError(
                "已签名公开参数不完整，需要同时保留 pk.json、schema.json 和清单。"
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
                trust_state="aa_system",
                signer_key_id=self._aa_signing_key_id(),
            )
        if manifest_present:
            try:
                raw = self.paths.abe_public_parameters_manifest_path.read_bytes()
            except OSError as exc:
                raise ABEAuthorityError("无法读取 AA 签名公开参数清单。") from exc
            manifest = self._load_signed_manifest(raw)
            if manifest.schema.to_json_bytes() != schema.to_json_bytes():
                raise ABEAuthorityError(
                    "pk.json/schema.json 与 AA 签名清单不一致，拒绝加载未认证参数。"
                )
            if manifest.params_id != kpabe.public_key_fingerprint(public_key):
                raise ABEAuthorityError(
                    "pk.json 与 AA 签名清单的公钥参数指纹不一致。"
                )
            return AbePublicContext(
                params_id=manifest.params_id,
                schema=manifest.schema,
                public_key=manifest.public_key,
                system=None,
                trust_state="aa_signed",
                system_id=manifest.system_id,
                signer_key_id=manifest.signer_key_id,
            )
        params_id = kpabe.public_key_fingerprint(public_key)
        return AbePublicContext(
            params_id=params_id,
            schema=schema,
            public_key=public_key,
            system=None,
            trust_state="legacy_unsigned",
        )

    # --------------------------------------------------------------- 初始化

    @_abe_write_locked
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
        aa_signing_existed = self._aa_signing.files_present()
        try:
            schema.save(self.paths.abe_schema_path, overwrite=False)
            saved.append(self.paths.abe_schema_path)
            keyfiles.save_public_key(self.paths.abe_pk_path, public_key, overwrite=False)
            saved.append(self.paths.abe_pk_path)
            keyfiles.save_master_secret_key(
                self.paths.abe_msk_path,
                master_secret_key,
                password,
                params_id=params_id,
                schema_version=None,
                overwrite=False,
            )
            saved.append(self.paths.abe_msk_path)
            # AA 签名身份独立于 ABE msk；init 时一并生成，备份才能覆盖它。
            self._aa_signing.ensure_signer()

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
            if not aa_signing_existed:
                for path in (
                    self._aa_signing.private_key_path,
                    self._aa_signing.public_key_path,
                    self._aa_signing.vault_path,
                ):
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
                trust_state="aa_system",
                signer_key_id=self._aa_signing_key_id(),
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

    @_abe_write_locked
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
        try:
            effective_distribution = self.directories.effective_directory()
        except PathPolicyError as exc:
            raise ABEAuthorityError(str(exc)) from exc
        if is_within(target, effective_distribution):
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

    @_abe_write_locked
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
            self.paths.abe_pk_path.exists()
            or self.paths.abe_schema_path.exists()
            or self.paths.abe_public_parameters_manifest_path.exists()
        ) and not overwrite:
            raise ABEAuthorityError(
                "本机已有公开参数、属性字典或已签名清单，如需替换请确认覆盖。"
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
            commit_public_parameter_group(
                self.paths.abe_data_dir,
                writes={
                    "pk.json": keyfiles.public_key_bytes(public_key),
                    "schema.json": schema.to_json_bytes(),
                },
                removes=("public-parameters.json",),
                overwrite=overwrite,
            )
        except PublicFileTransactionError as exc:
            raise ABEAuthorityError(f"无法成组保存导入的公开参数：{exc}") from exc
        audit_saved, audit_error = self._audit_best_effort(
            "public_params_import", "success"
        )
        return AbePublicContext(
            params_id=params_id,
            schema=schema,
            public_key=public_key,
            system=None,
            trust_state="legacy_unsigned",
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    # ------------------------------------------------- 可信公开参数与信任锚

    def import_trusted_aa_public_key(
        self,
        public_key_path: str | Path,
        *,
        label: str = "",
    ):
        """把人工核对过的 AA 验签公钥登记为公开参数信任锚。"""
        record = register_trusted_public_key(
            self.store,
            role="aa",
            path=public_key_path,
            label=label,
        )
        self._audit_best_effort("trust_import", "success")
        return record

    def list_trusted_aa_public_keys(self):
        return self.store.list_trusted_signers(role="aa")

    @_abe_write_locked
    def export_aa_signing_public_key(
        self,
        path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """导出 AA 公开参数验签公钥（公钥不是秘密，但需要独立可信分发）。"""
        self._require_system()
        try:
            target = self._aa_signing.export_public_key(path, overwrite=overwrite)
        except ABESigningError as exc:
            raise ABEAuthorityError(str(exc)) from exc
        except FileExistsError as exc:
            raise ABEAuthorityError("目标 AA 验签公钥文件已存在，拒绝覆盖。") from exc
        return target

    @_abe_write_locked
    def export_signed_public_parameters(
        self,
        manifest_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> SignedPublicParametersResult:
        """导出由独立 AA 签名密钥签署的公开参数清单。"""
        self._require_system()
        context = self.load_public_context()
        if context.system is None:
            raise ABEAuthorityError("只有属性权威数据目录可以签名导出公开参数。")
        try:
            signer = self._aa_signing.ensure_signer()
        except ABESigningError as exc:
            raise ABEAuthorityError(str(exc)) from exc
        system_id = self._system_id(create=True)
        try:
            manifest = public_params.build_manifest(
                system_id=system_id,
                public_key=context.public_key,
                schema=context.schema,
                signer=signer,
            )
        except ABEAuthorityError:
            raise
        except Exception as exc:
            raise ABEAuthorityError("构建 AA 签名公开参数清单失败。") from exc
        payload = public_params.manifest_bytes(manifest)
        target = Path(manifest_path).expanduser().resolve()
        try:
            atomic_write_bytes(target, payload, overwrite=overwrite, mode=0o644)
        except FileExistsError as exc:
            raise ABEAuthorityError("目标公开参数清单已存在，拒绝覆盖。") from exc
        except OSError as exc:
            raise ABEAuthorityError("无法写入公开参数清单。") from exc
        audit_saved, audit_error = self._audit_best_effort(
            "public_params_export", "success"
        )
        return SignedPublicParametersResult(
            manifest_path=target,
            aa_public_key_path=None,
            signer_key_id=signer.key_id,
            system_id=system_id,
            manifest_sha256=hashlib.sha256(payload).hexdigest(),
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    @_abe_write_locked
    def import_signed_public_parameters(
        self,
        manifest_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> AbePublicContext:
        """用已信任 AA 公钥验证签名清单，并作为发送者公开参数导入。"""
        if self.store.get_system() is not None:
            raise ABEAuthorityError(
                "当前数据目录已有属性权威系统，不能降级为仅公开参数模式。"
            )
        if self.paths.abe_msk_path.exists():
            raise ABEAuthorityError(
                "当前数据目录存在主私钥文件，不能仅导入公开参数。"
            )
        if (
            self.paths.abe_pk_path.exists()
            or self.paths.abe_schema_path.exists()
            or self.paths.abe_public_parameters_manifest_path.exists()
        ) and not overwrite:
            raise ABEAuthorityError(
                "本机已有公开参数、属性字典或已签名清单；替换需显式确认覆盖。"
            )
        source = Path(manifest_path).expanduser().resolve()
        if not source.is_file():
            raise ABEAuthorityError("选择的公开参数清单不存在或不是文件。")
        try:
            if source.stat().st_size > public_params.MAX_MANIFEST_BYTES:
                raise ABEAuthorityError("公开参数清单超过大小限制。")
            raw = source.read_bytes()
        except ABEAuthorityError:
            raise
        except OSError as exc:
            raise ABEAuthorityError("无法读取公开参数清单。") from exc
        manifest = self._load_signed_manifest(raw)
        self.paths.abe_data_dir.mkdir(parents=True, exist_ok=True)
        try:
            commit_public_parameter_group(
                self.paths.abe_data_dir,
                writes={
                    "pk.json": keyfiles.public_key_bytes(manifest.public_key),
                    "schema.json": manifest.schema.to_json_bytes(),
                    "public-parameters.json": raw,
                },
                overwrite=overwrite,
            )
        except PublicFileTransactionError as exc:
            raise ABEAuthorityError(f"无法成组保存已签名公开参数：{exc}") from exc
        context = self.load_public_context()
        audit_saved, audit_error = self._audit_best_effort(
            "public_params_import", "success"
        )
        return replace(
            context,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    # ----------------------------------------------------------- 备份恢复

    def _swap_staged_directory(
        self,
        staging: Path,
        target: Path,
        *,
        require_empty: bool,
    ) -> Path | None:
        """将暂存目录切换为目标目录；返回被替换的旧目录。"""
        old: Path | None = None
        if target.exists():
            if not target.is_dir() or target.is_symlink():
                raise OSError("目标路径不是普通目录。")
            if require_empty and any(target.iterdir()):
                raise OSError("目标目录非空。")
            old = target.parent / f".{target.name}.cfv-old-{secrets.token_hex(8)}"
            os.rename(target, old)
        try:
            os.rename(staging, target)
        except OSError:
            if old is not None and old.exists() and not target.exists():
                try:
                    os.rename(old, target)
                except OSError:
                    pass
            raise
        return old

    @_abe_write_locked
    def backup_to(self, destination_dir: str | Path) -> BackupResult:
        """以暂存目录方式备份当前 ABE 数据目录，成功后原子切换。"""
        record = self._require_system()
        source = self.paths.abe_data_dir.resolve()
        try:
            destination = self.directories.validate_backup_destination(destination_dir)
        except PathPolicyError as exc:
            raise ABEAuthorityError(str(exc)) from exc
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
            selection = scan_backup_root(source)
        except BackupValidationError as exc:
            raise ABEAuthorityError(str(exc)) from exc

        staging = destination.parent / f".{destination.name}.cfv-backup-{secrets.token_hex(8)}"
        old_destination: Path | None = None
        try:
            staging.mkdir()
            try:
                os.chmod(staging, 0o700)
            except OSError:
                pass
            copy_validation_to_directory(selection, staging)
            # 不直接复制可能正在写入的 abe.sqlite，改用 SQLite backup API
            # 生成一致性快照；快照完成后再对 staging 计算清单摘要。
            snapshot_db = staging / "abe.sqlite"
            snapshot_db.unlink()
            snapshot_sqlite_database(source / "abe.sqlite", snapshot_db)
            try:
                staged = scan_backup_root(staging)
                manifest = build_backup_manifest(
                    selection=staged,
                    system={
                        "params_id": record.params_id,
                        "schema_version": record.schema_version,
                        "created_at": record.created_at,
                    },
                    created_at=format_timestamp(),
                )
                write_backup_manifest(staging, manifest)
                validate_backup_directory(staging)
            except BackupValidationError as exc:
                raise ABEAuthorityError(f"备份暂存校验失败：{exc}") from exc
            try:
                old_destination = self._swap_staged_directory(
                    staging,
                    destination,
                    require_empty=True,
                )
            except OSError as exc:
                raise ABEAuthorityError("无法完成备份目录切换。") from exc
            staging = None  # type: ignore[assignment]
        except ABEAuthorityError:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
            raise
        except BackupValidationError as exc:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
            raise ABEAuthorityError(f"备份暂存失败：{exc}") from exc
        except OSError as exc:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
            raise ABEAuthorityError("备份 ABE 数据失败。") from exc
        if old_destination is not None:
            shutil.rmtree(old_destination, ignore_errors=True)
        try:
            self.directories.remember_backup(destination)
        except ABEStoreError as exc:
            # 备份本身已经成功；不能因为本地记录失败而谎称备份失败。
            return BackupResult(
                backup_dir=destination,
                audit_saved=False,
                audit_error=f"备份已完成，但备份目录登记失败：{exc}",
            )
        audit_saved, audit_error = self._audit_best_effort("backup", "success")
        return BackupResult(
            backup_dir=destination,
            audit_saved=audit_saved,
            audit_error=audit_error,
        )

    def _rollback_restored_target(self, target: Path, old_target: Path) -> None:
        """恢复后验证失败时切回原目录，避免留下半恢复状态。"""
        failed = target.parent / f".{target.name}.cfv-failed-{secrets.token_hex(8)}"
        try:
            if target.exists():
                os.rename(target, failed)
            os.rename(old_target, target)
            shutil.rmtree(failed, ignore_errors=True)
        except OSError:
            # 回滚失败时不要删除旧目标，至少保留可手工恢复的目录。
            if failed.exists() and not target.exists():
                try:
                    os.rename(failed, target)
                except OSError:
                    pass
            raise

    @_abe_write_locked
    def restore_from(
        self,
        backup_dir: str | Path,
        *,
        admin_password: str | None = None,
    ) -> RestoreResult:
        """从备份恢复到尚无系统的本地 ABE 数据目录。

        先验证备份文件范围、清单摘要、系统/公钥/字典一致性；如果提供管理员
        口令，还在切换前解锁 msk 校验参数指纹。随后把文件复制到同一文件系统
        的暂存目录并切换；切换后验证失败会切回原数据目录。
        """
        backup = Path(backup_dir).expanduser().resolve()
        if not backup.is_dir():
            raise ABEAuthorityError("备份目录不存在。")
        try:
            effective_distribution = self.directories.effective_directory()
        except PathPolicyError as exc:
            raise ABEAuthorityError(str(exc)) from exc
        if is_within(backup, effective_distribution) or is_within(
            effective_distribution, backup
        ):
            raise ABEAuthorityError("备份目录不能与有效分发目录相互包含或相同。")
        if self.store.get_system() is not None:
            raise ABEAuthorityError(
                "当前 ABE 系统已经初始化；请使用新的数据目录后再恢复备份。"
            )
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
        else:
            target.mkdir(parents=True, exist_ok=True)

        try:
            selection, manifest = validate_backup_directory(backup)
        except BackupValidationError as exc:
            raise ABEAuthorityError(f"备份预检失败：{exc}") from exc
        backup_db = backup / "abe.sqlite"
        backup_schema = backup / "schema.json"
        backup_pk = backup / "pk.json"
        backup_msk = backup / "msk.enc"
        for path, label in (
            (backup_db, "ABE 数据库"),
            (backup_schema, "属性字典"),
            (backup_pk, "公钥文件"),
            (backup_msk, "主私钥文件"),
        ):
            if not path.is_file():
                raise ABEAuthorityError(f"备份缺少{label}。")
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
        if manifest is not None:
            system = manifest.get("system")
            if not isinstance(system, dict) or (
                system.get("params_id") != backup_record.params_id
                or system.get("schema_version") != backup_record.schema_version
                or system.get("created_at") != backup_record.created_at
            ):
                raise ABEAuthorityError("备份清单中的系统信息与数据库不一致。")
        msk_verified = False
        if admin_password is not None:
            if not isinstance(admin_password, str) or not admin_password:
                raise ABEAuthorityError("用于验证备份主私钥的管理员口令不能为空。")
            try:
                loaded_msk = keyfiles.load_master_secret_key(
                    backup_msk,
                    admin_password,
                )
            except (ABEKeyFileError, OSError) as exc:
                raise ABEAuthorityError("备份主私钥无法用管理员口令解锁或已损坏。") from exc
            if loaded_msk.params_id != backup_record.params_id:
                raise ABEAuthorityError("备份主私钥的参数指纹与系统登记不一致。")
            msk_verified = True

        staging = target.parent / f".{target.name}.cfv-restore-{secrets.token_hex(8)}"
        try:
            staging.mkdir()
            copy_validation_to_directory(selection, staging)
            manifest_path = backup / BACKUP_MANIFEST_NAME
            if manifest_path.is_file():
                shutil.copy2(manifest_path, staging / BACKUP_MANIFEST_NAME)
            try:
                validate_backup_directory(staging)
            except BackupValidationError as exc:
                raise ABEAuthorityError(f"恢复暂存校验失败：{exc}") from exc
            # 清单只属于备份目录，不进入运行中的 ABE 数据目录，否则再次备份
            # 会把它识别为未知根文件。
            (staging / BACKUP_MANIFEST_NAME).unlink(missing_ok=True)
        except ABEAuthorityError:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        except (OSError, BackupValidationError) as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise ABEAuthorityError("准备 ABE 备份恢复暂存失败。") from exc

        try:
            old_target = self._swap_staged_directory(
                staging,
                target,
                require_empty=False,
            )
            staging = None  # type: ignore[assignment]
        except OSError as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise ABEAuthorityError("无法完成恢复目录切换。") from exc
        if old_target is None:  # pragma: no cover - 当前目录通常由初始化器创建
            raise ABEAuthorityError("缺少可回滚的原 ABE 数据目录。")
        try:
            self.store.initialize()
            context = self.load_public_context()
        except BaseException:
            self._rollback_restored_target(target, old_target)
            raise
        shutil.rmtree(old_target, ignore_errors=True)
        audit_saved, audit_error = self._audit_best_effort("restore", "success")
        return RestoreResult(
            context=context,
            audit_saved=audit_saved,
            audit_error=audit_error,
            msk_verified=msk_verified,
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
    """兼容入口：委托统一路径比较，处理大小写/链接/包含关系。"""
    try:
        return _path_is_within(path, directory)
    except PathPolicyError:
        return False


__all__ = [
    "RECIPIENT_KEY_SUFFIX",
    "AbePublicContext",
    "InitializeResult",
    "IssuedKeyResult",
    "BackupResult",
    "RestoreResult",
    "SignedPublicParametersResult",
    "AbeAuthority",
    "public_key_fingerprint_matches",
    "recipient_attributes_digest",
    "is_within",
]
