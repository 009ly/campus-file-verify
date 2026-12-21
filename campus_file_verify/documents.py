"""文件版本生命周期：查看、验证快照、恢复历史版本并形成新版本。

版本元数据在 ``app.db``，历史内容在 ``snapshots`` 目录的加密快照中；仅有
摘要不能恢复文件，因此登记/恢复都会真实保存快照。旧 0.3.0 版本没有快照，
可在原路径当前内容仍与历史摘要一致时显式补存。
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .config import AppPaths
from .crypto import (
    ALGORITHM,
    load_public_key,
    public_key_fingerprint,
    sha256_file,
    verify_digest,
)
from .database import Database
from .errors import (
    DatabaseError,
    DocumentVersionError,
    SnapshotError,
)
from .models import Document, DocumentVersion, Registration
from .path_safety import PathPolicyError, canonical_path, protected_local_paths
from .services import RegistrationService
from .snapshots import SnapshotStore, SnapshotWriteResult


@dataclass(frozen=True, slots=True)
class VersionVerificationResult:
    version: DocumentVersion
    registration: Registration
    snapshot_available: bool
    snapshot_verified: bool
    signature_verified: bool
    message: str

    @property
    def ok(self) -> bool:
        return (
            self.snapshot_available
            and self.snapshot_verified
            and self.signature_verified
        )


class DocumentService:
    """逻辑文件、版本、历史快照和恢复操作。"""

    def __init__(
        self,
        paths: AppPaths,
        database: Database,
        snapshot_store: SnapshotStore,
        registration_service: RegistrationService,
    ) -> None:
        self.paths = paths
        self.database = database
        self.snapshot_store = snapshot_store
        self.registration_service = registration_service

    # ------------------------------------------------------------- 查询

    def list_documents(self) -> list[Document]:
        return self.database.list_documents()

    def list_versions(self, document_id: int) -> list[DocumentVersion]:
        return self.database.list_document_versions(document_id)

    def get_version(self, version_id: int) -> DocumentVersion | None:
        return self.database.get_document_version(version_id)

    def get_registration(self, version: DocumentVersion) -> Registration:
        registration = self.database.get_registration(version.registration_id)
        if registration is None:  # pragma: no cover - 数据库外键约束下不应发生
            raise DocumentVersionError("版本关联的登记记录不存在。")
        return registration

    def register_new_version(
        self,
        document_id: int,
        file_path: str | Path,
        *,
        note: str = "",
        now: datetime | None = None,
    ) -> Registration:
        """为指定逻辑文件登记一个新版本（快照/签名由登记服务完成）。"""
        try:
            document = self.database.get_document(document_id)
        except DatabaseError as exc:
            raise DocumentVersionError("读取逻辑文件失败。") from exc
        if document is None:
            raise DocumentVersionError("指定的逻辑文件不存在。")
        return self.registration_service.register_file(
            file_path,
            document_id=document_id,
            note=note,
            now=now,
        )

    # ------------------------------------------------------------- 验证

    def verify_version(self, version_id: int) -> VersionVerificationResult:
        version = self._require_version(version_id)
        registration = self.get_registration(version)
        snapshot_available = self.snapshot_store.has_snapshot(registration.digest)
        snapshot_verified = False
        snapshot_message = ""
        if snapshot_available:
            try:
                self.snapshot_store.verify_snapshot(registration.digest)
            except SnapshotError as exc:
                snapshot_message = str(exc)
            else:
                snapshot_verified = True
        else:
            snapshot_message = "该版本没有保存历史快照。"

        signature_verified, signature_message = self._verify_registration_signature(
            registration
        )
        if not snapshot_available:
            message = (
                "该版本没有保存加密历史快照，不能恢复或验证历史内容；"
                "若原路径当前文件仍与历史摘要一致，可显式补存当前文件快照。"
            )
        elif not snapshot_verified:
            message = f"历史快照完整性验证失败：{snapshot_message}"
        elif not signature_verified:
            message = f"登记签名验证失败：{signature_message}"
        else:
            message = "历史快照解密、摘要与登记签名验证通过。"
        return VersionVerificationResult(
            version=version,
            registration=registration,
            snapshot_available=snapshot_available,
            snapshot_verified=snapshot_verified,
            signature_verified=signature_verified,
            message=message,
        )

    def adopt_legacy_snapshot(self, version_id: int) -> SnapshotWriteResult:
        """旧版本无快照时，只有原路径当前内容仍与历史摘要一致才补存。"""
        version = self._require_version(version_id)
        registration = self.get_registration(version)
        if self.snapshot_store.has_snapshot(registration.digest):
            verified = self.snapshot_store.verify_snapshot(registration.digest)
            return SnapshotWriteResult(
                path=self.snapshot_store.snapshot_path(registration.digest),
                digest=registration.digest,
                size=verified.size,
                created=False,
            )
        source = Path(registration.file_path)
        if not source.is_file():
            raise SnapshotError(
                "历史版本原路径当前不是可读文件，无法确认其内容，拒绝补存快照。"
            )
        try:
            actual_digest = sha256_file(source)
        except OSError as exc:
            raise SnapshotError("无法读取历史版本原路径当前文件。") from exc
        if actual_digest != registration.digest:
            raise SnapshotError(
                "原路径当前文件已与历史版本摘要不一致，不能用它补存该历史版本快照。"
            )
        return self.snapshot_store.save_from_file(
            source,
            registration.digest,
        )

    # ------------------------------------------------------------- 恢复

    def materialize_version(self, version_id: int) -> Path:
        """把历史版本快照解密到受限临时目录，供受控的后续操作使用。

        返回的明文临时文件由调用方负责在操作完成后删除；不会写入分发目录。
        """
        version = self._require_version(version_id)
        registration = self.get_registration(version)
        self.paths.tmp_dir.mkdir(parents=True, exist_ok=True)
        token = secrets.token_hex(8)
        target = self.paths.tmp_dir / (
            f"version-{version.id}-{token}.bin"
        )
        self.snapshot_store.read_to_file(
            registration.digest,
            target,
            overwrite=False,
        )
        return target.resolve()

    def cleanup_materialized(self, path: str | Path) -> None:
        """只删除位于受限临时目录中的版本物化文件。"""
        candidate = Path(path).expanduser().resolve()
        tmp_dir = self.paths.tmp_dir.resolve()
        try:
            candidate.relative_to(tmp_dir)
        except ValueError:
            return
        if candidate.is_file() and candidate.name.startswith("version-"):
            try:
                candidate.unlink()
            except OSError:
                pass

    def restore_version(
        self,
        version_id: int,
        target_path: str | Path,
        *,
        note: str | None = None,
        now: datetime | None = None,
    ) -> Registration:
        """将历史快照恢复到新路径，并作为同一逻辑文件的新版本登记。

        目标默认必须不存在，不接受覆盖；恢复出的文件本身会再次被登记签名并
        形成新版本记录，不会改写任何既有版本。
        """
        version = self._require_version(version_id)
        registration = self.get_registration(version)
        target = self._safe_restore_target(target_path)
        if target.exists():
            raise FileExistsError("恢复目标已存在，拒绝覆盖。")
        if not self.snapshot_store.has_snapshot(registration.digest):
            raise SnapshotError(
                "该版本没有保存加密历史快照，无法恢复；"
                "若原文件仍与历史摘要一致，可先显式补存快照。"
            )
        final_note = (
            f"恢复自版本 {version.version_number}"
            if note is None or not str(note).strip()
            else str(note)
        )
        created = False
        try:
            self.snapshot_store.read_to_file(
                registration.digest,
                target,
                overwrite=False,
            )
            created = True
            return self.registration_service.register_file(
                target,
                document_id=version.document_id,
                note=final_note,
                restored_from_version_id=version.id,
                now=now,
            )
        except Exception:
            if created:
                try:
                    target.unlink()
                except OSError:
                    pass
            raise

    # ------------------------------------------------------------- 内部

    def _require_version(self, version_id: int) -> DocumentVersion:
        if not isinstance(version_id, int) or isinstance(version_id, bool) or version_id < 1:
            raise DocumentVersionError("版本编号不合法。")
        version = self.database.get_document_version(version_id)
        if version is None:
            raise DocumentVersionError("指定的文件版本不存在。")
        return version

    def _safe_restore_target(self, target_path: str | Path) -> Path:
        try:
            target = canonical_path(target_path, label="恢复目标")
        except PathPolicyError as exc:
            raise DocumentVersionError(str(exc)) from exc
        for protected in protected_local_paths(self.paths):
            try:
                target.relative_to(protected)
            except ValueError:
                continue
            raise DocumentVersionError(
                "恢复目标不能位于受保护的 ABE 数据、密钥、数据库、快照或临时目录内。"
            )
        if target.parent.exists() and not target.parent.is_dir():
            raise DocumentVersionError("恢复目标目录无效。")
        return target

    def _verify_registration_signature(
        self,
        registration: Registration,
    ) -> tuple[bool, str]:
        key_record = self.database.get_key(registration.key_id)
        if key_record is None:
            return False, "登记关联的本地可信公钥不存在。"
        if (
            registration.algorithm != ALGORITHM
            or key_record.algorithm != ALGORITHM
            or registration.algorithm != key_record.algorithm
        ):
            return False, "登记签名算法不受支持或记录不一致。"
        try:
            public_key = load_public_key(key_record.public_key_pem.encode("ascii"))
        except Exception:
            return False, "登记关联的公钥数据无法解析。"
        if public_key_fingerprint(public_key) != key_record.key_id:
            return False, "登记关联公钥与其指纹不一致。"
        try:
            valid = verify_digest(
                public_key,
                registration.digest,
                registration.signature,
            )
        except Exception:
            return False, "登记签名数据格式无效。"
        if not valid:
            return False, "登记签名与该版本摘要不匹配。"
        return True, ""


__all__ = [
    "VersionVerificationResult",
    "DocumentService",
]
