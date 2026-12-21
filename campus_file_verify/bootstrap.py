"""应用装配：创建数据目录、数据库、密钥和服务对象。"""

from __future__ import annotations

from dataclasses import dataclass

from .abe.authority import AbeAuthority
from .abe.service import AbeService
from .abe.store import AbeStore
from .abe.errors import ABEStoreError
from .config import AppPaths
from .credential_service import CredentialService
from .database import Database
from .documents import DocumentService
from .keys import KeyManager
from .models import KeyRecord
from .services import RegistrationService, VerificationService
from .snapshots import SnapshotStore


@dataclass(frozen=True)
class AbeApplication:
    """ABE 子系统的本地状态、AA 操作和业务服务。"""

    paths: AppPaths
    store: AbeStore
    authority: AbeAuthority
    service: AbeService


@dataclass(frozen=True)
class Application:
    """界面层需要的全部依赖。"""

    paths: AppPaths
    database: Database
    key_manager: KeyManager
    active_key: KeyRecord
    snapshot_store: SnapshotStore
    registration_service: RegistrationService
    verification_service: VerificationService
    document_service: DocumentService
    credential_service: CredentialService
    abe: AbeApplication


def build_application(paths: AppPaths | None = None) -> Application:
    """初始化本地数据、确保存在可用签名密钥并装配服务。"""
    paths = paths or AppPaths.default()
    paths.ensure()

    database = Database(paths.db_path)
    database.initialize()

    key_manager = KeyManager(paths, database)
    active_key = key_manager.ensure_active_key()
    snapshot_store = SnapshotStore(paths)
    registration_service = RegistrationService(
        database,
        key_manager,
        snapshot_store,
    )
    verification_service = VerificationService(database)
    document_service = DocumentService(
        paths,
        database,
        snapshot_store,
        registration_service,
    )

    abe_store = AbeStore(paths.abe_db_path)
    abe_store.initialize()
    abe_authority = AbeAuthority(paths, abe_store)
    abe_service = AbeService(
        paths,
        abe_store,
        abe_authority,
        signer_provider=key_manager.get_signer,
    )
    # 本机签名密钥是当前用户的本地身份，自动登记为“发送者”可信公钥；
    # 这不是信任密文包随包携带的公钥，外部发送者仍必须显式导入。若用户
    # 已撤销该公钥，则保留撤销状态，不在启动时重新信任。
    try:
        if abe_store.get_trusted_signer(active_key.key_id, role="sender") is None:
            abe_store.add_trusted_signer(
                key_id=active_key.key_id,
                role="sender",
                label="本机签名密钥",
                public_key_pem=active_key.public_key_pem,
            )
    except ABEStoreError:
        # 启动不被可选的本机信任登记阻断；发布时仍会使用签名者身份，
        # 但本机发送的包在未信任前会按“未知签名者”处理。
        pass
    abe = AbeApplication(
        paths=paths,
        store=abe_store,
        authority=abe_authority,
        service=abe_service,
    )

    return Application(
        paths=paths,
        database=database,
        key_manager=key_manager,
        active_key=active_key,
        snapshot_store=snapshot_store,
        registration_service=registration_service,
        verification_service=verification_service,
        document_service=document_service,
        credential_service=CredentialService(
            signer_provider=key_manager.get_signer,
        ),
        abe=abe,
    )
