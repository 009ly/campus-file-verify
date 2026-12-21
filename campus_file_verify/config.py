"""应用路径与运行配置。"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

ENV_DATA_DIR = "CAMPUS_FILE_VERIFY_DATA_DIR"
ENV_ABE_DATA_DIR = "CAMPUS_FILE_VERIFY_ABE_DATA_DIR"
ENV_DIST_DIR = "CAMPUS_FILE_VERIFY_DIST_DIR"
PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class AppPaths:
    """本地数据目录及其派生路径。

    默认把 SQLite 数据库和本地密钥保存在项目根目录的 ``data`` 中。
    ABE 使用独立子目录（默认 ``data/abe``）和分发目录（默认
    ``data/distribution``），不覆盖现有 ``app.db``。可通过环境变量或
    命令行参数改写；直接构造时未指定的字段不会读取环境变量，便于测试。
    """

    data_dir: Path
    abe_data_dir: Path | None = None
    distribution_dir: Path | None = None

    def __post_init__(self) -> None:
        data_dir = Path(self.data_dir).expanduser().resolve()
        abe_data_dir = (
            data_dir / "abe"
            if self.abe_data_dir is None
            else Path(self.abe_data_dir).expanduser().resolve()
        )
        distribution_dir = (
            data_dir / "distribution"
            if self.distribution_dir is None
            else Path(self.distribution_dir).expanduser().resolve()
        )
        object.__setattr__(self, "data_dir", data_dir)
        object.__setattr__(self, "abe_data_dir", abe_data_dir)
        object.__setattr__(self, "distribution_dir", distribution_dir)

    @classmethod
    def default(cls) -> "AppPaths":
        configured = os.environ.get(ENV_DATA_DIR)
        if configured:
            data_dir = Path(configured)
        elif getattr(sys, "frozen", False):
            # 打包后的便携程序：默认把数据放在 exe 同级的 data，不写进
            # PyInstaller 内部解包目录，便于备份、迁移和演示脚本指定目录。
            data_dir = Path(sys.executable).resolve().parent / "data"
        else:
            data_dir = PROJECT_ROOT / "data"
        abe_configured = os.environ.get(ENV_ABE_DATA_DIR)
        dist_configured = os.environ.get(ENV_DIST_DIR)
        return cls(
            data_dir,
            Path(abe_configured) if abe_configured else None,
            Path(dist_configured) if dist_configured else None,
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def abe_schema_path(self) -> Path:
        return self.abe_data_dir / "schema.json"

    @property
    def abe_pk_path(self) -> Path:
        return self.abe_data_dir / "pk.json"

    @property
    def abe_msk_path(self) -> Path:
        return self.abe_data_dir / "msk.enc"

    @property
    def abe_db_path(self) -> Path:
        return self.abe_data_dir / "abe.sqlite"

    @property
    def abe_keys_dir(self) -> Path:
        return self.abe_data_dir / "keys"

    @property
    def abe_aa_signing_private_key_path(self) -> Path:
        return self.abe_data_dir / "aa-signing.pem"

    @property
    def abe_aa_signing_public_key_path(self) -> Path:
        return self.abe_data_dir / "aa-signing.pub.pem"

    @property
    def abe_aa_signing_vault_path(self) -> Path:
        return self.abe_data_dir / "aa-signing.vault.json"

    @property
    def abe_public_parameters_manifest_path(self) -> Path:
        return self.abe_data_dir / "public-parameters.json"

    @property
    def snapshots_dir(self) -> Path:
        """本地文件版本历史加密快照目录。"""
        return self.data_dir / "snapshots"

    @property
    def snapshot_vault_path(self) -> Path:
        """快照加密密钥的 OS 保管库文件。"""
        return self.keys_dir / "snapshot-vault.json"

    @property
    def tmp_dir(self) -> Path:
        """受限的临时物化目录（历史版本发送/预览）；启动时可清理残留。"""
        return self.data_dir / "tmp"

    def ensure(self) -> None:
        """创建应用数据目录、签名密钥、ABE 数据、快照和受限临时目录。"""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.abe_data_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            # Windows 对 chmod 的支持有限；在 POSIX 平台上收紧目录权限。
            os.chmod(self.keys_dir, 0o700)
            os.chmod(self.abe_data_dir, 0o700)
            os.chmod(self.snapshots_dir, 0o700)
            os.chmod(self.tmp_dir, 0o700)
        except OSError:
            pass
