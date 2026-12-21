"""运行配置与打包后默认数据目录测试。"""

from __future__ import annotations

import sys
from pathlib import Path

from campus_file_verify.config import AppPaths, PROJECT_ROOT


def _clear_env(monkeypatch) -> None:
    for name in (
        "CAMPUS_FILE_VERIFY_DATA_DIR",
        "CAMPUS_FILE_VERIFY_ABE_DATA_DIR",
        "CAMPUS_FILE_VERIFY_DIST_DIR",
    ):
        monkeypatch.delenv(name, raising=False)


def test_default_data_dir_for_source_checkout(monkeypatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert AppPaths.default().data_dir == (PROJECT_ROOT / "data").resolve()


def test_default_data_dir_for_frozen_executable(tmp_path: Path, monkeypatch) -> None:
    _clear_env(monkeypatch)
    executable = tmp_path / "CampusFileVerify.exe"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(executable))
    paths = AppPaths.default()
    assert paths.data_dir == (tmp_path / "data").resolve()
    assert paths.abe_data_dir == (tmp_path / "data" / "abe").resolve()
    assert paths.distribution_dir == (tmp_path / "data" / "distribution").resolve()


def test_environment_data_dir_takes_precedence(tmp_path: Path, monkeypatch) -> None:
    _clear_env(monkeypatch)
    configured = tmp_path / "custom-data"
    monkeypatch.setenv("CAMPUS_FILE_VERIFY_DATA_DIR", str(configured))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "unused.exe"))
    assert AppPaths.default().data_dir == configured.resolve()
