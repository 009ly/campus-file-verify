"""pytest 公共夹具。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campus_file_verify.bootstrap import Application, build_application
from campus_file_verify.config import AppPaths


@pytest.fixture
def application(tmp_path: Path) -> Application:
    """在每个测试独立的临时目录中初始化完整应用服务。"""
    return build_application(AppPaths(tmp_path / "data"))


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "定稿.txt"
    path.write_text("这是我确认的定稿内容。\n第二行内容。\n", encoding="utf-8")
    return path
