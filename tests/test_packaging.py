"""交付/复现相关回归：requirements 文件必须可被 pip 在中文 Windows 上读取。"""

from __future__ import annotations

from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name", ["requirements.txt", "requirements.lock"])
def test_requirements_files_declare_utf8_for_pip(name: str) -> None:
    raw = (PROJECT_ROOT / name).read_bytes()
    first_lines = raw.splitlines()[:2]
    assert any(b"coding: utf-8" in line.lower() for line in first_lines), name
    raw.decode("utf-8")
