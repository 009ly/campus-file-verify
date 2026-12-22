"""CLI UTF-8 输出回归：模拟英文 Windows/CP1252 与重定向输出。"""

from __future__ import annotations

import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from campus_file_verify.cli_io import configure_utf8_stdio

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(module: str, *args: str) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    # 模拟未启用 UTF-8 mode 的英文 Windows（ANSI 代码页 CP1252）。
    env["PYTHONIOENCODING"] = "cp1252"
    env["PYTHONUTF8"] = "0"
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
    )


def test_configure_utf8_stdio_reconfigures_cp1252_streams(monkeypatch) -> None:
    stdout_buffer = io.BytesIO()
    stderr_buffer = io.BytesIO()
    stdout = io.TextIOWrapper(stdout_buffer, encoding="cp1252", errors="strict")
    stderr = io.TextIOWrapper(stderr_buffer, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    configure_utf8_stdio()
    assert sys.stdout.encoding is not None
    assert sys.stdout.encoding.lower() == "utf-8"
    assert sys.stderr.encoding is not None
    assert sys.stderr.encoding.lower() == "utf-8"
    print("中文标准输出")
    print("中文标准错误", file=sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    assert stdout_buffer.getvalue().decode("utf-8").strip() == "中文标准输出"
    assert stderr_buffer.getvalue().decode("utf-8").strip() == "中文标准错误"


def test_configure_utf8_stdio_handles_windowed_and_buffer_only_streams(
    monkeypatch,
) -> None:
    class _BufferOnly:
        def __init__(self) -> None:
            self.buffer = io.BytesIO()

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    configure_utf8_stdio()
    assert sys.stdout is None
    assert sys.stderr is None

    stream = _BufferOnly()
    monkeypatch.setattr(sys, "stdout", stream)
    configure_utf8_stdio()
    assert isinstance(sys.stdout, io.TextIOWrapper)
    print("冻结环境回退输出")
    sys.stdout.flush()
    assert "冻结环境回退输出" in stream.buffer.getvalue().decode("utf-8")


@pytest.mark.parametrize(
    "module",
    [
        "campus_file_verify",
        "campus_file_verify.abe.cli",
        "campus_file_verify.keytool",
        "campus_file_verify.credential_cli",
    ],
)
def test_cli_help_is_utf8_under_cp1252_redirected_output(module: str) -> None:
    result = _run_cli(module, "--help")
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    stdout = result.stdout.decode("utf-8")
    stderr = result.stderr.decode("utf-8")
    assert stdout.strip()
    assert any(ord(character) > 127 for character in stdout)
    assert stderr == ""


def test_credential_cli_stdout_and_stderr_are_utf8_under_cp1252(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    public_key = tmp_path / "signer.pub.pem"
    exported = _run_cli(
        "campus_file_verify.credential_cli",
        "export-public-key",
        "--data-dir",
        str(data_dir),
        "--out",
        str(public_key),
    )
    assert exported.returncode == 0, exported.stderr.decode("utf-8", errors="replace")
    output = exported.stdout.decode("utf-8")
    assert "签名公钥已导出" in output
    assert "当前公钥标识" in output
    assert public_key.is_file()

    target = tmp_path / "report.txt"
    target.write_bytes(b"cli encoding regression\n")
    failed = _run_cli(
        "campus_file_verify.credential_cli",
        "verify",
        "--credential",
        str(tmp_path / "missing.cfvverify"),
        "--file",
        str(target),
        "--trusted-public-key",
        str(public_key),
    )
    assert failed.returncode == 2
    error_output = failed.stderr.decode("utf-8")
    assert "验证失败" in error_output
