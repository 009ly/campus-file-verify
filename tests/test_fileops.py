"""原子文件写入、无覆盖提交与失败清理测试。"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from campus_file_verify import fileops


def _temporary_files(directory):
    return [path for path in directory.iterdir() if path.name.endswith(".tmp")]


def test_atomic_output_refuses_existing_target_and_preserves_bytes(tmp_path) -> None:
    target = tmp_path / "record.json"
    original = b'{"version":1}\n'
    target.write_bytes(original)

    with pytest.raises(FileExistsError):
        with fileops.atomic_output(target):
            raise AssertionError("不应进入写入体")

    assert target.read_bytes() == original
    assert not _temporary_files(tmp_path)


def test_atomic_output_failure_removes_partial_temporary_file(tmp_path) -> None:
    target = tmp_path / "record.json"
    with pytest.raises(RuntimeError, match="模拟写入失败"):
        with fileops.atomic_output(target) as handle:
            handle.write(b"partial-data")
            raise RuntimeError("模拟写入失败")

    assert not target.exists()
    assert not _temporary_files(tmp_path)


def test_atomic_output_commit_failure_keeps_old_target_and_cleans_temp(
    tmp_path, monkeypatch
) -> None:
    target = tmp_path / "record.json"
    target.write_bytes(b"old")
    monkeypatch.setattr(
        fileops,
        "_commit_temporary",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError("no commit")),
    )
    with pytest.raises(PermissionError):
        with fileops.atomic_output(target, overwrite=True) as handle:
            handle.write(b"new")

    assert target.read_bytes() == b"old"
    assert not _temporary_files(tmp_path)


def test_atomic_copy_file_default_no_clobber(tmp_path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"payload")
    target = tmp_path / "copy.bin"
    fileops.atomic_copy_file(source, target)
    assert target.read_bytes() == b"payload"

    with pytest.raises(FileExistsError):
        fileops.atomic_copy_file(source, target)
    assert target.read_bytes() == b"payload"
    assert not _temporary_files(tmp_path)


def test_atomic_write_bytes_explicit_overwrite(tmp_path) -> None:
    target = tmp_path / "target.bin"
    fileops.atomic_write_bytes(target, b"one")
    fileops.atomic_write_bytes(target, b"two", overwrite=True)
    assert target.read_bytes() == b"two"
    assert not _temporary_files(tmp_path)


def test_atomic_no_clobber_with_two_processes(tmp_path) -> None:
    project_root = Path(__file__).resolve().parents[1]
    target = tmp_path / "race.bin"
    code = (
        "import sys\n"
        "from campus_file_verify.fileops import atomic_write_bytes\n"
        "try:\n"
        "    atomic_write_bytes(sys.argv[1], sys.argv[2].encode('ascii'), overwrite=False)\n"
        "except FileExistsError:\n"
        "    raise SystemExit(3)\n"
    )
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(project_root) + os.pathsep + environment.get(
        "PYTHONPATH", ""
    )

    def launch(payload: str) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, "-c", code, str(target), payload],
            cwd=project_root,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    first = launch("A" * 4096)
    second = launch("B" * 4096)
    first.communicate(timeout=30)
    second.communicate(timeout=30)
    assert sorted((first.returncode, second.returncode)) == [0, 3]
    assert target.read_bytes() in (b"A" * 4096, b"B" * 4096)


def test_file_lock_is_exclusive_across_processes(tmp_path) -> None:
    project_root = Path(__file__).resolve().parents[1]
    lock_path = tmp_path / "abe.lock"
    ready = tmp_path / "ready.flag"
    code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from campus_file_verify.fileops import file_lock\n"
        "with file_lock(sys.argv[1], timeout=2):\n"
        "    Path(sys.argv[2]).write_text('ready', encoding='ascii')\n"
        "    time.sleep(2)\n"
    )
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(project_root) + os.pathsep + environment.get(
        "PYTHONPATH", ""
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", code, str(lock_path), str(ready)],
        cwd=project_root,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 15
        while not ready.exists() and holder.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if not ready.exists():
            _out, err = holder.communicate(timeout=5)
            pytest.fail(f"持锁子进程未就绪：{err}")
        with pytest.raises(TimeoutError):
            with fileops.file_lock(lock_path, timeout=0.1):
                pass
    finally:
        holder.communicate(timeout=30)
    assert holder.returncode == 0
    with fileops.file_lock(lock_path, timeout=2):
        pass
