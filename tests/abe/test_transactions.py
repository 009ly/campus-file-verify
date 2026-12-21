"""公开参数成组提交的失败回滚与崩溃恢复测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from campus_file_verify.abe import transactions


def test_second_file_write_failure_rolls_back_first_file(
    tmp_path, monkeypatch
) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "pk.json").write_bytes(b"old-pk")
    (data_dir / "schema.json").write_bytes(b"old-schema")
    original_write = transactions.atomic_write_bytes

    def fail_second(path, payload, **kwargs):
        target = Path(path)
        if target.parent == data_dir and target.name == "schema.json":
            raise PermissionError("模拟第二次写入失败")
        return original_write(path, payload, **kwargs)

    monkeypatch.setattr(transactions, "atomic_write_bytes", fail_second)
    with pytest.raises(PermissionError):
        transactions.commit_public_parameter_group(
            data_dir,
            writes={
                "pk.json": b"new-pk",
                "schema.json": b"new-schema",
            },
            overwrite=True,
        )
    assert (data_dir / "pk.json").read_bytes() == b"old-pk"
    assert (data_dir / "schema.json").read_bytes() == b"old-schema"
    assert not list(data_dir.glob(".public-params-txn-*"))


def test_pending_prepared_transaction_is_recovered_on_startup(tmp_path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "pk.json").write_bytes(b"new-pk")
    (data_dir / "schema.json").write_bytes(b"new-schema")
    txn_dir = data_dir / ".public-params-txn-crash"
    (txn_dir / "old").mkdir(parents=True)
    (txn_dir / "new").mkdir()
    (txn_dir / "old" / "pk.json").write_bytes(b"old-pk")
    (txn_dir / "old" / "schema.json").write_bytes(b"old-schema")
    (txn_dir / "new" / "pk.json").write_bytes(b"new-pk")
    (txn_dir / "new" / "schema.json").write_bytes(b"new-schema")
    (txn_dir / "journal.json").write_text(
        json.dumps(
            {
                "version": 1,
                "state": "prepared",
                "writes": ["pk.json", "schema.json"],
                "removes": [],
                "had_old": {"pk.json": True, "schema.json": True},
            }
        ),
        encoding="utf-8",
    )

    recovered = transactions.recover_pending_public_parameter_transactions(data_dir)
    assert recovered == 1
    assert (data_dir / "pk.json").read_bytes() == b"old-pk"
    assert (data_dir / "schema.json").read_bytes() == b"old-schema"
    assert not txn_dir.exists()
