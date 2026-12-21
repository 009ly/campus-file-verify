"""签名密钥维护命令行：状态、导出公钥与显式轮换确认。"""

from __future__ import annotations

from pathlib import Path

from campus_file_verify import keytool
from campus_file_verify.crypto import load_public_key, public_key_fingerprint


def test_keytool_status_export_and_rotation_requires_confirmation(
    application,
    tmp_path: Path,
    capsys,
) -> None:
    data_dir = application.paths.data_dir
    assert keytool.main(["status", "--data-dir", str(data_dir)]) == 0
    output = capsys.readouterr().out
    assert "ready" in output
    assert application.active_key.key_id in output

    target = tmp_path / "sender-public.pem"
    assert (
        keytool.main(
            [
                "export-public",
                "--data-dir",
                str(data_dir),
                "--out",
                str(target),
            ]
        )
        == 0
    )
    exported = load_public_key(target.read_bytes())
    assert public_key_fingerprint(exported) == application.active_key.key_id

    old_key_id = application.active_key.key_id
    assert keytool.main(["rotate", "--data-dir", str(data_dir)]) == 2
    assert application.database.get_active_key().key_id == old_key_id

    assert (
        keytool.main(["rotate", "--data-dir", str(data_dir), "--confirm"]) == 0
    )
    new_active = application.database.get_active_key()
    assert new_active is not None
    assert new_active.key_id != old_key_id
