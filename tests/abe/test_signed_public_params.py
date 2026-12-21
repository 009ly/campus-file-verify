"""AA 独立签名身份与已签名公开参数清单测试。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from campus_file_verify.abe import public_params
from campus_file_verify.abe.authority import AbeAuthority
from campus_file_verify.abe.errors import ABEAuthorityError
from campus_file_verify.abe.schema import AttributeSchema
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths


def _authority(paths: AppPaths):
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    return store, AbeAuthority(paths, store)


def _export_legacy_parameters(authority: AbeAuthority, directory: Path):
    directory.mkdir()
    pk = directory / "pk.json"
    schema = directory / "schema.json"
    authority.export_public_key(pk)
    authority.export_schema(schema)
    return pk, schema


def test_aa_signed_public_parameters_require_trusted_aa_key(
    tmp_path: Path, rng_factory
) -> None:
    aa_paths = AppPaths(tmp_path / "aa")
    _aa_store, aa = _authority(aa_paths)
    aa.initialize("管理员口令", rng=rng_factory(700))
    assert aa_paths.abe_aa_signing_private_key_path.is_file()
    assert aa_paths.abe_aa_signing_vault_path.is_file()

    aa_public = tmp_path / "aa-signing.pub.pem"
    aa.export_aa_signing_public_key(aa_public)
    manifest_path = tmp_path / "public-parameters.json"
    exported = aa.export_signed_public_parameters(manifest_path)
    assert exported.signer_key_id
    assert exported.signer_key_id != aa.system_record().params_id
    assert exported.manifest_sha256 == hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    verified = public_params.manifest_from_bytes(
        manifest_path.read_bytes(),
        trusted_public_key_pem=aa_public.read_text(encoding="ascii"),
    )
    assert verified.signer_key_id == exported.signer_key_id
    assert verified.system_id == exported.system_id
    assert verified.params_id == aa.system_record().params_id
    assert verified.schema == AttributeSchema.default()

    sender_store, sender = _authority(AppPaths(tmp_path / "sender"))
    with pytest.raises(ABEAuthorityError, match="不是已信任"):
        sender.import_signed_public_parameters(manifest_path)
    assert not sender.public_parameter_files_present()

    trusted = sender.import_trusted_aa_public_key(aa_public, label="测试 AA")
    assert trusted.role == "aa"
    assert trusted.key_id == exported.signer_key_id
    context = sender.import_signed_public_parameters(manifest_path)
    assert context.trust_state == "aa_signed"
    assert context.signer_key_id == exported.signer_key_id
    assert context.system_id == exported.system_id
    assert context.audit_saved
    assert sender.public_parameter_files_present()
    assert sender.load_public_context().trust_state == "aa_signed"

    # 已有公开参数时，更新必须显式 overwrite。
    with pytest.raises(ABEAuthorityError):
        sender.import_signed_public_parameters(manifest_path)
    updated = sender.import_signed_public_parameters(manifest_path, overwrite=True)
    assert updated.trust_state == "aa_signed"
    assert sender_store.get_setting("distribution_dir") is None


def test_tampered_signed_public_parameters_are_rejected(tmp_path: Path, rng_factory) -> None:
    aa_paths = AppPaths(tmp_path / "aa")
    _aa_store, aa = _authority(aa_paths)
    aa.initialize("管理员口令", rng=rng_factory(701))
    aa_public = tmp_path / "aa-signing.pub.pem"
    aa.export_aa_signing_public_key(aa_public)
    manifest_path = tmp_path / "public-parameters.json"
    aa.export_signed_public_parameters(manifest_path)

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["system_id"] = "00" * 16
    tampered_path = tmp_path / "tampered-public-parameters.json"
    tampered_path.write_text(
        json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )

    sender_store, sender = _authority(AppPaths(tmp_path / "sender"))
    sender.import_trusted_aa_public_key(aa_public)
    with pytest.raises(ABEAuthorityError, match="签名"):
        sender.import_signed_public_parameters(tampered_path)
    assert not sender.public_parameter_files_present()
    # 未签名的旧版导入仍可作为明确标注的 legacy 模式工作。
    pk, schema = _export_legacy_parameters(aa, tmp_path / "legacy-export")
    legacy = _authority(AppPaths(tmp_path / "legacy-sender"))
    legacy_context = legacy[1].import_public_parameters(pk, schema)
    assert legacy_context.trust_state == "legacy_unsigned"
    assert legacy[1].load_public_context().trust_state == "legacy_unsigned"


def test_signed_import_rejected_on_existing_aa_system(tmp_path: Path, rng_factory) -> None:
    aa_paths = AppPaths(tmp_path / "aa")
    _aa_store, aa = _authority(aa_paths)
    aa.initialize("管理员口令", rng=rng_factory(702))
    aa_public = tmp_path / "aa-signing.pub.pem"
    aa.export_aa_signing_public_key(aa_public)
    manifest_path = tmp_path / "public-parameters.json"
    aa.export_signed_public_parameters(manifest_path)
    with pytest.raises(ABEAuthorityError, match="已有属性权威系统"):
        aa.import_signed_public_parameters(manifest_path)
