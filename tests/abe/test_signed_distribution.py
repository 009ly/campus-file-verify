"""FR-20：v2 发送者签名、可信联系人、严格模式与本地历史测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campus_file_verify.abe import envelope, kpabe, service
from campus_file_verify.abe.adaptation import RecipientKey, build_recipient_policy
from campus_file_verify.abe.authority import AbePublicContext
from campus_file_verify.abe.errors import (
    ABEDecryptError,
    ABEValidationError,
    UntrustedSignerError,
)
from campus_file_verify.abe.schema import AttributeSchema, SenderCondition
from campus_file_verify.abe.service import AbeService
from campus_file_verify.abe.store import AbeStore
from campus_file_verify.config import AppPaths
from campus_file_verify.crypto import generate_key_pair
from campus_file_verify.signing import RsaSigner

A_ATTRIBUTES = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": "密码学",
}
CONDITION_GRADUATE = {
    "学校": "JNU",
    "学院": "计算机学院",
    "培养阶段": "研究生",
    "专业": None,
}


class _StubAuthority:
    def __init__(self, context: AbePublicContext) -> None:
        self._context = context

    def load_public_context(self) -> AbePublicContext:
        return self._context


def _recipient_setup(rng_factory):
    schema = AttributeSchema.default()
    public_key, master_secret = kpabe.setup(rng=rng_factory(810))
    policy = build_recipient_policy(schema, A_ATTRIBUTES)
    secret_key = kpabe.keygen(
        public_key,
        master_secret,
        policy.policy,
        rng=rng_factory(811),
    )
    recipient = RecipientKey(
        key_id="recipient-a",
        recipient_id="A",
        params_id=kpabe.public_key_fingerprint(public_key),
        recipient_policy=policy,
        secret_key=secret_key,
    )
    return schema, public_key, recipient


def _signed_service(
    tmp_path: Path,
    *,
    schema: AttributeSchema,
    public_key,
    signer: RsaSigner,
    distribution: Path,
    trust_signer: bool,
):
    paths = AppPaths(tmp_path / "data", distribution_dir=distribution)
    store = AbeStore(paths.abe_db_path)
    store.initialize()
    if trust_signer:
        store.add_trusted_signer(
            key_id=signer.key_id,
            role="sender",
            label="测试发送者",
            public_key_pem=signer.public_key_pem,
        )
    context = AbePublicContext(
        params_id=kpabe.public_key_fingerprint(public_key),
        schema=schema,
        public_key=public_key,
        system=None,
        trust_state="legacy_unsigned",
    )
    svc = AbeService(
        paths,
        store,
        _StubAuthority(context),
        signer_provider=lambda: signer,
    )
    return paths, store, svc


def _source(tmp_path: Path, data: bytes = b"secret signed content\n") -> Path:
    source = tmp_path / "source.txt"
    source.write_bytes(data)
    return source


def test_signed_publish_trusted_decrypt_history_and_transfer_audit(
    tmp_path: Path, rng_factory
) -> None:
    schema, public_key, recipient = _recipient_setup(rng_factory)
    signer = RsaSigner.from_private_key(generate_key_pair())
    distribution = tmp_path / "dist"
    distribution.mkdir()
    _paths, store, svc = _signed_service(
        tmp_path,
        schema=schema,
        public_key=public_key,
        signer=signer,
        distribution=distribution,
        trust_signer=True,
    )
    source = _source(tmp_path)
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    produced = svc.publish(
        source,
        condition,
        distribution_dir=distribution,
        source_registration_id=7,
        public_display_name="公开名.txt",
    )
    assert produced.envelope_version == 2
    assert produced.signer_key_id == signer.key_id
    assert produced.source_registration_id == 7
    assert produced.audit_saved and produced.history_saved
    assert produced.file_name == "公开名.txt"
    assert produced.original_file_name == "source.txt"
    parsed_package = envelope.read_header(produced.package_path)
    assert parsed_package.header.version == 2
    assert parsed_package.header.file_name == "公开名.txt"
    assert b"source.txt" not in parsed_package.header_bytes
    listing = svc.list_packages(distribution_dir=distribution)
    assert listing.packages[0].file_name == "公开名.txt"

    output_dir = tmp_path / "outputs"
    output_dir.mkdir()
    output = output_dir / "received.txt"
    decrypted = svc.decrypt(produced.package_path, recipient, output)
    assert decrypted.envelope_version == 2
    assert decrypted.signature_status == "trusted"
    assert decrypted.signer_key_id == signer.key_id
    assert decrypted.file_name == "source.txt"
    assert decrypted.public_file_name == "公开名.txt"
    assert decrypted.audit_saved and decrypted.history_saved
    assert output.read_bytes() == source.read_bytes()

    history_saved, history_error = svc.record_received_registration(
        produced.package_id,
        42,
    )
    assert history_saved and history_error == ""
    rows = svc.list_distribution_history()
    assert {(row.direction, row.state) for row in rows} >= {
        ("send", "published"),
        ("receive", "decrypted"),
        ("receive", "registered"),
    }
    send_row = next(row for row in rows if row.direction == "send")
    assert send_row.registration_id == 7
    registered_row = next(
        row for row in rows if row.direction == "receive" and row.state == "registered"
    )
    assert registered_row.registration_id == 42

    second_dist = tmp_path / "dist2"
    second_dist.mkdir()
    imported = svc.import_package(produced.package_path, second_dist)
    assert imported.package.package_id == produced.package_id
    assert imported.audit_saved
    exported = svc.export_package(produced.package_path, tmp_path / "exported.cfvabe")
    assert exported.path.is_file()
    assert exported.audit_saved
    event_types = [event.event_type for event in store.list_audit_events(limit=100)]
    assert "publish" in event_types
    assert "decrypt" in event_types
    assert "package_import" in event_types
    assert "package_export" in event_types

    bad_package = tmp_path / "bad.cfvabe"
    bad_package.write_bytes(b"not a package")
    with pytest.raises(Exception):
        svc.import_package(bad_package, second_dist)
    with pytest.raises(Exception):
        svc.export_package(bad_package, tmp_path / "bad-export.cfvabe")
    failed_transfer_events = [
        event
        for event in store.list_audit_events(limit=200)
        if event.event_type in {"package_import", "package_export"}
        and event.result_category != "success"
    ]
    assert failed_transfer_events


def test_unknown_untrusted_strict_and_revoked_signer_handling(
    tmp_path: Path, rng_factory
) -> None:
    schema, public_key, recipient = _recipient_setup(rng_factory)
    signer = RsaSigner.from_private_key(generate_key_pair())
    distribution = tmp_path / "dist"
    distribution.mkdir()
    _paths, store, svc = _signed_service(
        tmp_path,
        schema=schema,
        public_key=public_key,
        signer=signer,
        distribution=distribution,
        trust_signer=False,
    )
    source = _source(tmp_path)
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    produced = svc.publish(source, condition, distribution_dir=distribution)
    outputs = tmp_path / "outputs"
    outputs.mkdir()

    first = outputs / "first.txt"
    with pytest.raises(UntrustedSignerError) as error:
        svc.decrypt(produced.package_path, recipient, first)
    assert error.value.signer_key_id == signer.key_id
    assert error.value.category == "signer_untrusted"
    assert not first.exists()

    store.set_setting("require_signed_packages", "1")
    with pytest.raises(ABEDecryptError) as strict_error:
        svc.decrypt(
            produced.package_path,
            recipient,
            first,
            allow_untrusted_signer=True,
        )
    assert strict_error.value.category == "signer_untrusted"
    assert not first.exists()

    store.set_setting("require_signed_packages", "0")
    allowed = svc.decrypt(
        produced.package_path,
        recipient,
        first,
        allow_untrusted_signer=True,
    )
    assert allowed.signature_status == "untrusted"
    assert first.is_file()

    store.add_trusted_signer(
        key_id=signer.key_id,
        role="sender",
        label="测试发送者",
        public_key_pem=signer.public_key_pem,
    )
    store.set_trusted_signer_status(signer.key_id, role="sender", status="revoked")
    second = outputs / "second.txt"
    with pytest.raises(ABEDecryptError) as revoked_error:
        svc.decrypt(produced.package_path, recipient, second)
    assert revoked_error.value.category == "signer_revoked"
    assert not second.exists()


def test_custom_public_display_name_is_only_supported_for_signed_v2(
    tmp_path: Path, rng_factory
) -> None:
    schema, public_key, _recipient = _recipient_setup(rng_factory)
    distribution = tmp_path / "dist"
    distribution.mkdir()
    source = _source(tmp_path)
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    with pytest.raises(ABEValidationError, match="v2"):
        service.publish_package(
            source,
            public_key,
            schema,
            condition,
            distribution,
            package_id=b"\x55" * 16,
            rng=rng_factory(830),
            public_display_name="公开名.txt",
        )
    assert not list(distribution.glob("*.cfvabe"))


def test_strict_mode_rejects_unsigned_v1_but_default_marks_it_unsigned(
    tmp_path: Path, rng_factory
) -> None:
    schema, public_key, recipient = _recipient_setup(rng_factory)
    distribution = tmp_path / "dist"
    distribution.mkdir()
    signer = RsaSigner.from_private_key(generate_key_pair())
    _paths, store, svc = _signed_service(
        tmp_path,
        schema=schema,
        public_key=public_key,
        signer=signer,
        distribution=distribution,
        trust_signer=True,
    )
    source = _source(tmp_path)
    condition = SenderCondition.from_mapping(schema, CONDITION_GRADUATE)
    produced = service.publish_package(
        source,
        public_key,
        schema,
        condition,
        distribution,
        package_id=b"\x44" * 16,
        rng=rng_factory(820),
    )
    assert envelope.read_header(produced.package_path).header.version == 1

    outputs = tmp_path / "outputs"
    outputs.mkdir()
    normal = svc.decrypt(produced.package_path, recipient, outputs / "normal.txt")
    assert normal.signature_status == "unsigned"
    assert normal.envelope_version == 1

    first = outputs / "strict.txt"
    store.set_setting("require_signed_packages", "1")
    with pytest.raises(ABEDecryptError) as strict_error:
        svc.decrypt(produced.package_path, recipient, first)
    assert strict_error.value.category == "unsigned_package"
    assert not first.exists()
