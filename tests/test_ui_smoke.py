"""Tkinter 界面的轻量冒烟测试（无图形环境时自动跳过）。"""

from __future__ import annotations

import gc
import threading
import time
import tkinter as tk
from pathlib import Path
from types import SimpleNamespace

import pytest

from campus_file_verify.bootstrap import Application, build_application
from campus_file_verify.config import AppPaths
from campus_file_verify.abe.errors import UntrustedSignerError
from campus_file_verify.abe.service import DistributionListing, PackageInfo
from campus_file_verify.crypto import load_public_key, public_key_fingerprint
from campus_file_verify.ui import abe_window as abe_window_module
from campus_file_verify.ui import main_window as main_window_module
from campus_file_verify.ui import theme
from campus_file_verify.ui import workbench_window as workbench_window_module
from campus_file_verify.ui.abe_window import AbeWindow
from campus_file_verify.ui.dialogs import HistoryDialog, RegistrationDetailDialog
from campus_file_verify.ui.main_window import MainWindow


@pytest.fixture(scope="module")
def tk_session():
    """整个测试模块只创建一个 Tk 根，避免反复初始化 Tcl 解释器。

    应用本身只创建一个根窗口；部分 Windows Tcl/Tk 安装在同进程内销毁后
    再次初始化时会报告主题文件缺失，因此在测试中复用同一个根窗口。
    """
    try:
        root = tk.Tk()
    except tk.TclError as exc:  # 无显示器/未安装 Tk 的 CI 环境
        pytest.skip(f"Tk 不可用：{exc}")
    root.withdraw()
    try:
        yield root
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


@pytest.fixture
def tk_root(tk_session: tk.Tk):
    yield tk_session
    for child in list(tk_session.winfo_children()):
        child.destroy()
    tk_session.update_idletasks()
    # 在界面线程释放已关闭窗口的 Tk 对象，避免下一项的工作线程触发回收。
    gc.collect()


def test_main_window_lists_records_and_displays_results(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
) -> None:
    record = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    tk_root.update_idletasks()

    assert window.tree.get_children() == (str(record.id),)
    window.tree.selection_set(str(record.id))
    window._on_tree_select()
    assert "已选择登记编号" in window.selection_var.get()

    outcome = application.verification_service.verify(record.id)
    window._display_outcome(outcome)
    tk_root.update_idletasks()

    assert window.content_var.get() == "一致"
    assert window.signature_var.get() == "通过"
    assert "签名验证通过" in window.message_var.get()
    assert window.meta_var.get().startswith("核对时间：")


def test_sidebar_search_filters_only_the_displayed_records(
    application: Application, sample_file, tk_root: tk.Tk
) -> None:
    record = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    assert window.shell._items["verify"].instate(["selected"])
    window.search_var.set("no-such-file-9cfd7a")
    assert not window.tree.get_children()
    assert window.verify_button.instate(["disabled"])
    assert str(record.id) in window._registrations
    window.search_var.set(record.file_name.upper())
    assert window.tree.get_children() == (str(record.id),)
    window._load_registrations(select_id=record.id)
    assert window.search_var.get() == ""
    assert window.tree.selection() == (str(record.id),)


def test_sidebar_responsive_modes_and_fixed_toolbar(
    application: Application, tk_root: tk.Tk
) -> None:
    window = MainWindow(tk_root, application)
    shell = window.shell
    for logical_width, mode in ((1280, "expanded"), (900, "compact"), (700, "drawer")):
        shell._layout(theme.dp(tk_root, logical_width))
        assert shell._mode == mode
        assert shell.toolbar.winfo_manager() == "grid"
        assert shell.content.winfo_manager() == "grid"
        if mode == "drawer":
            assert not shell.rail.winfo_manager()
        else:
            assert shell.rail.winfo_manager() == "grid"
            expected = theme.RAIL_WIDTH if mode == "expanded" else theme.RAIL_COLLAPSED_WIDTH
            assert int(shell.rail.cget("width")) == theme.dp(tk_root, expected)


def test_abe_sidebar_switches_existing_notebook_pages(
    application: Application, tk_root: tk.Tk
) -> None:
    window = AbeWindow(tk_root, application.abe)
    for index in range(6):
        window.shell._items[str(index)].invoke()
        window._sync_navigation()
        assert window.notebook.index(window.notebook.select()) == index
        assert window.shell._items[str(index)].instate(["selected"])
        assert window.notebook.tab(index, "text") in window.shell.breadcrumb_var.get()


def test_history_and_detail_dialogs_open(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
) -> None:
    record = application.registration_service.register_file(sample_file)
    application.verification_service.verify(record.id)
    MainWindow(tk_root, application)

    HistoryDialog(tk_root, application.database, record)
    RegistrationDetailDialog(tk_root, application.database, record)
    tk_root.update_idletasks()

    toplevels = [
        child for child in tk_root.winfo_children() if isinstance(child, tk.Toplevel)
    ]
    assert len(toplevels) == 2
    for toplevel in toplevels:
        toplevel.destroy()


def test_main_window_opens_abe_window_with_six_tabs(
    application: Application,
    tk_root: tk.Tk,
) -> None:
    window = MainWindow(tk_root, application)
    window._open_abe()
    tk_root.update_idletasks()

    assert window._abe_window is not None
    abe_top = window._abe_window.top
    assert abe_top.winfo_exists()
    tabs = window._abe_window.notebook.tabs()
    assert len(tabs) == 6
    labels = [window._abe_window.notebook.tab(tab, "text") for tab in tabs]
    assert labels == [
        "属性权威",
        "加密发布",
        "领取解密",
        "可信公钥",
        "分发历史",
        "设置/帮助",
    ]
    window._abe_window._on_close()
    tk_root.update()
    assert window._abe_window is None
    assert window.root.winfo_exists()


def test_abe_initialized_window_builds_controls_and_public_list_columns(
    application: Application,
    tk_root: tk.Tk,
) -> None:
    theme.setup_styles(tk_root)
    application.abe.authority.initialize("管理员口令")
    window = AbeWindow(tk_root, application.abe)
    tk_root.update_idletasks()

    assert window._system_exists is True
    assert window._public_context is not None
    assert window.system_state_var.get() == "已初始化"
    assert len(window._sender_condition_vars) == 4
    assert len(window._recipient_attribute_vars) == 4
    assert window.init_button.instate(["disabled"])
    assert not window.sender_publish_button.instate(["disabled"])

    # 620px 最小窗口下，可信公钥导入说明必须位于按钮下方且不超过内容宽度；
    # 三处长说明也必须保持响应式折行，避免较低 DPI 时被滚动区域裁切。
    import_note = window.trust_import_note
    assert int(import_note.grid_info()["row"]) == 1
    minimum_width = window.top.minsize()[0]
    available_width = (
        minimum_width
        - theme.dp(tk_root, theme.PAGE_PADDING * 2)
        - theme.dp(tk_root, 16)
    )
    assert import_note.master.winfo_reqwidth() <= available_width
    for label in (
        window.trust_info_label,
        window.trust_fingerprint_label,
        window.trust_signed_flow_label,
    ):
        assert label.bind("<Configure>")
    window._layout_signed_buttons(theme.dp(tk_root, 400))
    assert int(window.import_signed_params_button.grid_info()["row"]) == 1
    window._layout_signed_buttons(theme.dp(tk_root, 1200))
    assert int(window.import_signed_params_button.grid_info()["row"]) == 0

    package = PackageInfo(
        path=Path("demo.cfvabe"),
        package_id="12" * 16,
        file_name="定稿.txt",
        required_attribute_names=("学院",),
        schema_version=1,
        params_id="64" * 32,
    )
    window._display_packages(
        DistributionListing(packages=(package,), skipped_count=0)
    )
    assert window.package_tree["columns"] == (
        "package_id",
        "file_name",
        "auth",
        "required_names",
    )
    values = window.package_tree.item("0", "values")
    assert values == ("12" * 16, "定稿.txt", "v1 未签名旧版", "学院")
    assert "JNU" not in "".join(str(value) for value in values)
    assert window.recipient_decrypt_button.instate(["disabled"])
    window.top.destroy()


def test_abe_window_public_only_sender_mode(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
) -> None:
    application.abe.authority.initialize("管理员口令")
    share = tmp_path / "share"
    share.mkdir()
    pk_file = share / "pk.json"
    schema_file = share / "schema.json"
    application.abe.authority.export_public_key(pk_file)
    application.abe.authority.export_schema(schema_file)

    sender_paths = AppPaths(
        tmp_path / "sender-data",
        distribution_dir=tmp_path / "dist",
    )
    sender_paths.distribution_dir.mkdir(parents=True)
    sender_app = build_application(sender_paths)
    sender_app.abe.authority.import_public_parameters(pk_file, schema_file)

    window = AbeWindow(tk_root, sender_app.abe)
    tk_root.update_idletasks()
    assert window._system_exists is False
    assert window._public_context is not None
    assert window.system_state_var.get() == "仅公开参数（旧版未认证）"
    assert window.init_button.instate(["disabled"])
    assert window.import_public_button.instate(["!disabled"])
    assert window.issue_button.instate(["disabled"])
    assert window.sender_publish_button.instate(["!disabled"])
    assert window._recipient_attribute_vars == []
    assert len(window._sender_condition_vars) == 4
    assert not sender_paths.abe_msk_path.exists()
    window.top.destroy()


def test_abe_window_imports_public_parameters_for_sender_mode(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    application.abe.authority.initialize("管理员口令")
    share = tmp_path / "share"
    share.mkdir()
    pk_file = share / "pk.json"
    schema_file = share / "schema.json"
    application.abe.authority.export_public_key(pk_file)
    application.abe.authority.export_schema(schema_file)

    sender_paths = AppPaths(
        tmp_path / "sender-data",
        distribution_dir=tmp_path / "dist",
    )
    sender_paths.distribution_dir.mkdir(parents=True)
    sender_app = build_application(sender_paths)
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: None,
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: None,
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showerror",
        lambda title, message, **kwargs: errors.append((title, message)),
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "askyesno",
        lambda *args, **kwargs: True,
    )
    answers = iter([str(pk_file), str(schema_file)])
    monkeypatch.setattr(
        abe_window_module.filedialog,
        "askopenfilename",
        lambda **kwargs: next(answers),
    )

    window = AbeWindow(tk_root, sender_app.abe)
    assert window._public_context is None
    window._import_public_parameters()
    _wait_abe_idle(tk_root, window)
    assert window._public_context is not None
    assert window._system_exists is False
    assert window.system_state_var.get() == "仅公开参数（旧版未认证）"
    assert window.init_button.instate(["disabled"])
    assert window.import_public_button.instate(["!disabled"])
    assert window.sender_publish_button.instate(["!disabled"])
    assert not sender_paths.abe_msk_path.exists()
    assert not errors, errors
    window.top.destroy()


def test_abe_window_untrusted_signer_prompts_and_retries_as_untrusted(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "untrusted.txt"
    signer_id = "67" * 32
    calls: list[bool] = []
    window = AbeWindow(tk_root, application.abe)
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "askyesno",
        lambda *args, **kwargs: True,
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: None,
    )

    def fake_decrypt(
        package_path,
        recipient_key,
        output_path,
        *,
        progress=None,
        allow_untrusted_signer=False,
    ):
        calls.append(allow_untrusted_signer)
        if not allow_untrusted_signer:
            raise UntrustedSignerError(signer_id, "-----BEGIN PUBLIC KEY-----\n")
        return SimpleNamespace(
            output_path=output_path,
            file_name="source.txt",
            original_size=3,
            sha256="00" * 32,
            package_id="11" * 16,
            schema_version=1,
            params_id="22" * 32,
            envelope_version=2,
            public_file_name="source.txt",
            signature_status="untrusted",
            signer_key_id=signer_id,
            signer_public_key_pem="-----BEGIN PUBLIC KEY-----\n",
            audit_saved=True,
            audit_error="",
            history_saved=True,
            history_error="",
        )

    monkeypatch.setattr(window.service, "decrypt", fake_decrypt)
    window._start_decrypt(
        Path("package.cfvabe"),
        object(),
        output,
        allow_untrusted_signer=False,
    )
    _wait_abe_idle(tk_root, window)
    assert calls == [False, True]
    assert window._last_decrypted_result is not None
    assert window._last_decrypted_result.signature_status == "untrusted"
    assert "未曾信任" in window.received_result_var.get()
    window.top.destroy()


def test_abe_window_imports_signed_public_parameters_after_trusting_aa(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    application.abe.authority.initialize("管理员口令")
    aa_public = tmp_path / "aa-signing.pub.pem"
    manifest = tmp_path / "public-parameters.json"
    application.abe.authority.export_aa_signing_public_key(aa_public)
    exported = application.abe.authority.export_signed_public_parameters(manifest)

    sender_paths = AppPaths(
        tmp_path / "sender-data",
        distribution_dir=tmp_path / "dist",
    )
    sender_paths.distribution_dir.mkdir(parents=True)
    sender_app = build_application(sender_paths)
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: None,
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: None,
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showerror",
        lambda title, message, **kwargs: errors.append((title, message)),
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "askyesno",
        lambda *args, **kwargs: True,
    )
    answers = iter([str(aa_public), str(manifest)])
    monkeypatch.setattr(
        abe_window_module.filedialog,
        "askopenfilename",
        lambda **kwargs: next(answers),
    )

    window = AbeWindow(tk_root, sender_app.abe)
    assert window._public_context is None
    window._import_trusted_key("aa")
    _wait_abe_idle(tk_root, window)
    window._import_signed_public_parameters()
    _wait_abe_idle(tk_root, window)
    assert window._public_context is not None
    assert window._public_context.trust_state == "aa_signed"
    assert window._public_context.signer_key_id == exported.signer_key_id
    assert window.system_state_var.get() == "仅公开参数（已签名验证）"
    trust_rows = [
        window.trust_tree.item(iid, "values")
        for iid in window.trust_tree.get_children()
    ]
    assert any(
        row[0] == "AA" and row[2] == exported.signer_key_id and row[3] == "可信"
        for row in trust_rows
    )
    assert not errors, errors
    window.top.destroy()


def test_abe_window_failure_resets_busy_and_controls(
    application: Application,
    tk_root: tk.Tk,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showerror",
        lambda title, message, **kwargs: errors.append((title, message)),
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: None,
    )
    window = AbeWindow(tk_root, application.abe)
    assert window._busy is False
    assert window.init_button.instate(["!disabled"])

    def failing_task(_progress):
        raise abe_window_module.AppError("模拟失败")

    called: list[object] = []
    window._run_operation("失败测试", failing_task, called.append)
    _wait_abe_idle(tk_root, window)
    assert not called
    assert window._busy is False
    assert window.status_var.get() == "操作失败"
    assert window.progress_bar.cget("value") == 0
    assert window.init_button.instate(["!disabled"])
    assert window.recipient_refresh_button.instate(["!disabled"])
    assert any("模拟失败" in message for _title, message in errors)
    window.top.destroy()


def _wait_abe_idle(root: tk.Tk, window: AbeWindow, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while window._busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.01)
    assert not window._busy, f"ABE 后台操作超时：{window.status_var.get()}"
    root.update()


def _wait_main_idle(root: tk.Tk, window: MainWindow, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while window._busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.01)
    assert not window._busy, f"主窗口后台操作超时：{window.status_var.get()}"
    root.update()


def test_abe_window_full_background_workflow(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """直接通过窗口控件完成初始化→签发→发布→列表→领取，验证线程与回调接线。"""
    distribution = application.paths.distribution_dir
    distribution.mkdir(parents=True, exist_ok=True)
    source = tmp_path / "定稿.txt"
    source.write_bytes("界面完整流程内容\n".encode("utf-8"))
    key_file = tmp_path / "A.cfvakey"
    output = tmp_path / "received.txt"
    exported_package = tmp_path / "exported.cfvabe"
    second_distribution = tmp_path / "dist-imported"
    second_distribution.mkdir()
    recipient_public_key = tmp_path / "recipient.pub.pem"
    application.key_manager.export_active_public_key(recipient_public_key)
    receipt_file = tmp_path / "A.cfvreceipt"

    errors: list[tuple[str, str]] = []
    infos: list[tuple[str, str]] = []

    def fake_showinfo(title: str, message: str, **kwargs) -> None:
        infos.append((title, message))

    def fake_showerror(title: str, message: str, **kwargs) -> None:
        errors.append((title, message))

    monkeypatch.setattr(abe_window_module.messagebox, "showinfo", fake_showinfo)
    monkeypatch.setattr(abe_window_module.messagebox, "showerror", fake_showerror)
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: infos.append((title, message)),
    )
    monkeypatch.setattr(
        abe_window_module.messagebox,
        "askyesno",
        lambda *args, **kwargs: True,
    )
    def fake_ask_save(**kwargs) -> str:
        title = str(kwargs.get("title", ""))
        if "密钥" in title:
            return str(key_file)
        if "导出所选密文包" in title:
            return str(exported_package)
        if "数字签收回执" in title:
            return str(receipt_file)
        return str(output)

    def fake_ask_open(**kwargs) -> str:
        title = str(kwargs.get("title", ""))
        if "接收者签收公钥" in title:
            return str(recipient_public_key)
        if "签收回执" in title:
            return str(receipt_file)
        raise AssertionError(f"unexpected askopenfilename title: {title}")

    monkeypatch.setattr(
        abe_window_module.filedialog,
        "asksaveasfilename",
        fake_ask_save,
    )
    monkeypatch.setattr(
        abe_window_module.filedialog,
        "askdirectory",
        lambda **kwargs: str(second_distribution),
    )
    monkeypatch.setattr(
        abe_window_module.filedialog,
        "askopenfilenames",
        lambda **kwargs: (str(exported_package),),
    )
    monkeypatch.setattr(
        abe_window_module.filedialog,
        "askopenfilename",
        fake_ask_open,
    )

    created_registrations: list[object] = []
    window = AbeWindow(
        tk_root,
        application.abe,
        register_receipt=application.registration_service.register_file,
        on_registration_created=created_registrations.append,
    )
    window.admin_password_var.set("界面管理员口令")
    window._initialize_system()
    _wait_abe_idle(tk_root, window)
    assert window._system_exists
    assert window._public_context is not None

    expected = {
        "学校": "JNU",
        "学院": "计算机学院",
        "培养阶段": "研究生",
        "专业": "密码学",
    }
    window.recipient_id_var.set("A")
    window.export_password_var.set("A-界面口令")
    for name, var in window._recipient_attribute_vars:
        var.set(expected[name])
    window._issue_recipient_key()
    _wait_abe_idle(tk_root, window)
    assert key_file.is_file()
    assert window._recipient_key is None
    assert len(window.issued_tree.get_children()) == 1

    window._sender_file_path = source
    window.sender_file_var.set(str(source))
    for name, var in window._sender_condition_vars:
        var.set(expected[name])
    window._publish()
    _wait_abe_idle(tk_root, window)
    packages = list(distribution.glob("*.cfvabe"))
    assert len(packages) == 1

    window._recipient_key_file_path = key_file
    window.recipient_key_file_var.set(str(key_file))
    window.recipient_key_password_var.set("A-界面口令")
    window._import_recipient_key()
    _wait_abe_idle(tk_root, window)
    assert window._recipient_key is not None

    window._refresh_packages()
    _wait_abe_idle(tk_root, window)
    items = window.package_tree.get_children()
    assert len(items) == 1
    values = window.package_tree.item(items[0], "values")
    assert values[1] == "定稿.txt"
    assert "JNU" not in " ".join(str(value) for value in values)

    window.package_tree.selection_set(items[0])
    window._on_package_select()
    window._export_selected_package()
    _wait_abe_idle(tk_root, window)
    assert exported_package.is_file()
    assert exported_package.read_bytes() == packages[0].read_bytes()

    window._decrypt_selected_package()
    _wait_abe_idle(tk_root, window)
    assert output.read_bytes() == source.read_bytes()
    assert window._last_decrypted_result is not None
    assert window.register_receipt_button.instate(["!disabled"])
    assert window.receipt_button.instate(["!disabled"])

    window._register_decrypted_file()
    _wait_abe_idle(tk_root, window)
    assert window._last_decrypted_registered is True
    assert len(created_registrations) == 1
    registered = created_registrations[0]
    assert registered.file_name == "received.txt"
    history_rows = [
        window.history_tree.item(iid, "values")
        for iid in window.history_tree.get_children()
    ]
    assert any(row[1] == "发件" and row[3] == "已发布" for row in history_rows)
    assert any(row[1] == "收件" and row[3] == "已解密" for row in history_rows)
    assert any(
        row[1] == "收件"
        and row[3] == "已登记"
        and row[4] == str(registered.id)
        for row in history_rows
    )
    trust_rows = [
        window.trust_tree.item(iid, "values")
        for iid in window.trust_tree.get_children()
    ]
    assert any(
        row[0] == "发送者" and row[1] == "本机签名密钥" and row[3] == "可信"
        for row in trust_rows
    )

    # 接收者签收公钥必须独立登记；回执由接收者主动生成，发送者导入后更新签收状态。
    window._import_trusted_key("recipient")
    _wait_abe_idle(tk_root, window)
    trust_rows = [
        window.trust_tree.item(iid, "values")
        for iid in window.trust_tree.get_children()
    ]
    assert any(
        row[0] == "接收者"
        and row[2] == application.active_key.key_id
        and row[3] == "可信"
        for row in trust_rows
    )
    window._issue_receipt()
    _wait_abe_idle(tk_root, window)
    assert receipt_file.is_file()
    window._import_receipt()
    _wait_abe_idle(tk_root, window)
    receipt_rows = [
        window.receipt_tree.item(iid, "values")
        for iid in window.receipt_tree.get_children()
    ]
    assert len(receipt_rows) == 1
    assert receipt_rows[0][1] == window._last_decrypted_result.package_id
    assert receipt_rows[0][2] == application.active_key.key_id
    assert "已验证签收回执" in window.receipt_status_var.get()

    # 通过界面切换到第二个分发目录并导入刚导出的密文包；导入成功后
    # 回调会自动刷新列表。
    window._choose_distribution_dir()
    assert window.distribution_var.get() == str(second_distribution)
    window._import_packages()
    _wait_abe_idle(tk_root, window)
    imported = list(second_distribution.glob("*.cfvabe"))
    assert len(imported) == 1
    assert imported[0].read_bytes() == packages[0].read_bytes()
    assert len(window.package_tree.get_children()) == 1

    assert not errors, errors
    joined_infos = "\n".join(message for _title, message in infos)
    assert "界面完整流程内容" not in joined_infos
    assert "A-界面口令" not in joined_infos
    window.top.destroy()


def test_main_window_generates_and_verifies_offline_credential(
    application: Application,
    sample_file: Path,
    tk_root: tk.Tk,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    public_key_file = tmp_path / "signer.pub.pem"
    application.key_manager.export_active_public_key(public_key_file)
    credential_file = tmp_path / "credential.cfvverify"
    infos: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    warnings: list[tuple[str, str]] = []

    monkeypatch.setattr(
        main_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: infos.append((title, message)),
    )
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showerror",
        lambda title, message, **kwargs: errors.append((title, message)),
    )
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: warnings.append((title, message)),
    )
    monkeypatch.setattr(
        main_window_module.messagebox,
        "askyesno",
        lambda *args, **kwargs: True,
    )

    def fake_open(**kwargs) -> str:
        title = str(kwargs.get("title", ""))
        if "签发验证凭证" in title:
            return str(sample_file)
        if "文件验证凭证" in title:
            return str(credential_file)
        if "待验证的文件" in title:
            return str(sample_file)
        if "可信的签名公钥" in title:
            return str(public_key_file)
        raise AssertionError(f"unexpected open title: {title}")

    def fake_save(**kwargs) -> str:
        if "文件验证凭证" in str(kwargs.get("title", "")):
            return str(credential_file)
        raise AssertionError(f"unexpected save title: {kwargs.get('title')}")

    monkeypatch.setattr(
        main_window_module.filedialog,
        "askopenfilename",
        fake_open,
    )
    monkeypatch.setattr(
        main_window_module.filedialog,
        "asksaveasfilename",
        fake_save,
    )

    window = MainWindow(tk_root, application)
    window._generate_verification_credential()
    _wait_main_idle(tk_root, window)
    assert credential_file.is_file()
    assert any(title == "验证凭证已生成" for title, _ in infos)
    assert "不包含签名公钥" in infos[-1][1]
    assert not errors

    infos.clear()
    window._verify_offline_credential()
    _wait_main_idle(tk_root, window)
    assert not errors
    assert not warnings
    assert any(title == "验证凭证通过" for title, _ in infos)
    assert any("可信公钥指纹与凭证签名者一致" in message for _, message in infos)


def test_main_window_opens_workbench_and_lists_versions(
    application: Application,
    sample_file: Path,
    tk_root: tk.Tk,
) -> None:
    first = application.registration_service.register_file(sample_file)
    sample_file.write_bytes(b"workbench second version\n")
    second = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    window._open_workbench()
    tk_root.update_idletasks()
    workbench = window._workbench_window
    assert workbench is not None
    assert len(workbench.document_tree.get_children()) == 1
    assert len(workbench.version_tree.get_children()) == 2
    selected = workbench.version_tree.selection()
    assert selected
    values = workbench.version_tree.item(selected[0], "values")
    assert values[0] == "v2"
    assert values[2] == second.digest
    assert f"SHA-256：{second.digest}" in workbench.details_text.get("1.0", "end-1c")
    assert first.id != second.id

    workbench._on_close()
    tk_root.update()
    assert window._workbench_window is None


def test_workbench_sends_historical_version_with_temporary_snapshot(
    application: Application,
    sample_file: Path,
    tk_root: tk.Tk,
) -> None:
    record = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    window._open_workbench()
    tk_root.update_idletasks()
    workbench = window._workbench_window
    assert workbench is not None
    version = workbench._selected_version()
    assert version is not None
    workbench._send_selected_version()
    _wait_main_idle(tk_root, window)

    abe = window._abe_window
    assert abe is not None
    temporary = abe._temporary_source_path
    assert temporary is not None
    assert temporary.is_file()
    assert temporary.parent == application.paths.tmp_dir.resolve()
    assert abe.sender_file_var.get() == str(temporary)
    assert "历史快照临时副本" in abe.sender_source_var.get()
    assert abe.source_verify_path is not None
    outcome = abe.source_verify_path(record.id, temporary)
    assert outcome.content_result == "一致"
    assert outcome.signature_result == "通过"

    abe._on_close()
    tk_root.update()
    assert window._abe_window is None
    assert not temporary.exists()
    workbench._on_close()
    tk_root.update()
    assert window._workbench_window is None


def test_workbench_registers_and_restores_versions_through_ui(
    application: Application,
    sample_file: Path,
    tk_root: tk.Tk,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = application.registration_service.register_file(sample_file)
    second_source = tmp_path / "第二版.txt"
    second_source.write_bytes(b"workbench new version content\n")
    messages: list[tuple[str, str]] = []
    monkeypatch.setattr(
        workbench_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: messages.append((title, message)),
    )
    monkeypatch.setattr(
        workbench_window_module.messagebox,
        "showerror",
        lambda title, message, **kwargs: messages.append((title, message)),
    )
    monkeypatch.setattr(
        workbench_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: messages.append((title, message)),
    )

    window = MainWindow(tk_root, application)
    window._open_workbench()
    tk_root.update_idletasks()
    workbench = window._workbench_window
    assert workbench is not None

    monkeypatch.setattr(
        workbench_window_module.filedialog,
        "askopenfilename",
        lambda **kwargs: str(second_source),
    )
    workbench.version_note_var.set("工作台登记的第二版")
    workbench._register_new_version()
    _wait_main_idle(tk_root, window)
    assert len(workbench.version_tree.get_children()) == 2
    second_version = workbench._selected_version()
    assert second_version is not None
    assert second_version.version_number == 2
    assert second_version.note == "工作台登记的第二版"
    assert any(title == "新版本已登记" for title, _ in messages)

    first_version_iid = next(
        iid
        for iid in workbench.version_tree.get_children()
        if workbench.version_tree.item(iid, "values")[0] == "v1"
    )
    workbench.version_tree.selection_set(first_version_iid)
    workbench._on_version_select()
    restore_target = tmp_path / "恢复出的第一版.txt"
    monkeypatch.setattr(
        workbench_window_module.filedialog,
        "asksaveasfilename",
        lambda **kwargs: str(restore_target),
    )
    workbench._restore_selected_version()
    _wait_main_idle(tk_root, window)
    assert restore_target.read_bytes() == sample_file.read_bytes()
    assert len(workbench.version_tree.get_children()) == 3
    restored = workbench._selected_version()
    assert restored is not None
    assert restored.version_number == 3
    assert restored.origin == "restored"
    assert restored.restored_from_version_id == first.id
    assert any(title == "历史版本恢复完成" for title, _ in messages)

    workbench._on_close()
    tk_root.update()
    assert window._workbench_window is None
    assert application.database.get_registration(first.id) is not None


def test_main_window_secure_send_prefills_after_integrity_check(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
) -> None:
    record = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    tk_root.update_idletasks()
    window.tree.selection_set(str(record.id))
    window._on_tree_select()
    assert window.send_button.instate(["!disabled"])

    window._verify_and_send_selected()
    assert window._busy is True
    _wait_main_idle(tk_root, window)

    assert window._abe_window is not None
    assert window._abe_window._sender_source_registration_id == record.id
    assert Path(window._abe_window._sender_file_path) == Path(record.file_path)
    assert window._abe_window.sender_file_var.get() == record.file_path
    window._abe_window._on_close()
    tk_root.update()
    assert window._abe_window is None


def test_main_window_secure_send_blocks_changed_file(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
    monkeypatch,
) -> None:
    record = application.registration_service.register_file(sample_file)
    window = MainWindow(tk_root, application)
    tk_root.update_idletasks()
    window.tree.selection_set(str(record.id))
    window._on_tree_select()

    sample_file.write_text("文件在登记后被修改。\n", encoding="utf-8")
    warnings: list[tuple[str, str]] = []
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showwarning",
        lambda title, message, **kwargs: warnings.append((title, message)),
    )
    window._verify_and_send_selected()
    _wait_main_idle(tk_root, window)

    assert window._abe_window is None
    assert any(title == "不能安全发送" for title, _message in warnings)
    assert "安全发送已阻止" in window.status_var.get()


def test_main_window_registration_runs_in_background(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
    monkeypatch,
) -> None:
    started = threading.Event()
    release = threading.Event()
    original = application.registration_service.register_file

    def slow_register(path, **kwargs):
        started.set()
        if not release.wait(5):
            raise AssertionError("后台登记未收到释放信号")
        return original(path, **kwargs)

    monkeypatch.setattr(application.registration_service, "register_file", slow_register)
    infos: list[tuple[str, str]] = []
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: infos.append((title, message)),
    )
    window = MainWindow(tk_root, application)
    window._pending_path = sample_file
    window.path_var.set(str(sample_file))
    window._register_selected_file()

    assert started.wait(2)
    assert window._busy is True
    assert window.register_button.instate(["disabled"])
    release.set()
    _wait_main_idle(tk_root, window)

    assert window._busy is False
    assert len(application.database.list_registrations()) == 1
    assert window.tree.get_children()
    assert window.path_var.get() == ""
    assert any(title == "登记成功" for title, _message in infos)


def test_main_window_verification_runs_in_background(
    application: Application,
    sample_file,
    tk_root: tk.Tk,
    monkeypatch,
) -> None:
    record = application.registration_service.register_file(sample_file)
    started = threading.Event()
    release = threading.Event()
    original = application.verification_service.verify

    def slow_verify(registration_id, **kwargs):
        started.set()
        if not release.wait(5):
            raise AssertionError("后台核对未收到释放信号")
        return original(registration_id, **kwargs)

    monkeypatch.setattr(application.verification_service, "verify", slow_verify)
    window = MainWindow(tk_root, application)
    tk_root.update_idletasks()
    window.tree.selection_set(str(record.id))
    window._on_tree_select()
    window._verify_selected_file()

    assert started.wait(2)
    assert window._busy is True
    release.set()
    _wait_main_idle(tk_root, window)

    assert window._busy is False
    assert window.content_var.get() == "一致"
    assert window.signature_var.get() == "通过"


def test_main_window_refuses_close_while_background_operation_runs(
    application: Application,
    tk_root: tk.Tk,
    monkeypatch,
) -> None:
    infos: list[tuple[str, str]] = []
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: infos.append((title, message)),
    )
    window = MainWindow(tk_root, application)
    window._busy = True
    window._on_close()
    assert tk_root.winfo_exists()
    assert any(title == "操作进行中" for title, _message in infos)
    window._busy = False


def test_main_window_exports_signing_public_key(
    application: Application,
    tmp_path: Path,
    tk_root: tk.Tk,
    monkeypatch,
) -> None:
    target = tmp_path / "sender-public.pem"
    monkeypatch.setattr(
        main_window_module.filedialog,
        "asksaveasfilename",
        lambda **kwargs: str(target),
    )
    monkeypatch.setattr(
        main_window_module.messagebox,
        "showinfo",
        lambda title, message, **kwargs: None,
    )
    window = MainWindow(tk_root, application)
    window._export_signing_public_key()
    assert target.is_file()
    exported = load_public_key(target.read_bytes())
    assert public_key_fingerprint(exported) == application.active_key.key_id


def test_abe_window_strict_mode_checkbox_persists_setting(
    application: Application,
    tk_root: tk.Tk,
) -> None:
    window = AbeWindow(tk_root, application.abe)
    tk_root.update_idletasks()
    assert window.require_signed_var.get() is False
    window.require_signed_var.set(True)
    window._toggle_require_signed()
    assert application.abe.service.require_signed_packages() is True
    window.require_signed_var.set(False)
    window._toggle_require_signed()
    assert application.abe.service.require_signed_packages() is False
    window.top.destroy()
