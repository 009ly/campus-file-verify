"""ABE 安全分发窗口：属性权威、加密发布、领取解密、设置与帮助。"""

from __future__ import annotations

import queue as queue_module
import subprocess
import sys
import threading
import traceback
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from ..abe import hybrid, keyfiles
from ..abe.authority import AbePublicContext
from ..abe.errors import ABEServiceError, UntrustedSignerError
from ..abe.schema import AttributeSchema, SenderCondition
from ..abe.trust import read_public_key_file
from .. import receipts as receipts_module
from ..crypto import sha256_file
from ..errors import AppError
from . import theme
from .shell import AppShell, ScrollableContent

ProgressCallback = Callable[[str, int, int], None]
TaskCallback = Callable[[ProgressCallback], Any]

_UNRESTRICTED_BASE = "不限"
_NO_VALUE_BASE = "（不提供）"


class AbeWindow:
    """独立 ABE 窗口。所有耗时操作在工作线程运行，Tk 控件只在主线程更新。"""

    def __init__(
        self,
        parent: tk.Misc,
        abe_app: Any,
        *,
        register_receipt: Callable[[Path], Any] | None = None,
        verify_registration: Callable[[int], Any] | None = None,
        on_registration_created: Callable[[Any], None] | None = None,
        prefill_source: Path | None = None,
        source_registration_id: int | None = None,
        source_verify_path: Callable[[int, Path], Any] | None = None,
        source_is_temporary: bool = False,
    ) -> None:
        self.parent = parent
        self.app = abe_app
        self.paths = abe_app.paths
        self.store = abe_app.store
        self.authority = abe_app.authority
        self.service = abe_app.service
        self.register_receipt = register_receipt
        self.verify_registration = verify_registration
        self.on_registration_created = on_registration_created
        self._sender_source_registration_id = source_registration_id
        self.source_verify_path: Callable[[int, Path], Any] | None = None
        self._temporary_source_path: Path | None = None
        self._last_decrypted_result: Any = None
        self._last_decrypted_registered = False

        self.top = tk.Toplevel(parent)
        self.top.title("ABE 安全分发")
        self.top.configure(bg=theme.BG)
        self.top.transient(parent)
        theme.size_window(self.top, (1280, 780), (620, 500), parent=parent)
        self.family = theme.setup_styles(self.top)
        self.top.protocol("WM_DELETE_WINDOW", self._on_close)

        self._busy = False
        self._system_exists = False
        self._public_context: AbePublicContext | None = None
        self._recipient_key: Any = None
        self._sender_file_path: Path | None = None
        self._recipient_key_file_path: Path | None = None
        self._sender_condition_vars: list[tuple[str, tk.StringVar]] = []
        self._recipient_attribute_vars: list[tuple[str, tk.StringVar]] = []
        self._sender_unrestricted_label = _UNRESTRICTED_BASE
        self._recipient_no_value_label = _NO_VALUE_BASE
        self._package_by_iid: dict[str, Any] = {}
        self._trust_records_by_iid: dict[str, Any] = {}
        self._signed_buttons_narrow: bool | None = None
        self._all_buttons: list[ttk.Button] = []
        self._progress_queue: queue_module.Queue | None = None
        self._operation_on_success: Callable[[Any], None] | None = None

        self._create_variables()
        self._build_ui()
        self._collect_buttons()
        self._load_distribution_path()
        self._refresh_system_state_sync(show_errors=False)
        self._refresh_trust_view()
        self._refresh_history_view()
        if prefill_source is not None:
            self._set_sender_prefill(
                prefill_source,
                source_registration_id,
                source_verify_path=source_verify_path,
                temporary=source_is_temporary,
            )

    # --------------------------------------------------------------- 变量

    def _create_variables(self) -> None:
        self.system_state_var = tk.StringVar(value="未初始化")
        self.system_params_var = tk.StringVar(value="—")
        self.system_schema_var = tk.StringVar(value="—")
        self.admin_password_var = tk.StringVar()
        self.schema_file_var = tk.StringVar()
        self.recipient_id_var = tk.StringVar()
        self.export_password_var = tk.StringVar()
        self.last_issued_var = tk.StringVar(value="尚未签发接收者密钥。")

        self.sender_context_var = tk.StringVar(
            value="ABE 系统尚未初始化，请先到“属性权威”页初始化。"
        )
        self.sender_file_var = tk.StringVar()
        self.sender_source_var = tk.StringVar(value="来源登记：未指定")
        self.public_name_var = tk.StringVar()
        self.sender_preview_var = tk.StringVar(
            value="将公开的受限属性名称：（无）"
        )
        self.distribution_var = tk.StringVar()

        self.recipient_key_file_var = tk.StringVar()
        self.recipient_key_password_var = tk.StringVar()
        self.recipient_key_info_var = tk.StringVar(value="尚未导入接收者密钥。")
        try:
            require_signed = self.service.require_signed_packages()
        except AppError:
            require_signed = False
        self.require_signed_var = tk.BooleanVar(value=require_signed)
        self.package_status_var = tk.StringVar(value="尚未刷新公开列表。")
        self.received_result_var = tk.StringVar(value="尚未成功解密。")
        self.history_status_var = tk.StringVar(value="尚未读取分发历史。")
        self.receipt_status_var = tk.StringVar(value="尚未读取签收回执。")
        self.trust_status_var = tk.StringVar(value="尚未读取可信公钥。")

        self.settings_params_var = tk.StringVar(value="—")
        self.settings_schema_var = tk.StringVar(value="—")
        self.settings_trust_var = tk.StringVar(value="—")
        self.settings_abe_dir_var = tk.StringVar(value=str(self.paths.abe_data_dir))
        self.settings_keys_dir_var = tk.StringVar(value=str(self.paths.abe_keys_dir))

        self.status_var = tk.StringVar(value="就绪")

    # --------------------------------------------------------------- 布局

    def _make_scroll_tab(self, title: str) -> ttk.Frame:
        page = ttk.Frame(self.notebook)
        page.grid_rowconfigure(0, weight=1)
        page.grid_columnconfigure(0, weight=1)
        scroll = ScrollableContent(page)
        scroll.grid(row=0, column=0, sticky="nsew")
        self.notebook.add(page, text=title)
        return scroll.body

    def _clamped_wrap_label(
        self,
        parent: tk.Misc,
        *,
        max_pixels: int,
        text: str | None = None,
        textvariable: tk.StringVar | None = None,
        style: str = "Muted.TLabel",
    ) -> ttk.Label:
        """宽屏保持原折行上限，窄窗口按实际可用宽度收敛，避免横向裁切。"""
        options: dict[str, Any] = {
            "style": style,
            "justify": "left",
            "wraplength": theme.dp(self.top, 400),
            "width": 1,
        }
        if text is not None:
            options["text"] = text
        if textvariable is not None:
            options["textvariable"] = textvariable
        label = ttk.Label(parent, **options)

        def _resize(event: tk.Event, widget: ttk.Label = label) -> None:
            width = max(1, min(event.width, max_pixels))
            if str(widget.cget("wraplength")) != str(width):
                widget.configure(wraplength=width)

        label.bind("<Configure>", _resize)
        return label

    def _layout_signed_buttons(self, available_width: int) -> None:
        """窄窗口下把 AA 公开参数按钮折成两行，避免第三个按钮被裁切。"""
        buttons = (
            self.export_aa_public_button,
            self.export_signed_params_button,
            self.import_signed_params_button,
        )
        gap = theme.dp(self.top, 8)
        required = sum(button.winfo_reqwidth() for button in buttons) + gap * 2
        narrow = available_width < required
        if narrow == self._signed_buttons_narrow:
            return
        self._signed_buttons_narrow = narrow
        for button in buttons:
            button.grid_forget()
        if narrow:
            buttons[0].grid(row=0, column=0)
            buttons[1].grid(row=0, column=1, padx=(gap, 0))
            buttons[2].grid(row=1, column=0, pady=(gap, 0))
        else:
            buttons[0].grid(row=0, column=0)
            buttons[1].grid(row=0, column=1, padx=(gap, 0))
            buttons[2].grid(row=0, column=2, padx=(gap, 0))

    def _build_ui(self) -> None:
        self.shell = AppShell(self.top, "ABE 安全分发 / 属性权威")
        self.shell.add_item("back", "返回文件核对", "file", self._on_close)
        self.shell.add_divider()
        self.notebook = ttk.Notebook(self.shell.content, style="Content.TNotebook")
        self.notebook.grid(row=0, column=0, sticky="nsew")

        self._build_authority_tab()
        self._build_sender_tab()
        self._build_recipient_tab()
        self._build_trust_tab()
        self._build_history_tab()
        self._build_settings_tab()
        icons = ("shield", "send", "download", "key", "history", "settings")
        for index, (page, icon) in enumerate(zip(self.notebook.tabs(), icons)):
            title = self.notebook.tab(page, "text")
            self.shell.add_item(str(index), title, icon, lambda i=index: self.notebook.select(i))
        self.notebook.bind("<<NotebookTabChanged>>", self._sync_navigation)
        self._sync_navigation()

        status_frame = self.shell.footer
        status = ttk.Label(status_frame, textvariable=self.status_var,
                           style="StatusBar.TLabel", width=1)
        status.grid(row=0, column=0, sticky="ew")
        status.bind("<Configure>", lambda event: status.configure(wraplength=max(1, event.width)))
        self.progress_bar = ttk.Progressbar(status_frame, mode="determinate", maximum=1,
                                            length=theme.dp(self.top, 160))
        self.progress_bar.grid(row=0, column=1, sticky="e", padx=(theme.dp(self.top, 10), 0))

    def _sync_navigation(self, _event=None) -> None:
        page = self.notebook.select()
        if page:
            self.shell.set_active(str(self.notebook.index(page)),
                                  "ABE 安全分发 / " + self.notebook.tab(page, "text"))

    # ----------------------------------------------------------- 属性权威

    def _build_authority_tab(self) -> None:
        tab = self._make_scroll_tab("属性权威")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        status_card = ttk.LabelFrame(tab, text=" 系统状态与初始化 ", padding=theme.dp(self.top, 24))
        status_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        status_card.grid_columnconfigure(1, weight=1)

        ttk.Label(status_card, text="状态：", style="Card.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            status_card,
            textvariable=self.system_state_var,
            style="Card.TLabel",
        ).grid(row=0, column=1, sticky="w")
        ttk.Label(status_card, text="参数指纹：", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=(4, 0)
        )
        ttk.Label(
            status_card,
            textvariable=self.system_params_var,
            style="Card.TLabel",
            wraplength=790,
            justify="left",
        ).grid(row=1, column=1, sticky="w", pady=(4, 0))
        ttk.Label(status_card, text="属性字典版本：", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=(4, 0)
        )
        ttk.Label(
            status_card,
            textvariable=self.system_schema_var,
            style="Card.TLabel",
        ).grid(row=2, column=1, sticky="w", pady=(4, 0))

        ttk.Label(status_card, text="管理员口令：", style="Card.TLabel").grid(
            row=3, column=0, sticky="w", pady=(10, 0)
        )
        ttk.Entry(
            status_card,
            textvariable=self.admin_password_var,
            show="*",
            width=28,
        ).grid(row=3, column=1, sticky="w", pady=(10, 0))

        ttk.Label(
            status_card,
            text="属性字典文件（可选）：",
            style="Card.TLabel",
        ).grid(row=4, column=0, sticky="w", pady=(6, 0))
        schema_row = ttk.Frame(status_card, style="Card.TFrame")
        schema_row.grid(row=4, column=1, sticky="ew", pady=(6, 0))
        schema_row.grid_columnconfigure(0, weight=1)
        ttk.Entry(schema_row, textvariable=self.schema_file_var, state="readonly").grid(
            row=0, column=0, sticky="ew"
        )
        self.choose_schema_button = ttk.Button(
            schema_row,
            text="选择…",
            command=self._choose_schema_file,
        )
        self.choose_schema_button.grid(row=0, column=1, padx=(8, 0))

        action_row = ttk.Frame(status_card, style="Card.TFrame")
        action_row.grid(row=5, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.init_button = ttk.Button(
            action_row,
            text="初始化 ABE 系统",
            style="Primary.TButton",
            command=self._initialize_system,
        )
        self.init_button.grid(row=0, column=0)
        self.verify_admin_button = ttk.Button(
            action_row,
            text="验证管理员口令",
            command=self._verify_admin_password,
        )
        self.verify_admin_button.grid(row=0, column=1, padx=(8, 0))
        self.refresh_system_button = ttk.Button(
            action_row,
            text="刷新系统状态",
            command=self._refresh_system_state_from_files,
        )
        self.refresh_system_button.grid(row=0, column=2, padx=(8, 0))

        ttk.Label(
            status_card,
            text="管理员口令和主私钥只在本机使用；初始化后请妥善备份 ABE 数据目录。",
            style="Muted.Card.TLabel",
        ).grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))

        issue_card = ttk.LabelFrame(tab, text=" 接收者签发 ", padding=theme.dp(self.top, 24))
        issue_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        issue_card.grid_columnconfigure(1, weight=1)
        ttk.Label(issue_card, text="接收者伪标识：", style="Card.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Entry(issue_card, textvariable=self.recipient_id_var, width=28).grid(
            row=0, column=1, sticky="w"
        )
        ttk.Label(
            issue_card,
            text="已核验属性（可留空表示该维度只保留 ANY 分支）：",
            style="Card.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.recipient_attrs_frame = ttk.Frame(issue_card, style="Card.TFrame")
        self.recipient_attrs_frame.grid(
            row=2, column=0, columnspan=2, sticky="ew", pady=(4, 0)
        )
        self.recipient_attrs_frame.grid_columnconfigure(1, weight=1)
        ttk.Label(
            issue_card,
            text="密钥文件导入口令：",
            style="Card.TLabel",
        ).grid(row=3, column=0, sticky="w", pady=(8, 0))
        ttk.Entry(
            issue_card,
            textvariable=self.export_password_var,
            show="*",
            width=28,
        ).grid(row=3, column=1, sticky="w", pady=(8, 0))
        issue_action = ttk.Frame(issue_card, style="Card.TFrame")
        issue_action.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.issue_button = ttk.Button(
            issue_action,
            text="选择导出文件并签发接收者密钥…",
            style="Primary.TButton",
            command=self._issue_recipient_key,
        )
        self.issue_button.grid(row=0, column=0)
        ttk.Label(
            issue_action,
            text="接收者密钥文件不能保存在分发目录。",
            style="Muted.Card.TLabel",
        ).grid(row=0, column=1, padx=(10, 0))
        ttk.Label(
            issue_card,
            textvariable=self.last_issued_var,
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))

        issued_card = ttk.LabelFrame(tab, text=" 已签发密钥（仅元数据） ", padding=theme.dp(self.top, 24))
        issued_card.grid(row=2, column=0, sticky="nsew")
        issued_card.grid_rowconfigure(0, weight=1)
        issued_card.grid_columnconfigure(0, weight=1)
        tree_frame = ttk.Frame(issued_card, style="Card.TFrame")
        tree_frame.grid(row=0, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        issued_columns = ("key_id", "recipient_id", "schema", "issued_at", "status")
        self.issued_tree = ttk.Treeview(
            tree_frame,
            columns=issued_columns,
            show="headings",
            height=5,
            selectmode="browse",
        )
        issued_headings = {
            "key_id": "密钥 ID",
            "recipient_id": "接收者",
            "schema": "字典版本",
            "issued_at": "签发时间",
            "status": "状态",
        }
        issued_widths = {
            "key_id": 350,
            "recipient_id": 120,
            "schema": 80,
            "issued_at": 160,
            "status": 120,
        }
        for column in issued_columns:
            self.issued_tree.heading(column, text=issued_headings[column])
            self.issued_tree.column(
                column,
                width=issued_widths[column],
                minwidth=60,
                anchor="w",
                stretch=column == "key_id",
            )
        self.issued_tree.grid(row=0, column=0, sticky="nsew")
        issued_scroll = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.issued_tree.yview
        )
        issued_scroll.grid(row=0, column=1, sticky="ns")
        self.issued_tree.configure(yscrollcommand=issued_scroll.set)
        horizontal = ttk.Scrollbar(self.issued_tree.master, orient="horizontal", command=self.issued_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.issued_tree.configure(xscrollcommand=horizontal.set)
        ttk.Label(
            issued_card,
            text="签发记录不保存属性值或密钥分量明文；旧密钥在重签发后仍然有效（首版不支持动态撤销）。",
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(6, 0))

    # ----------------------------------------------------------- 加密发布

    def _build_sender_tab(self) -> None:
        tab = self._make_scroll_tab("加密发布")
        tab.grid_columnconfigure(0, weight=3)
        tab.grid_columnconfigure(1, weight=2)
        self.sender_tab = tab

        context = ttk.Label(
            tab,
            textvariable=self.sender_context_var,
            style="DialogMeta.TLabel",
            justify="left",
            width=1,
        )
        context.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(2, 10))
        context.bind(
            "<Configure>", lambda event: context.configure(wraplength=max(1, event.width))
        )

        file_card = ttk.Frame(tab, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        file_card.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        file_card.grid_columnconfigure(0, weight=1)
        ttk.Label(file_card, text="发布文件", style="Section.Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )
        self.sender_file_entry = ttk.Entry(
            file_card, textvariable=self.sender_file_var, state="readonly"
        )
        self.sender_file_entry.grid(row=1, column=0, sticky="ew")
        self.choose_sender_file_button = ttk.Button(
            file_card,
            text="选择文件…",
            command=self._choose_sender_file,
        )
        self.choose_sender_file_button.grid(row=1, column=1, padx=(8, 0))
        ttk.Label(
            file_card,
            textvariable=self.sender_source_var,
            style="Muted.Card.TLabel",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))
        ttk.Label(file_card, text="公开显示名（可选）", style="Card.TLabel").grid(
            row=3, column=0, sticky="w", pady=(12, 4)
        )
        ttk.Entry(file_card, textvariable=self.public_name_var).grid(
            row=4, column=0, columnspan=2, sticky="ew"
        )
        ttk.Label(
            file_card,
            text="留空时公开原文件名。填写显示名后，原文件名仅写入加密清单。",
            style="Muted.Card.TLabel",
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=(5, 0))

        condition_card = ttk.Frame(tab, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        condition_card.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, theme.dp(self.top, 16)))
        condition_card.grid_columnconfigure(0, weight=1)
        ttk.Label(condition_card, text="发送条件", style="Section.Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, 7)
        )
        condition_hint = ttk.Label(
            condition_card,
            text="为各属性选择具体值或“不限”。公开列表仅显示已限制的属性名称。",
            style="Muted.Card.TLabel",
            wraplength=360,
            justify="left",
        )
        condition_hint.grid(row=1, column=0, sticky="w")
        self.sender_conditions_frame = ttk.Frame(condition_card, style="Card.TFrame")
        self.sender_conditions_frame.grid(row=2, column=0, sticky="ew", pady=(6, 0))
        self.sender_conditions_frame.grid_columnconfigure(1, weight=1)
        condition_preview = ttk.Label(
            condition_card,
            textvariable=self.sender_preview_var,
            style="Card.TLabel",
            wraplength=360,
            justify="left",
        )
        condition_preview.grid(row=3, column=0, sticky="w", pady=(8, 0))

        def wrap_conditions(event: tk.Event) -> None:
            for label in (condition_hint, condition_preview):
                label.configure(wraplength=max(1, event.width - 34))

        condition_card.bind("<Configure>", wrap_conditions)

        distribution_card = ttk.Frame(tab, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        distribution_card.grid(row=3, column=0, columnspan=2, sticky="ew",
                               pady=(0, theme.dp(self.top, 16)))
        distribution_card.grid_columnconfigure(0, weight=1)
        ttk.Label(distribution_card, text="分发目录", style="Section.Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )
        ttk.Entry(
            distribution_card,
            textvariable=self.distribution_var,
            state="readonly",
        ).grid(row=1, column=0, sticky="ew")
        self.sender_choose_dist_button = ttk.Button(
            distribution_card,
            text="选择目录…",
            command=self._choose_distribution_dir,
        )
        self.sender_choose_dist_button.grid(row=1, column=1, padx=(8, 0))

        action_row = ttk.Frame(tab)
        action_row.grid(row=4, column=0, columnspan=2, sticky="ew")
        action_row.grid_columnconfigure(0, weight=1)
        self.sender_publish_button = ttk.Button(
            action_row,
            text="加密发布",
            style="Primary.TButton",
            command=self._publish,
        )
        self.sender_publish_button.grid(row=0, column=1, sticky="e")
        ttk.Label(
            action_row,
            text="加密在本机完成，分发目录用于存放生成的密文包。",
            style="Muted.TLabel",
        ).grid(row=0, column=0, sticky="e", padx=(0, 10))

    # ----------------------------------------------------------- 领取解密

    def _build_recipient_tab(self) -> None:
        tab = self._make_scroll_tab("领取解密")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        key_card = ttk.LabelFrame(tab, text=" 接收者密钥 ", padding=theme.dp(self.top, 24))
        key_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        key_card.grid_columnconfigure(1, weight=1)
        ttk.Label(key_card, text="密钥文件：", style="Card.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        self.recipient_key_file_entry = ttk.Entry(
            key_card, textvariable=self.recipient_key_file_var, state="readonly"
        )
        self.recipient_key_file_entry.grid(row=0, column=1, sticky="ew")
        self.choose_recipient_key_button = ttk.Button(
            key_card,
            text="选择密钥文件…",
            command=self._choose_recipient_key_file,
        )
        self.choose_recipient_key_button.grid(row=0, column=2, padx=(8, 0))
        ttk.Label(key_card, text="密钥口令：", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=(8, 0)
        )
        ttk.Entry(
            key_card,
            textvariable=self.recipient_key_password_var,
            show="*",
            width=28,
        ).grid(row=1, column=1, sticky="w", pady=(8, 0))
        self.recipient_import_button = ttk.Button(
            key_card,
            text="导入并解锁",
            style="Primary.TButton",
            command=self._import_recipient_key,
        )
        self.recipient_import_button.grid(row=1, column=2, padx=(8, 0), pady=(8, 0))
        ttk.Label(
            key_card,
            textvariable=self.recipient_key_info_var,
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(8, 0))

        distribution_card = ttk.LabelFrame(tab, text=" 分发目录 ", padding=theme.dp(self.top, 24))
        distribution_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        distribution_card.grid_columnconfigure(0, weight=1)
        ttk.Entry(
            distribution_card,
            textvariable=self.distribution_var,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew")
        self.recipient_choose_dist_button = ttk.Button(
            distribution_card,
            text="选择目录…",
            command=self._choose_distribution_dir,
        )
        self.recipient_choose_dist_button.grid(row=0, column=1, padx=(8, 0))
        ttk.Checkbutton(
            distribution_card,
            text="严格签名模式：拒绝旧版未签名包和未信任签名者",
            variable=self.require_signed_var,
            command=self._toggle_require_signed,
            style="Card.TCheckbutton",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))

        package_card = ttk.LabelFrame(tab, text=" 公开列表 ", padding=theme.dp(self.top, 24))
        package_card.grid(row=2, column=0, sticky="nsew", pady=(0, 10))
        package_card.grid_rowconfigure(1, weight=1)
        package_card.grid_columnconfigure(0, weight=1)
        top_row = ttk.Frame(package_card, style="Card.TFrame")
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)
        ttk.Label(
            top_row,
            textvariable=self.package_status_var,
            style="Muted.Card.TLabel", width=1,
        ).grid(row=0, column=0, columnspan=3, sticky="ew")
        self.recipient_import_package_button = ttk.Button(
            top_row,
            text="导入密文包…",
            command=self._import_packages,
        )
        self.recipient_import_package_button.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.recipient_export_package_button = ttk.Button(
            top_row,
            text="导出所选…",
            command=self._export_selected_package,
        )
        self.recipient_export_package_button.grid(
            row=1, column=1, sticky="e", padx=(8, 0), pady=(8, 0)
        )
        self.recipient_refresh_button = ttk.Button(
            top_row,
            text="刷新公开列表",
            command=self._refresh_packages,
        )
        self.recipient_refresh_button.grid(row=1, column=2, sticky="e", padx=(8, 0), pady=(8, 0))
        tree_frame = ttk.Frame(package_card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        package_columns = ("package_id", "file_name", "auth", "required_names")
        self.package_tree = ttk.Treeview(
            tree_frame,
            columns=package_columns,
            show="headings",
            height=10,
            selectmode="browse",
        )
        package_headings = {
            "package_id": "包标识",
            "file_name": "公开文件名",
            "auth": "签名格式（解密时验证）",
            "required_names": "受限属性名称",
        }
        package_widths = {
            "package_id": 300,
            "file_name": 150,
            "auth": 150,
            "required_names": 260,
        }
        for column in package_columns:
            self.package_tree.heading(column, text=package_headings[column])
            self.package_tree.column(
                column,
                width=package_widths[column],
                minwidth=120,
                anchor="w",
                stretch=column == "required_names",
            )
        self.package_tree.grid(row=0, column=0, sticky="nsew")
        package_scroll = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.package_tree.yview
        )
        package_scroll.grid(row=0, column=1, sticky="ns")
        self.package_tree.configure(yscrollcommand=package_scroll.set)
        horizontal = ttk.Scrollbar(self.package_tree.master, orient="horizontal", command=self.package_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.package_tree.configure(xscrollcommand=horizontal.set)
        self.package_tree.bind("<<TreeviewSelect>>", self._on_package_select)

        action_row = ttk.Frame(tab)
        action_row.grid(row=3, column=0, sticky="ew")
        action_row.grid_columnconfigure(1, weight=1)
        self.recipient_decrypt_button = ttk.Button(
            action_row,
            text="解密领取并保存…",
            style="Primary.TButton",
            command=self._decrypt_selected_package,
        )
        self.recipient_decrypt_button.grid(row=0, column=0, sticky="w")
        ttk.Label(
            action_row,
            text="先导入自己的密钥并选择密文包；解密失败统一提示，不覆盖已有文件。",
            style="Muted.TLabel",
        ).grid(row=0, column=1, sticky="w", padx=(10, 0))

        followup = ttk.Frame(action_row)
        followup.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        followup.grid_columnconfigure(0, weight=1)
        ttk.Label(
            followup,
            textvariable=self.received_result_var,
            style="Muted.TLabel", width=1,
            wraplength=760,
            justify="left",
        ).grid(row=0, column=0, columnspan=3, sticky="ew")
        self.register_receipt_button = ttk.Button(
            followup,
            text="验证并登记…",
            command=self._register_decrypted_file,
        )
        self.register_receipt_button.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.open_location_button = ttk.Button(
            followup,
            text="打开文件位置",
            command=self._open_decrypted_location,
        )
        self.open_location_button.grid(row=1, column=1, padx=(8, 0), pady=(8, 0))
        self.receipt_button = ttk.Button(
            followup,
            text="生成签收回执…",
            command=self._issue_receipt,
        )
        self.receipt_button.grid(row=1, column=2, padx=(8, 0), pady=(8, 0))
        ttk.Label(
            followup,
            text=(
                "签收回执由接收者主动生成并保存，仅表示已成功解密并验证该 v2 包；"
                "不代表已阅读，也不是可信时间戳，不会自动发送。"
            ),
            style="Muted.TLabel",
            wraplength=760,
            justify="left",
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(6, 0))

    # ----------------------------------------------------------- 可信公钥

    def _build_trust_tab(self) -> None:
        tab = self._make_scroll_tab("可信公钥")
        tab.grid_columnconfigure(0, weight=1)

        info = ttk.Frame(tab)
        info.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        info.grid_columnconfigure(0, weight=1)
        self.trust_info_label = self._clamped_wrap_label(
            info,
            max_pixels=920,
            text=(
                "本页只管理公开验签公钥：AA 公钥用于验证已签名公开参数，发送者公钥"
                "用于验证 v2 密文包，接收者签收公钥用于验证 .cfvreceipt 回执。"
                "导入前应通过独立可信渠道核对指纹；程序不会自动信任密文包或回执中"
                "自述的公钥。"
            ),
            style="DialogMeta.TLabel",
        )
        self.trust_info_label.grid(row=0, column=0, sticky="ew")
        self.trust_fingerprint_label = self._clamped_wrap_label(
            info,
            max_pixels=920,
            textvariable=self.settings_trust_var,
            style="Muted.Card.TLabel",
        )
        self.trust_fingerprint_label.grid(row=1, column=0, sticky="ew", pady=(4, 0))

        tree_card = ttk.LabelFrame(tab, text=" 已登记可信公钥 ", padding=theme.dp(self.top, 24))
        tree_card.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        tree_card.grid_columnconfigure(0, weight=1)
        top_row = ttk.Frame(tree_card, style="Card.TFrame")
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)
        ttk.Label(
            top_row,
            textvariable=self.trust_status_var,
            style="Muted.Card.TLabel",
        ).grid(row=0, column=0, sticky="w")
        self.refresh_trust_button = ttk.Button(
            top_row,
            text="刷新",
            command=self._refresh_trust_view,
        )
        self.refresh_trust_button.grid(row=0, column=1, sticky="e", padx=(8, 0))
        self.revoke_trust_button = ttk.Button(
            top_row,
            text="撤销所选信任",
            command=self._revoke_selected_trust,
        )
        self.revoke_trust_button.grid(row=0, column=2, sticky="e", padx=(8, 0))

        tree_frame = ttk.Frame(tree_card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tree_frame.grid_columnconfigure(0, weight=1)
        trust_columns = ("role", "label", "fingerprint", "status", "added_at")
        self.trust_tree = ttk.Treeview(
            tree_frame,
            columns=trust_columns,
            show="headings",
            height=9,
            selectmode="browse",
        )
        trust_headings = {
            "role": "角色",
            "label": "标签",
            "fingerprint": "公钥指纹",
            "status": "状态",
            "added_at": "登记时间",
        }
        trust_widths = {
            "role": 80,
            "label": 180,
            "fingerprint": 520,
            "status": 90,
            "added_at": 150,
        }
        for column in trust_columns:
            self.trust_tree.heading(column, text=trust_headings[column])
            self.trust_tree.column(
                column,
                width=trust_widths[column],
                minwidth=70,
                anchor="w",
                stretch=column in {"label", "fingerprint"},
            )
        self.trust_tree.grid(row=0, column=0, sticky="nsew")
        trust_scroll = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.trust_tree.yview
        )
        trust_scroll.grid(row=0, column=1, sticky="ns")
        self.trust_tree.configure(yscrollcommand=trust_scroll.set)
        horizontal = ttk.Scrollbar(self.trust_tree.master, orient="horizontal", command=self.trust_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.trust_tree.configure(xscrollcommand=horizontal.set)
        self.trust_tree.bind("<<TreeviewSelect>>", self._on_trust_select)

        import_row = ttk.Frame(tab)
        import_row.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        self.import_aa_public_button = ttk.Button(
            import_row,
            text="导入 AA 验签公钥…",
            command=lambda: self._import_trusted_key("aa"),
        )
        self.import_aa_public_button.grid(row=0, column=0)
        self.import_sender_public_button = ttk.Button(
            import_row,
            text="导入发送者公钥…",
            command=lambda: self._import_trusted_key("sender"),
        )
        self.import_sender_public_button.grid(row=0, column=1, padx=(8, 0))
        self.import_recipient_public_button = ttk.Button(
            import_row,
            text="导入接收者签收公钥…",
            command=lambda: self._import_trusted_key("recipient"),
        )
        self.import_recipient_public_button.grid(row=0, column=2, padx=(8, 0))
        # 最小窗口宽度下把说明移到按钮下方，避免文字列超出可滚动区域。
        self.trust_import_note = ttk.Label(
            import_row,
            text=(
                "接收者签收公钥须从接收者另行交付的公钥文件导入；"
                "不要仅凭回执或邮件中的自述信息直接信任。"
            ),
            style="Muted.TLabel",
            wraplength=430,
            justify="left",
        )
        self.trust_import_note.grid(
            row=1, column=0, columnspan=4, sticky="w", pady=(6, 0)
        )

        signed_card = ttk.LabelFrame(tab, text=" AA 公开参数签名与导入 ", padding=theme.dp(self.top, 24))
        signed_card.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        signed_card.grid_columnconfigure(0, weight=1)
        signed_buttons = ttk.Frame(signed_card, style="Card.TFrame")
        signed_buttons.grid(row=0, column=0, sticky="ew")
        self.export_aa_public_button = ttk.Button(
            signed_buttons,
            text="导出本机 AA 验签公钥…",
            command=self._export_aa_public_key,
        )
        self.export_aa_public_button.grid(row=0, column=0)
        self.export_signed_params_button = ttk.Button(
            signed_buttons,
            text="导出已签名公开参数…",
            command=self._export_signed_public_parameters,
        )
        self.export_signed_params_button.grid(row=0, column=1, padx=(8, 0))
        self.import_signed_params_button = ttk.Button(
            signed_buttons,
            text="导入已签名公开参数…",
            command=self._import_signed_public_parameters,
        )
        self.import_signed_params_button.grid(row=0, column=2, padx=(8, 0))
        signed_buttons.bind(
            "<Configure>",
            lambda event: self._layout_signed_buttons(event.width),
        )
        self.trust_signed_flow_label = self._clamped_wrap_label(
            signed_card,
            max_pixels=900,
            text=(
                "发送者端流程：先导入 AA 验签公钥并核对指纹，再导入 public-parameters.json。"
                "仅拥有 pk.json/schema.json 的旧数据目录仍可使用，但会明确标为旧版未认证。"
            ),
            style="Muted.Card.TLabel",
        )
        self.trust_signed_flow_label.grid(
            row=1, column=0, sticky="ew", pady=(8, 0)
        )

    # ----------------------------------------------------------- 分发历史

    def _build_history_tab(self) -> None:
        tab = self._make_scroll_tab("分发历史")
        tab.grid_columnconfigure(0, weight=1)
        ttk.Label(
            tab,
            text=(
                "本地发件/收件历史只记录包 ID、业务状态和引用登记编号，"
                "不保存文件路径、属性值或明文内容。"
            ),
            style="DialogMeta.TLabel",
            wraplength=920,
            justify="left",
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        card = ttk.LabelFrame(tab, text=" 本机分发记录 ", padding=theme.dp(self.top, 24))
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        top_row = ttk.Frame(card, style="Card.TFrame")
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)
        ttk.Label(
            top_row,
            textvariable=self.history_status_var,
            style="Muted.Card.TLabel",
        ).grid(row=0, column=0, sticky="w")
        self.import_receipt_button = ttk.Button(
            top_row,
            text="导入签收回执…",
            command=self._import_receipt,
        )
        self.import_receipt_button.grid(row=0, column=1, sticky="e", padx=(8, 0))
        self.refresh_history_button = ttk.Button(
            top_row,
            text="刷新",
            command=self._refresh_history_view,
        )
        self.refresh_history_button.grid(row=0, column=2, sticky="e", padx=(8, 0))
        tree_frame = ttk.Frame(card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tree_frame.grid_columnconfigure(0, weight=1)
        history_columns = (
            "occurred_at",
            "direction",
            "package_id",
            "state",
            "registration_id",
        )
        self.history_tree = ttk.Treeview(
            tree_frame,
            columns=history_columns,
            show="headings",
            height=12,
            selectmode="browse",
        )
        history_headings = {
            "occurred_at": "时间",
            "direction": "方向",
            "package_id": "包标识",
            "state": "业务状态",
            "registration_id": "引用登记编号",
        }
        history_widths = {
            "occurred_at": 160,
            "direction": 70,
            "package_id": 340,
            "state": 110,
            "registration_id": 120,
        }
        for column in history_columns:
            self.history_tree.heading(column, text=history_headings[column])
            self.history_tree.column(
                column,
                width=history_widths[column],
                minwidth=70,
                anchor="w",
                stretch=column == "package_id",
            )
        self.history_tree.grid(row=0, column=0, sticky="nsew")
        history_scroll = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.history_tree.yview
        )
        history_scroll.grid(row=0, column=1, sticky="ns")
        self.history_tree.configure(yscrollcommand=history_scroll.set)
        horizontal = ttk.Scrollbar(self.history_tree.master, orient="horizontal", command=self.history_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.history_tree.configure(xscrollcommand=horizontal.set)

        receipts_card = ttk.LabelFrame(tab, text=" 已验证的签收回执 ", padding=theme.dp(self.top, 24))
        receipts_card.grid(row=2, column=0, sticky="nsew", pady=(10, 0))
        receipts_card.grid_columnconfigure(0, weight=1)
        ttk.Label(
            receipts_card,
            textvariable=self.receipt_status_var,
            style="Muted.Card.TLabel",
        ).grid(row=0, column=0, sticky="w")
        receipts_tree_frame = ttk.Frame(receipts_card, style="Card.TFrame")
        receipts_tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        receipts_tree_frame.grid_columnconfigure(0, weight=1)
        receipt_columns = (
            "receipt_id",
            "package_id",
            "recipient_key_id",
            "declared_at",
            "imported_at",
        )
        self.receipt_tree = ttk.Treeview(
            receipts_tree_frame,
            columns=receipt_columns,
            show="headings",
            height=8,
            selectmode="browse",
        )
        receipt_headings = {
            "receipt_id": "回执编号",
            "package_id": "密文包 ID",
            "recipient_key_id": "接收者签收公钥指纹",
            "declared_at": "声明签收时间",
            "imported_at": "本地导入时间",
        }
        receipt_widths = {
            "receipt_id": 260,
            "package_id": 280,
            "recipient_key_id": 460,
            "declared_at": 180,
            "imported_at": 160,
        }
        for column in receipt_columns:
            self.receipt_tree.heading(column, text=receipt_headings[column])
            self.receipt_tree.column(
                column,
                width=receipt_widths[column],
                minwidth=90,
                anchor="w",
                stretch=column in {"package_id", "recipient_key_id"},
            )
        self.receipt_tree.grid(row=0, column=0, sticky="nsew")
        receipt_scroll = ttk.Scrollbar(
            receipts_tree_frame,
            orient="vertical",
            command=self.receipt_tree.yview,
        )
        receipt_scroll.grid(row=0, column=1, sticky="ns")
        self.receipt_tree.configure(yscrollcommand=receipt_scroll.set)
        horizontal = ttk.Scrollbar(self.receipt_tree.master, orient="horizontal", command=self.receipt_tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.receipt_tree.configure(xscrollcommand=horizontal.set)

    # --------------------------------------------------------- 设置与帮助

    def _build_settings_tab(self) -> None:
        tab = self._make_scroll_tab("设置/帮助")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        distribution_card = ttk.LabelFrame(tab, text=" 共享分发目录 ", padding=theme.dp(self.top, 24))
        distribution_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        distribution_card.grid_columnconfigure(0, weight=1)
        ttk.Entry(
            distribution_card,
            textvariable=self.distribution_var,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew")
        self.settings_choose_dist_button = ttk.Button(
            distribution_card,
            text="选择目录…",
            command=self._choose_distribution_dir,
        )
        self.settings_choose_dist_button.grid(row=0, column=1, padx=(8, 0))
        ttk.Label(
            distribution_card,
            text="分发目录只保存 .cfvabe 密文包，不得放入 msk、接收者密钥或口令。",
            style="Muted.Card.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))

        info_card = ttk.LabelFrame(tab, text=" ABE 数据与公开参数 ", padding=theme.dp(self.top, 24))
        info_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        info_card.grid_columnconfigure(1, weight=1)
        info_rows = (
            ("系统参数指纹：", self.settings_params_var),
            ("属性字典版本：", self.settings_schema_var),
            ("公开参数信任：", self.settings_trust_var),
            ("ABE 数据目录：", self.settings_abe_dir_var),
            ("接收者密钥目录：", self.settings_keys_dir_var),
        )
        for row, (label, variable) in enumerate(info_rows):
            ttk.Label(info_card, text=label, style="Card.TLabel").grid(
                row=row, column=0, sticky="w", pady=(0 if row == 0 else 4, 0)
            )
            ttk.Label(
                info_card,
                textvariable=variable,
                style="Card.TLabel",
                wraplength=780,
                justify="left",
            ).grid(row=row, column=1, sticky="w", pady=(0 if row == 0 else 4, 0))
        public_actions = ttk.Frame(info_card, style="Card.TFrame")
        public_actions.grid(row=5, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.import_public_button = ttk.Button(
            public_actions,
            text="导入旧版未签名参数…",
            command=self._import_public_parameters,
        )
        self.import_public_button.grid(row=0, column=0)
        self.export_pk_button = ttk.Button(
            public_actions,
            text="导出公钥…",
            command=self._export_public_key,
        )
        self.export_pk_button.grid(row=0, column=1, padx=(8, 0))
        self.export_schema_button = ttk.Button(
            public_actions,
            text="导出属性字典…",
            command=self._export_schema,
        )
        self.export_schema_button.grid(row=0, column=2, padx=(8, 0))
        admin_actions = ttk.Frame(info_card, style="Card.TFrame")
        admin_actions.grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.backup_button = ttk.Button(
            admin_actions,
            text="备份 ABE 数据…",
            command=self._backup_abe,
        )
        self.backup_button.grid(row=0, column=0)
        self.restore_button = ttk.Button(
            admin_actions,
            text="从备份恢复…",
            command=self._restore_abe,
        )
        self.restore_button.grid(row=0, column=1, padx=(8, 0))
        self.audit_button = ttk.Button(
            admin_actions,
            text="查看审计记录…",
            command=self._show_audit,
        )
        self.audit_button.grid(row=0, column=2, padx=(8, 0))
        ttk.Label(
            info_card,
            text=(
                "发送者模式无需 msk：新版流程先在“可信公钥”页导入 AA 验签公钥，"
                "再导入已签名公开参数清单；旧版 pk.json/schema.json 仍可导入，"
                "但会明确标为旧版未认证。"
            ),
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=7, column=0, columnspan=2, sticky="w", pady=(8, 0))

        help_card = ttk.LabelFrame(tab, text=" 已知限制与安全提醒 ", padding=theme.dp(self.top, 24))
        help_card.grid(row=2, column=0, sticky="nsew")
        help_card.grid_rowconfigure(0, weight=1)
        help_card.grid_columnconfigure(0, weight=1)
        self.help_text = tk.Text(
            help_card,
            wrap="word",
            height=10,
            bg=theme.CARD,
            fg=theme.INK,
            font=(self.family, 10),
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=6,
            cursor="arrow",
        )
        self.help_text.grid(row=0, column=0, sticky="nsew")
        self.help_text.insert(
            "1.0",
            "1. 发送条件为“每个属性维度选择具体值或不限”的合取条件，"
            "不支持同维度多值 OR、任意 AND/OR 布尔策略和否定条件。\n"
            "2. v2 密文包提供发送者 RSA-PSS 签名，但首次出现的签名者公钥必须"
            "通过独立可信渠道核对后导入“可信公钥”；未登记的签名者默认拒绝，"
            "人工确认后仅能以“未曾信任”状态解密。旧版 v1 包未签名，不会显示为"
            "已认证。AA 会签发任意有效接收者密钥，不提供密钥动态撤销。\n"
            "3. 公开信息仅为文件显示名、受限属性名称和必要协议字段；"
            "属性值、文件内容、密钥等不公开。受限属性名称会暴露受限维度。\n"
            "4. msk、接收者密钥和口令不得放入分发目录；请将 ABE 数据目录"
            "和备份保存在受操作系统权限保护的位置。签名私钥由本机 OS 保管库"
            "保护，旧版未加密签名私钥须显式迁移。\n"
            "5. ABE 提供 IND-CPA 和密文匿名性，文件完整性由 AES-GCM 保护；"
            "不宣称 CCA 安全或全策略隐藏。\n"
            "6. BN254 约 100-bit 安全等级；课程演示可使用同一台电脑，"
            "真实多用户部署应使用不同的操作系统账户或设备。",
        )
        self.help_text.configure(state="disabled")

    # ----------------------------------------------------------- 状态刷新

    def _load_distribution_path(self) -> None:
        try:
            path = self.service.get_distribution_directory()
        except AppError:
            path = self.paths.distribution_dir
        self.distribution_var.set(str(path))

    def _refresh_system_state_sync(self, *, show_errors: bool) -> None:
        record = None
        error: Exception | None = None
        try:
            record = self.authority.system_record()
        except AppError as exc:
            error = exc
        self._system_exists = record is not None
        self._public_context = None
        if record is not None or self.authority.public_parameter_files_present():
            try:
                self._public_context = self.authority.load_public_context()
            except AppError as exc:
                error = exc
        if error is not None and show_errors:
            messagebox.showerror("ABE 系统错误", str(error), parent=self.top)

        self._update_system_labels()
        self._rebuild_recipient_attributes()
        self._rebuild_sender_conditions()
        self._load_issued_keys()
        self._update_control_states()

    def _update_system_labels(self) -> None:
        if self._system_exists:
            self.system_state_var.set("已初始化")
        elif self._public_context is not None:
            if self._public_context.trust_state == "aa_signed":
                self.system_state_var.set("仅公开参数（已签名验证）")
            else:
                self.system_state_var.set("仅公开参数（旧版未认证）")
        else:
            self.system_state_var.set("未初始化")
        if self._public_context is not None:
            context = self._public_context
            self.system_params_var.set(context.params_id)
            self.system_schema_var.set(str(context.schema.version))
            if self._system_exists:
                signer_hint = (
                    f"；AA 验签公钥指纹 {context.signer_key_id[:16]}…"
                    if context.signer_key_id
                    else "；AA 签名身份尚未生成"
                )
                self.sender_context_var.set(
                    f"ABE 系统可用：参数指纹 {context.params_id[:16]}…，"
                    f"属性字典版本 {context.schema.version}{signer_hint}"
                )
                self.settings_trust_var.set(
                    "本机属性权威系统"
                    + (
                        f"；AA 验签公钥指纹 {context.signer_key_id}"
                        if context.signer_key_id
                        else "；AA 签名身份尚未生成（首次导出签名参数时生成）"
                    )
                )
            elif context.trust_state == "aa_signed":
                self.sender_context_var.set(
                    f"公开参数可用（AA 签名已验证）：参数指纹 {context.params_id[:16]}…，"
                    f"属性字典版本 {context.schema.version}；签名者 "
                    f"{context.signer_key_id[:16]}…"
                )
                self.settings_trust_var.set(
                    f"AA 签名清单验证通过；签名者公钥指纹 {context.signer_key_id}；"
                    f"系统 ID {context.system_id}"
                )
            else:
                self.sender_context_var.set(
                    f"公开参数可用（旧版未签名，未认证 AA 来源）："
                    f"参数指纹 {context.params_id[:16]}…，"
                    f"属性字典版本 {context.schema.version}"
                )
                self.settings_trust_var.set(
                    "旧版未认证公开参数：只有 pk.json/schema.json，没有 AA 签名清单；"
                    "请通过可信渠道改用已签名公开参数。"
                )
            self.settings_params_var.set(context.params_id)
            self.settings_schema_var.set(str(context.schema.version))
        else:
            self.system_params_var.set("—")
            self.system_schema_var.set("—")
            self.sender_context_var.set(
                "ABE 系统尚未初始化，或公钥/属性字典不可用；"
                "请先到“属性权威”页初始化，或在设置页导入公开参数。"
            )
            self.settings_params_var.set("—")
            self.settings_schema_var.set("—")
            self.settings_trust_var.set("—")

    def _refresh_issued_keys(self) -> None:
        try:
            records = self.authority.list_issued_keys()
        except AppError:
            records = ()
        self.issued_tree.delete(*self.issued_tree.get_children())
        for record in records:
            status = "已签发" if record.status == "issued" else "历史"
            self.issued_tree.insert(
                "",
                "end",
                values=(
                    record.key_id,
                    record.recipient_id,
                    record.schema_version,
                    record.issued_at,
                    status,
                ),
            )
        if records:
            self.last_issued_var.set(
                f"当前共 {len(records)} 条本机签发记录。"
            )
        else:
            self.last_issued_var.set("尚未签发接收者密钥。")

    def _load_issued_keys(self) -> None:
        self._refresh_issued_keys()

    # --------------------------------------------------- 动态属性/条件控件

    @staticmethod
    def _free_label(base: str, schema: AttributeSchema) -> str:
        values = {value for dimension in schema.dimensions for value in dimension.values}
        candidate = base
        index = 0
        while candidate in values:
            index += 1
            candidate = f"{base}{index}"
        return candidate

    def _rebuild_recipient_attributes(self) -> None:
        for child in self.recipient_attrs_frame.winfo_children():
            child.destroy()
        self._recipient_attribute_vars = []
        if not self._system_exists or self._public_context is None:
            if self._public_context is not None:
                message = "当前仅有公开参数（发送者模式），不能签发接收者密钥。"
            else:
                message = "初始化 ABE 系统后显示属性维度。"
            ttk.Label(
                self.recipient_attrs_frame,
                text=message,
                style="Muted.Card.TLabel",
            ).grid(row=0, column=0, sticky="w")
            self._recipient_no_value_label = _NO_VALUE_BASE
            return
        schema = self._public_context.schema
        self._recipient_no_value_label = self._free_label(_NO_VALUE_BASE, schema)
        for row, dimension in enumerate(schema.dimensions):
            ttk.Label(
                self.recipient_attrs_frame,
                text=dimension.name,
                style="Card.TLabel",
            ).grid(row=row, column=0, sticky="w", pady=2)
            var = tk.StringVar(value=self._recipient_no_value_label)
            combo = ttk.Combobox(
                self.recipient_attrs_frame,
                textvariable=var,
                values=(self._recipient_no_value_label, *dimension.values),
                state="readonly",
                width=26,
            )
            combo.grid(row=row, column=1, sticky="w", padx=(8, 0), pady=2)
            combo.bind(
                "<<ComboboxSelected>>",
                lambda _event: self._update_control_states(),
            )
            self._recipient_attribute_vars.append((dimension.name, var))

    def _rebuild_sender_conditions(self) -> None:
        for child in self.sender_conditions_frame.winfo_children():
            child.destroy()
        self._sender_condition_vars = []
        if self._public_context is None:
            ttk.Label(
                self.sender_conditions_frame,
                text="初始化 ABE 系统后显示发送条件。",
                style="Muted.Card.TLabel",
            ).grid(row=0, column=0, sticky="w")
            self._sender_unrestricted_label = _UNRESTRICTED_BASE
            self._update_sender_preview()
            return
        schema = self._public_context.schema
        self._sender_unrestricted_label = self._free_label(_UNRESTRICTED_BASE, schema)
        for row, dimension in enumerate(schema.dimensions):
            ttk.Label(
                self.sender_conditions_frame,
                text=dimension.name,
                style="Card.TLabel",
            ).grid(row=row, column=0, sticky="w", pady=2)
            var = tk.StringVar(value=self._sender_unrestricted_label)
            combo = ttk.Combobox(
                self.sender_conditions_frame,
                textvariable=var,
                values=(self._sender_unrestricted_label, *dimension.values),
                state="readonly",
                width=26,
            )
            combo.grid(row=row, column=1, sticky="w", padx=(8, 0), pady=2)
            var.trace_add("write", lambda *_args: self._update_sender_preview())
            self._sender_condition_vars.append((dimension.name, var))
        self._update_sender_preview()

    def _update_sender_preview(self) -> None:
        if self._public_context is None:
            self.sender_preview_var.set("将公开的受限属性名称：（系统未初始化）")
            return
        names = [
            name
            for name, var in self._sender_condition_vars
            if var.get() != self._sender_unrestricted_label
        ]
        if names:
            self.sender_preview_var.set(
                "将公开的受限属性名称：" + "、".join(names)
            )
        else:
            self.sender_preview_var.set(
                "将公开的受限属性名称：（无；所有维度均为不限）"
            )

    def _current_sender_mapping(self) -> dict[str, str | None]:
        return {
            name: (
                None
                if var.get() == self._sender_unrestricted_label
                else var.get()
            )
            for name, var in self._sender_condition_vars
        }

    def _current_recipient_attributes(self) -> dict[str, str]:
        return {
            name: var.get()
            for name, var in self._recipient_attribute_vars
            if var.get() != self._recipient_no_value_label
        }

    # --------------------------------------------------------------- 按钮状态

    def _collect_buttons(self) -> None:
        self._all_buttons = []

        def walk(widget: tk.Misc) -> None:
            for child in widget.winfo_children():
                if isinstance(child, ttk.Button):
                    self._all_buttons.append(child)
                walk(child)

        walk(self.top)

    def _update_control_states(self) -> None:
        if not self._all_buttons:
            return
        for button in self._all_buttons:
            button.state(["!disabled"])
        if self._system_exists:
            self.init_button.state(["disabled"])
            self.import_public_button.state(["disabled"])
        elif self._public_context is not None:
            # 仅公开参数模式不能在同一数据目录初始化为 AA。
            self.init_button.state(["disabled"])
        if self._system_exists or self._public_context is not None:
            # 恢复只用于尚未初始化的数据目录；公开参数模式也不覆盖。
            self.restore_button.state(["disabled"])
        if not self._system_exists or self._public_context is None:
            self.verify_admin_button.state(["disabled"])
            self.issue_button.state(["disabled"])
            self.backup_button.state(["disabled"])
        if self._public_context is None:
            self.sender_publish_button.state(["disabled"])
            self.export_pk_button.state(["disabled"])
            self.export_schema_button.state(["disabled"])
        if not self.package_tree.selection():
            self.recipient_export_package_button.state(["disabled"])
        if self._recipient_key is None or not self.package_tree.selection():
            self.recipient_decrypt_button.state(["disabled"])
        if not self._system_exists:
            self.export_aa_public_button.state(["disabled"])
            self.export_signed_params_button.state(["disabled"])
        else:
            self.import_signed_params_button.state(["disabled"])
        if not self.trust_tree.selection():
            self.revoke_trust_button.state(["disabled"])
        if self._last_decrypted_result is None:
            self.open_location_button.state(["disabled"])
            self.register_receipt_button.state(["disabled"])
            self.receipt_button.state(["disabled"])
        else:
            if (
                self._last_decrypted_registered
                or self.register_receipt is None
                or self._busy
            ):
                self.register_receipt_button.state(["disabled"])
            receipt_result = self._last_decrypted_result
            if (
                getattr(receipt_result, "envelope_version", 0) != 2
                or getattr(receipt_result, "signature_status", "unsigned")
                not in {"trusted", "untrusted"}
                or not getattr(receipt_result, "signer_key_id", "")
                or getattr(self.service, "signer_provider", None) is None
                or self._busy
            ):
                self.receipt_button.state(["disabled"])
        if self._busy:
            for button in self._all_buttons:
                button.state(["disabled"])

    # --------------------------------------------------------------- 文件选择

    def _choose_schema_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择属性字典 JSON",
            filetypes=[("属性字典 JSON", "*.json"), ("所有文件", "*.*")],
        )
        if chosen:
            self.schema_file_var.set(chosen)

    def _set_sender_prefill(
        self,
        source: str | Path,
        registration_id: int | None = None,
        *,
        source_verify_path: Callable[[int, Path], Any] | None = None,
        temporary: bool = False,
    ) -> None:
        path = Path(source)
        self._release_temporary_source(replacement=path)
        self._sender_file_path = path
        self.sender_file_var.set(str(path))
        self.public_name_var.set("")
        self._sender_source_registration_id = registration_id
        self.source_verify_path = source_verify_path if registration_id is not None else None
        self._temporary_source_path = path if temporary else None
        if registration_id is not None:
            suffix = (
                "历史快照临时副本；发布前会再次核对"
                if temporary
                else "发布前会再次核对当前文件"
            )
            self.sender_source_var.set(
                f"来源登记：登记编号 {registration_id}（{suffix}）"
            )
        else:
            self.sender_source_var.set("来源登记：未指定（手动选择文件）")
        self.status_var.set("已从登记记录预填发送文件。" if registration_id is not None else "已选择待发布文件。")
        self._update_control_states()

    def _release_temporary_source(
        self,
        *,
        replacement: Path | None = None,
    ) -> None:
        temp = self._temporary_source_path
        if temp is None:
            return
        if replacement is not None:
            try:
                if Path(replacement).resolve() == temp.resolve():
                    return
            except (OSError, RuntimeError):
                pass
        self._temporary_source_path = None
        self.source_verify_path = None
        try:
            temp.unlink()
        except OSError:
            pass

    def _choose_sender_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择需要发布的文件",
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            return
        chosen_path = Path(chosen)
        self._release_temporary_source(replacement=chosen_path)
        self._sender_file_path = chosen_path
        self.sender_file_var.set(chosen)
        self.public_name_var.set("")
        self._sender_source_registration_id = None
        self.source_verify_path = None
        self.sender_source_var.set("来源登记：未指定（手动选择文件）")
        self.status_var.set("已选择待发布文件。")
        self._update_control_states()

    def _choose_distribution_dir(self) -> None:
        current = Path(self.distribution_var.get() or str(self.paths.distribution_dir))
        initial = str(current if current.is_dir() else self.paths.data_dir)
        chosen = filedialog.askdirectory(
            parent=self.top,
            title="选择共享分发目录",
            initialdir=initial,
        )
        if not chosen:
            return
        try:
            target = self.service.set_distribution_directory(chosen)
        except AppError as exc:
            messagebox.showerror("设置分发目录失败", str(exc), parent=self.top)
            return
        self.distribution_var.set(str(target))
        self._clear_packages("分发目录已更改，请刷新公开列表。")
        self.status_var.set(f"分发目录：{target}")

    def _choose_recipient_key_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择接收者密钥文件",
            filetypes=[("ABE 接收者密钥", "*.cfvakey"), ("所有文件", "*.*")],
        )
        if chosen:
            self._recipient_key_file_path = Path(chosen)
            self.recipient_key_file_var.set(chosen)

    # ----------------------------------------------------------- 后台线程

    def _run_operation(
        self,
        label: str,
        task: TaskCallback,
        on_success: Callable[[Any], None],
    ) -> None:
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "请等待当前操作完成后再进行下一步操作。",
                parent=self.top,
            )
            return
        self._busy = True
        self.top.configure(cursor="watch")
        self.progress_bar.configure(maximum=1, value=0)
        self.status_var.set(label)
        queue: queue_module.Queue = queue_module.Queue()

        def progress(stage: str, done: int, total: int) -> None:
            queue.put(("progress", (stage, done, total)))

        def runner() -> None:
            try:
                result = task(progress)
            except Exception as exc:  # noqa: BLE001 - 完整异常转交主线程处理
                queue.put(("error", exc))
            else:
                queue.put(("success", result))

        self._progress_queue = queue
        self._operation_on_success = on_success
        self._update_control_states()
        threading.Thread(
            target=runner,
            name="cfv-abe-worker",
            daemon=True,
        ).start()
        self.top.after(50, self._poll_operation)

    def _poll_operation(self) -> None:
        if not self._busy or self._progress_queue is None:
            return
        queue = self._progress_queue
        on_success = self._operation_on_success
        try:
            while True:
                kind, payload = queue.get_nowait()
                if kind == "progress":
                    self._show_progress(*payload)
                elif kind == "success":
                    self._finish_operation()
                    if on_success is not None:
                        try:
                            on_success(payload)
                        except Exception as exc:  # noqa: BLE001
                            self._show_unexpected("更新界面", exc)
                    return
                elif kind == "error":
                    self._finish_operation()
                    self._show_operation_error(payload)
                    return
        except queue_module.Empty:
            pass
        if self.top.winfo_exists():
            self.top.after(50, self._poll_operation)

    def _finish_operation(self) -> None:
        self._busy = False
        self._progress_queue = None
        self._operation_on_success = None
        self.top.configure(cursor="")
        self.progress_bar.configure(maximum=1, value=0)
        self.status_var.set("操作完成")
        self._update_control_states()

    def _show_progress(self, stage: str, done: int, total: int) -> None:
        if total and total > 0:
            self.progress_bar.configure(maximum=total, value=min(max(done, 0), total))
            self.status_var.set(f"{stage}（{done}/{total}）")
        else:
            self.status_var.set(stage)

    def _show_operation_error(self, exc: Exception) -> None:
        self.status_var.set("操作失败")
        if isinstance(exc, (AppError, OSError)):
            messagebox.showerror("操作失败", str(exc), parent=self.top)
        else:
            traceback.print_exc()
            messagebox.showerror(
                "操作失败",
                f"发生意外错误（{type(exc).__name__}），本次操作未完成。",
                parent=self.top,
            )

    def _show_unexpected(self, action: str, exc: Exception) -> None:
        traceback.print_exc()
        messagebox.showerror(
            f"{action}失败",
            f"{action}时发生意外错误（{type(exc).__name__}）。",
            parent=self.top,
        )

    def _warn_audit(self, result: Any) -> None:
        warnings: list[str] = []
        if not bool(getattr(result, "audit_saved", True)):
            warnings.append(
                "本地审计记录未保存："
                + (
                    getattr(result, "audit_error", "")
                    or "本次主操作已完成，但审计记录写入失败。"
                )
            )
        if not bool(getattr(result, "history_saved", True)):
            warnings.append(
                "本地分发历史未保存："
                + (
                    getattr(result, "history_error", "")
                    or "本次主操作已完成，但分发历史写入失败。"
                )
            )
        if not warnings:
            return
        messagebox.showwarning(
            "本地记录未完整保存",
            "\n\n".join(warnings),
            parent=self.top,
        )

    # ------------------------------------------------------- 属性权威操作

    def _initialize_system(self) -> None:
        if self._system_exists or self._public_context is not None:
            messagebox.showinfo(
                "不能重复初始化",
                "当前数据目录已有 ABE 系统或公开参数，不能再次初始化。",
                parent=self.top,
            )
            return
        password = self.admin_password_var.get()
        schema_path = self.schema_file_var.get().strip()
        if not password:
            messagebox.showinfo("缺少口令", "请输入管理员口令。", parent=self.top)
            return

        def task(_progress: ProgressCallback):
            schema = AttributeSchema.load(schema_path) if schema_path else None
            return self.authority.initialize(password, schema=schema)

        def done(result) -> None:
            self.schema_file_var.set("")
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set("ABE 系统初始化完成。")
            messagebox.showinfo(
                "初始化成功",
                "ABE 属性权威系统已初始化。\n\n"
                f"参数指纹：{result.context.params_id}\n"
                f"属性字典版本：{result.context.schema.version}\n"
                f"数据目录：{self.paths.abe_data_dir}",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在初始化 ABE 系统…", task, done)

    def _refresh_system_state_from_files(self) -> None:
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "请等待当前操作完成后再刷新系统状态。",
                parent=self.top,
            )
            return
        self._refresh_system_state_sync(show_errors=True)
        self.status_var.set("ABE 系统状态已刷新。")

    def _verify_admin_password(self) -> None:
        if not self._system_exists:
            messagebox.showinfo(
                "没有属性权威系统",
                "当前数据目录没有 ABE 属性权威系统。",
                parent=self.top,
            )
            return
        password = self.admin_password_var.get()
        if not password:
            messagebox.showinfo("缺少口令", "请输入管理员口令。", parent=self.top)
            return

        def task(_progress: ProgressCallback):
            self.authority.unlock_master_secret(password)
            return True

        def done(_result) -> None:
            self.status_var.set("管理员口令验证通过。")
            messagebox.showinfo("口令正确", "管理员口令可以解锁主私钥。", parent=self.top)

        self._run_operation("正在验证管理员口令…", task, done)

    def _issue_recipient_key(self) -> None:
        if not self._system_exists or self._public_context is None:
            messagebox.showinfo(
                "系统未就绪",
                "只有属性权威数据目录才能签发接收者密钥。",
                parent=self.top,
            )
            return
        recipient_id = self.recipient_id_var.get().strip()
        admin_password = self.admin_password_var.get()
        export_password = self.export_password_var.get()
        if not recipient_id:
            messagebox.showinfo("缺少接收者", "请输入接收者伪标识。", parent=self.top)
            return
        if not admin_password:
            messagebox.showinfo("缺少口令", "请输入管理员口令。", parent=self.top)
            return
        if not export_password:
            messagebox.showinfo(
                "缺少口令",
                "请输入接收者密钥导入口令。",
                parent=self.top,
            )
            return
        attributes = self._current_recipient_attributes()
        initial_dir = (
            self.paths.abe_keys_dir
            if self.paths.abe_keys_dir.is_dir()
            else self.paths.abe_data_dir
        )
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="保存接收者密钥文件",
            initialdir=str(initial_dir),
            initialfile=hybrid.sanitize_file_name(
                f"{recipient_id}.cfvakey"
            ),
            defaultextension=".cfvakey",
            filetypes=[("ABE 接收者密钥", "*.cfvakey"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists():
            messagebox.showwarning(
                "文件已存在",
                "为避免覆盖已有密钥文件，请选择新的保存路径。",
                parent=self.top,
            )
            return

        def task(_progress: ProgressCallback):
            return self.authority.issue_recipient_key(
                recipient_id,
                attributes,
                admin_password,
                export_password,
                output_path=target,
            )

        def done(result) -> None:
            self.export_password_var.set("")
            self._refresh_issued_keys()
            self.last_issued_var.set(
                f"最近签发的密钥：{result.key_file_path}"
                f"（本机共 {len(self.issued_tree.get_children())} 条记录）"
            )
            self.status_var.set("接收者密钥签发完成。")
            messagebox.showinfo(
                "签发成功",
                "接收者密钥已签发并导出。\n\n"
                f"接收者：{result.recipient_id}\n"
                f"密钥 ID：{result.key_id}\n"
                f"密钥文件：{result.key_file_path}\n\n"
                "请通过安全方式将密钥文件和导入口令交给接收者。",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在签发接收者密钥…", task, done)

    # ----------------------------------------------------------- 加密发布

    def _publish(self) -> None:
        if self._public_context is None:
            messagebox.showinfo(
                "系统未就绪",
                "请先由属性权威初始化 ABE 系统。",
                parent=self.top,
            )
            return
        if self._sender_file_path is None or not self._sender_file_path.is_file():
            messagebox.showinfo(
                "尚未选择文件",
                "请先点击“选择文件…”选择需要发布的文件。",
                parent=self.top,
            )
            return
        distribution = Path(self.distribution_var.get())
        if not distribution.is_dir():
            messagebox.showinfo(
                "分发目录不可用",
                "请先在设置或本页选择存在的共享分发目录。",
                parent=self.top,
            )
            return
        mapping = self._current_sender_mapping()
        try:
            condition = SenderCondition.from_mapping(
                self._public_context.schema,
                mapping,
            )
        except AppError as exc:
            messagebox.showerror("发送条件无效", str(exc), parent=self.top)
            return
        confirm_all = False
        if condition.all_unrestricted:
            confirm_all = messagebox.askyesno(
                "确认所有属性不限",
                "当前所有属性维度均为“不限”：任何持有有效接收者密钥的人都可以"
                "尝试解密该文件。\n\n是否继续发布？",
                parent=self.top,
            )
            if not confirm_all:
                return
        file_path = self._sender_file_path
        source_registration_id = self._sender_source_registration_id
        public_display_name = self.public_name_var.get().strip() or None

        def task(progress: ProgressCallback):
            if source_registration_id is not None:
                if self.source_verify_path is not None:
                    outcome = self.source_verify_path(
                        source_registration_id,
                        file_path,
                    )
                elif self.verify_registration is not None:
                    outcome = self.verify_registration(source_registration_id)
                else:
                    raise ABEServiceError(
                        "来源登记校验服务不可用，已阻止发布；请改从主窗口选择登记记录发起。"
                    )
                if (
                    outcome.content_result != "一致"
                    or outcome.signature_result != "通过"
                ):
                    raise ABEServiceError(
                        "来源登记当前文件的内容摘要或签名校验未通过，已阻止发布。"
                    )
            return self.service.publish(
                file_path,
                condition,
                distribution_dir=distribution,
                confirm_all_unrestricted=confirm_all,
                progress=progress,
                source_registration_id=source_registration_id,
                public_display_name=public_display_name,
            )

        def done(result) -> None:
            public_names = (
                "、".join(result.required_attribute_names)
                if result.required_attribute_names
                else "（无）"
            )
            if result.envelope_version == 2:
                signature_text = (
                    "v2 发送者签名包（RSA-PSS/SHA-256）"
                    + (
                        f"\n签名者公钥：{result.signer_key_id}"
                        if result.signer_key_id
                        else ""
                    )
                )
            else:
                signature_text = "v1 旧版未签名包"
            source_text = (
                f"\n来源登记编号：{result.source_registration_id}"
                if result.source_registration_id is not None
                else ""
            )
            original_name_text = (
                f"\n加密原文件名：{result.original_file_name}"
                if result.original_file_name
                and result.original_file_name != result.file_name
                else ""
            )
            self.status_var.set(f"密文包发布完成：{result.package_id}")
            messagebox.showinfo(
                "发布成功",
                "密文包已发布。\n\n"
                f"包 ID：{result.package_id}\n"
                f"公开文件名：{result.file_name}\n"
                f"公开受限属性：{public_names}\n"
                f"签名格式：{signature_text}"
                f"{source_text}{original_name_text}\n"
                f"包文件：{result.package_path}",
                parent=self.top,
            )
            self._warn_audit(result)
            self._refresh_history_view()

        self._run_operation("正在加密并发布文件…", task, done)

    # ----------------------------------------------------------- 领取解密

    def _import_recipient_key(self) -> None:
        if self._recipient_key_file_path is None or not self._recipient_key_file_path.is_file():
            messagebox.showinfo(
                "尚未选择密钥",
                "请先选择自己的 ABE 接收者密钥文件。",
                parent=self.top,
            )
            return
        password = self.recipient_key_password_var.get()
        if not password:
            messagebox.showinfo("缺少口令", "请输入密钥文件口令。", parent=self.top)
            return
        key_path = self._recipient_key_file_path

        def task(_progress: ProgressCallback):
            return keyfiles.load_recipient_key(key_path, password)

        def done(result) -> None:
            self._recipient_key = result
            self.recipient_key_password_var.set("")
            self.recipient_key_info_var.set(
                f"已解锁：接收者 {result.recipient_id}；密钥 ID {result.key_id[:12]}…；"
                f"属性字典版本 {result.schema_version}；"
                f"参数指纹 {result.params_id[:12]}…"
            )
            self.status_var.set("接收者密钥已解锁。")
            self._update_control_states()
            messagebox.showinfo(
                "密钥已解锁",
                "接收者密钥已解锁，可在“公开列表”中刷新并尝试解密。",
                parent=self.top,
            )

        self._run_operation("正在解锁接收者密钥…", task, done)

    def _refresh_packages(self) -> None:
        distribution = Path(self.distribution_var.get())
        if not distribution.is_dir():
            messagebox.showinfo(
                "分发目录不可用",
                "请先选择存在的共享分发目录。",
                parent=self.top,
            )
            return

        def task(_progress: ProgressCallback):
            return self.service.list_packages(distribution_dir=distribution)

        def done(result) -> None:
            self._display_packages(result)
            self._warn_audit(result)

        self._run_operation("正在扫描分发目录…", task, done)

    def _display_packages(self, result) -> None:
        self.package_tree.delete(*self.package_tree.get_children())
        self._package_by_iid = {}
        for index, package in enumerate(result.packages):
            iid = str(index)
            self._package_by_iid[iid] = package
            names = "、".join(package.required_attribute_names) or "（无）"
            auth_text = (
                "v2 带签名（解密时验签）"
                if package.envelope_version == 2
                else "v1 未签名旧版"
            )
            self.package_tree.insert(
                "",
                "end",
                iid=iid,
                values=(package.package_id, package.file_name, auth_text, names),
            )
        if result.packages:
            self.package_status_var.set(
                f"已发现 {len(result.packages)} 个结构可解析的密文包；"
                "签名与发送者信任将在解密时验证。"
            )
        else:
            self.package_status_var.set("暂无可解析的密文包。")
        if result.skipped_count:
            self.package_status_var.set(
                self.package_status_var.get()
                + f" 已跳过 {result.skipped_count} 个无法解析的文件。"
            )
        self.status_var.set(
            f"公开列表刷新完成：有效 {len(result.packages)} 个，"
            f"跳过 {result.skipped_count} 个。"
        )
        self._update_control_states()

    def _clear_packages(self, message: str) -> None:
        self.package_tree.delete(*self.package_tree.get_children())
        self._package_by_iid = {}
        self.package_status_var.set(message)
        self._update_control_states()

    def _import_packages(self) -> None:
        distribution = Path(self.distribution_var.get())
        if not distribution.is_dir():
            messagebox.showinfo(
                "分发目录不可用",
                "请先选择存在的共享分发目录。",
                parent=self.top,
            )
            return
        selected = filedialog.askopenfilenames(
            parent=self.top,
            title="选择要导入的密文包",
            filetypes=[("ABE 密文包", "*.cfvabe"), ("所有文件", "*.*")],
        )
        if not selected:
            return
        if isinstance(selected, str):
            source_paths = tuple(self.top.tk.splitlist(selected))
        else:
            source_paths = tuple(selected)

        def task(_progress: ProgressCallback):
            imported = []
            failures: list[tuple[str, str]] = []
            for source_path in source_paths:
                try:
                    imported.append(
                        self.service.import_package(
                            source_path,
                            distribution_dir=distribution,
                        )
                    )
                except Exception as exc:  # noqa: BLE001 - 单文件失败不影响其余文件
                    message = str(exc) or type(exc).__name__
                    failures.append((Path(source_path).name, message))
            return imported, failures

        def done(result) -> None:
            imported, failures = result
            audit_failures = [
                item.audit_error or "本地审计记录未保存。"
                for item in imported
                if not item.audit_saved
            ]
            lines = []
            if imported:
                lines.append(f"成功导入 {len(imported)} 个密文包。")
            if failures:
                lines.append(f"有 {len(failures)} 个密文包未导入：")
                for name, message in failures[:5]:
                    lines.append(f"· {name}：{message}")
                if len(failures) > 5:
                    lines.append(f"· 其余 {len(failures) - 5} 项从略。")
            text = "\n".join(lines)
            if imported and not failures:
                messagebox.showinfo("导入完成", text, parent=self.top)
            elif imported:
                messagebox.showwarning("部分导入完成", text, parent=self.top)
            else:
                messagebox.showerror("导入失败", text or "没有可导入的密文包。", parent=self.top)
            if audit_failures:
                messagebox.showwarning(
                    "审计记录未保存",
                    "部分密文包已经导入，但以下本地审计记录未保存：\n"
                    + "\n".join("· " + message for message in audit_failures[:5]),
                    parent=self.top,
                )
            self.status_var.set(
                f"密文包导入：成功 {len(imported)} 个，失败 {len(failures)} 个。"
            )
            if imported:
                self._refresh_packages()

        self._run_operation("正在导入密文包…", task, done)

    def _export_selected_package(self) -> None:
        selection = self.package_tree.selection()
        if not selection:
            messagebox.showinfo(
                "尚未选择密文包",
                "请先在公开列表中选择一个密文包。",
                parent=self.top,
            )
            return
        package = self._package_by_iid.get(selection[0])
        if package is None:
            return
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="导出所选密文包",
            initialfile=package.path.name,
            defaultextension=".cfvabe",
            filetypes=[("ABE 密文包", "*.cfvabe"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists():
            messagebox.showwarning(
                "文件已存在",
                "为避免覆盖，请选择新的导出路径。",
                parent=self.top,
            )
            return
        package_path = package.path

        def task(_progress: ProgressCallback):
            return self.service.export_package(package_path, target)

        def done(result) -> None:
            self.status_var.set(f"密文包已导出：{result.path}")
            messagebox.showinfo(
                "导出完成",
                f"密文包已导出：{result.path}",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在导出密文包…", task, done)

    def _on_package_select(self, _event: object = None) -> None:
        self._update_control_states()

    def _decrypt_selected_package(self) -> None:
        if self._recipient_key is None:
            messagebox.showinfo(
                "尚未解锁密钥",
                "请先导入并解锁自己的接收者密钥。",
                parent=self.top,
            )
            return
        selection = self.package_tree.selection()
        if not selection:
            messagebox.showinfo(
                "尚未选择密文包",
                "请先在公开列表中选择一个密文包。",
                parent=self.top,
            )
            return
        package = self._package_by_iid.get(selection[0])
        if package is None:
            return
        suggested = hybrid.sanitize_file_name(package.file_name)
        extension = Path(suggested).suffix
        output = filedialog.asksaveasfilename(
            parent=self.top,
            title="保存解密文件",
            initialfile=suggested,
            defaultextension=extension,
            filetypes=[("所有文件", "*.*")],
        )
        if not output:
            return
        output_path = Path(output)
        if output_path.exists():
            messagebox.showinfo(
                "输出文件已存在",
                "为避免覆盖已有文件，请选择新的输出文件名。",
                parent=self.top,
            )
            return
        self._start_decrypt(
            package.path,
            self._recipient_key,
            output_path,
            allow_untrusted_signer=False,
        )

    def _start_decrypt(
        self,
        package_path: Path,
        recipient_key: Any,
        output_path: Path,
        *,
        allow_untrusted_signer: bool,
    ) -> None:
        def task(progress: ProgressCallback):
            try:
                return self.service.decrypt(
                    package_path,
                    recipient_key,
                    output_path,
                    progress=progress,
                    allow_untrusted_signer=allow_untrusted_signer,
                )
            except UntrustedSignerError as exc:
                # 这是需要用户一次显式确认的“未知签名者”，不是一般解密失败。
                return exc

        def done(result) -> None:
            if isinstance(result, UntrustedSignerError):
                if self._strict_mode_enabled():
                    self.status_var.set("严格模式已开启，未信任签名者不能继续解密。")
                    messagebox.showerror(
                        "严格签名模式",
                        "当前已开启严格签名模式：发送者公钥未登记为可信联系人，"
                        "不能以“未曾信任”状态继续解密。\n\n"
                        f"签名者公钥指纹：{result.signer_key_id}\n\n"
                        "请先通过独立可信渠道导入并信任该发送者公钥。",
                        parent=self.top,
                    )
                    return
                if messagebox.askyesno(
                    "签名者尚未信任",
                    "密文包由以下公钥签名，但它尚未登记为可信发送者：\n\n"
                    f"{result.signer_key_id}\n\n"
                    "请通过独立可信渠道核对指纹。若暂不信任，可只对本次解密"
                    "以“未曾信任”状态继续；解密后不会自动将其加入可信联系人。\n\n"
                    "是否仅本次以“未曾信任”状态继续解密？",
                    parent=self.top,
                ):
                    self._start_decrypt(
                        package_path,
                        recipient_key,
                        output_path,
                        allow_untrusted_signer=True,
                    )
                else:
                    self.status_var.set("已取消解密：发送者公钥未曾信任。")
                return
            self._handle_decrypt_success(result)

        self._run_operation("正在解密领取文件…", task, done)

    def _strict_mode_enabled(self) -> bool:
        try:
            return self.service.require_signed_packages()
        except AppError:
            return False

    def _toggle_require_signed(self) -> None:
        required = bool(self.require_signed_var.get())
        try:
            audit_saved, audit_error = self.service.set_require_signed_packages(required)
        except AppError as exc:
            self.require_signed_var.set(not required)
            messagebox.showerror("设置失败", str(exc), parent=self.top)
            return
        self.status_var.set(
            "严格签名模式已开启：拒绝旧版未签名包和未信任签名者。"
            if required
            else "严格签名模式已关闭：旧版未签名包仍会显示未认证警告。"
        )
        if not audit_saved:
            messagebox.showwarning(
                "设置已保存但审计未保存",
                audit_error or "设置已生效，但本地审计记录未保存。",
                parent=self.top,
            )

    @staticmethod
    def _signature_status_text(result: Any) -> str:
        if result.signature_status == "trusted":
            return "发送者签名已验证，且公钥位于可信联系人中"
        if result.signature_status == "untrusted":
            return "发送者签名密码学有效，但公钥未曾信任（本次人工确认继续）"
        if result.signature_status == "unsigned":
            return "旧版 v1 密文包未签名，不能认证发送者身份"
        return "发送者签名状态未知"

    def _handle_decrypt_success(self, result: Any) -> None:
        self._last_decrypted_result = result
        self._last_decrypted_registered = False
        auth_text = self._signature_status_text(result)
        signer_text = (
            f"；签名者 {result.signer_key_id[:16]}…"
            if result.signer_key_id
            else ""
        )
        self.received_result_var.set(
            f"上次解密：{result.file_name}；{auth_text}{signer_text}；尚未登记。"
        )
        self.status_var.set(
            f"解密完成：{result.output_path}（{auth_text}）"
        )
        signature_detail = (
            f"签名状态：{auth_text}\n"
            + (f"签名者公钥：{result.signer_key_id}\n" if result.signer_key_id else "")
        )
        public_name_detail = (
            f"公开显示名：{result.public_file_name}\n"
            if result.public_file_name
            and result.public_file_name != result.file_name
            else ""
        )
        message = (
            "文件解密并保存成功。\n\n"
            f"保存位置：{result.output_path}\n"
            f"已验证原文件名：{result.file_name}\n"
            f"{public_name_detail}"
            f"原文件大小：{result.original_size} 字节\n"
            f"{signature_detail}"
            "如需纳入本地登记，请使用下方“验证并登记…”。"
        )
        if result.signature_status == "trusted":
            messagebox.showinfo("解密完成", message, parent=self.top)
        else:
            messagebox.showwarning("解密完成但发送者未认证", message, parent=self.top)
        self._warn_audit(result)
        self._update_control_states()
        self._refresh_history_view()

    def _issue_receipt(self) -> None:
        result = self._last_decrypted_result
        if result is None:
            messagebox.showinfo(
                "尚无解密结果",
                "请先成功解密并验证一个 v2 发送者签名包，再生成签收回执。",
                parent=self.top,
            )
            return
        if (
            getattr(result, "envelope_version", 0) != 2
            or getattr(result, "signature_status", "unsigned")
            not in {"trusted", "untrusted"}
            or not getattr(result, "signer_key_id", "")
        ):
            messagebox.showinfo(
                "不能生成签收回执",
                "只有带 v2 发送者签名的密文包才能生成签收回执；"
                "旧版 v1 未签名包没有发送者公钥指纹。",
                parent=self.top,
            )
            return
        suggested = f"{result.package_id}{receipts_module.RECEIPT_EXTENSION}"
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="保存数字签收回执",
            initialfile=suggested,
            defaultextension=receipts_module.RECEIPT_EXTENSION,
            filetypes=[
                ("数字签收回执", "*.cfvreceipt"),
                ("所有文件", "*.*"),
            ],
        )
        if not chosen:
            return
        target = Path(chosen)
        overwrite = target.exists()
        if overwrite and not messagebox.askyesno(
            "确认替换回执文件",
            "目标文件已存在。是否替换该回执文件？",
            parent=self.top,
        ):
            return
        result_snapshot = result

        def task(_progress: ProgressCallback):
            return self.service.issue_receipt_file(
                result_snapshot,
                target,
                overwrite=overwrite,
            )

        def done(issued) -> None:
            self._warn_audit(issued)
            self.status_var.set(
                "签收回执已生成；请由接收者主动交付给发送者。"
            )
            self.received_result_var.set(
                self.received_result_var.get()
                + f" 已生成签收回执 {issued.receipt.receipt_id[:16]}…。"
            )
            messagebox.showinfo(
                "签收回执已生成",
                "签收回执已保存。\n\n"
                f"回执编号：{issued.receipt.receipt_id}\n"
                f"密文包 ID：{issued.receipt.package_id}\n"
                f"接收者签收公钥指纹：{issued.receipt.recipient_key_id}\n"
                f"声明签收时间：{issued.receipt.declared_at}\n"
                f"保存位置：{issued.path}\n\n"
                "该回执不会自动发送；请通过你选择的渠道主动交付给发送者。"
                "发送者需要在导入前独立信任你这把签收公钥。\n\n"
                "回执仅表示你已成功解密并验证该包，不代表已阅读，"
                "也不是可信时间戳。",
                parent=self.top,
            )

        self._run_operation("正在生成签收回执…", task, done)

    def _register_decrypted_file(self) -> None:
        result = self._last_decrypted_result
        if result is None:
            messagebox.showinfo(
                "尚无解密结果",
                "请先成功解密一个密文包。",
                parent=self.top,
            )
            return
        if self.register_receipt is None:
            messagebox.showerror(
                "无法登记",
                "当前窗口未接入本地登记服务；请从主窗口重新打开 ABE 窗口再试。",
                parent=self.top,
            )
            return
        if self._last_decrypted_registered:
            messagebox.showinfo(
                "已经登记",
                "上次解密文件已经完成本地登记。",
                parent=self.top,
            )
            return
        if result.signature_status != "trusted":
            if not messagebox.askyesno(
                "发送者未认证",
                "该密文包未提供已信任的发送者签名。\n\n"
                "继续仅执行本机摘要校验并由当前用户本地签名登记；这不会把发送者"
                "标记为已认证。是否继续？",
                parent=self.top,
            ):
                return

        decrypted_result = result

        def task(progress: ProgressCallback):
            output_path = decrypted_result.output_path
            try:
                actual_size = output_path.stat().st_size
            except OSError as exc:
                raise ABEServiceError("解密文件已不存在或不可访问，无法登记。") from exc
            if actual_size != decrypted_result.original_size:
                raise ABEServiceError("解密文件大小与解密结果不一致，拒绝登记。")
            if sha256_file(output_path) != decrypted_result.sha256:
                raise ABEServiceError("解密文件摘要与解密结果不一致，拒绝登记。")
            registration = self.register_receipt(output_path)
            if registration is None:
                raise ABEServiceError("本地登记服务未返回登记记录。")
            history_saved, history_error = self.service.record_received_registration(
                decrypted_result.package_id,
                registration.id,
            )
            return registration, history_saved, history_error

        def done(result_tuple) -> None:
            registration, history_saved, history_error = result_tuple
            self._last_decrypted_registered = True
            self.received_result_var.set(
                f"上次解密：{decrypted_result.file_name}；"
                f"{self._signature_status_text(decrypted_result)}；"
                f"已登记，登记编号 {registration.id}。"
            )
            self.status_var.set(
                f"解密文件已验证并登记：登记编号 {registration.id}。"
            )
            if self.on_registration_created is not None:
                try:
                    self.on_registration_created(registration)
                except Exception as exc:  # noqa: BLE001
                    self._show_unexpected("刷新主窗口登记列表", exc)
            messagebox.showinfo(
                "登记完成",
                "解密文件已通过本机摘要校验，并由当前用户的本地签名密钥登记。\n\n"
                f"登记编号：{registration.id}\n"
                f"文件：{registration.file_name}\n"
                f"文件指纹：{registration.digest}\n\n"
                "该登记只证明接收者本机验证和签名，不改变发送者信任状态。",
                parent=self.top,
            )
            if not history_saved:
                messagebox.showwarning(
                    "分发历史未保存",
                    history_error or "本地登记已完成，但收件历史记录未保存。",
                    parent=self.top,
                )
            self._update_control_states()
            self._refresh_history_view()

        self._run_operation("正在校验摘要并登记解密文件…", task, done)

    def _open_decrypted_location(self) -> None:
        result = self._last_decrypted_result
        if result is None:
            return
        path = Path(result.output_path)
        if not path.exists():
            messagebox.showinfo(
                "文件不存在",
                "上次解密保存的文件已不存在或已被移动。",
                parent=self.top,
            )
            return
        try:
            if sys.platform == "win32":
                subprocess.Popen(["explorer", "/select,", str(path)])
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "-R", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path.parent)])
        except OSError as exc:
            messagebox.showerror(
                "无法打开文件位置",
                f"未能调用系统文件管理器：{exc}",
                parent=self.top,
            )

    # ----------------------------------------------------- 可信公钥与历史

    def _refresh_trust_view(self) -> None:
        try:
            records = self.service.list_trusted_public_keys()
        except AppError as exc:
            records = ()
            self.trust_status_var.set(f"读取可信公钥失败：{exc}")
        else:
            trusted_count = sum(
                1 for record in records if record.status == "trusted"
            )
            self.trust_status_var.set(
                f"本机共 {len(records)} 条可信公钥记录，其中 {trusted_count} 条处于可信状态。"
            )
        self.trust_tree.delete(*self.trust_tree.get_children())
        self._trust_records_by_iid = {}
        for index, record in enumerate(records):
            iid = str(index)
            self._trust_records_by_iid[iid] = record
            role_text = {
                "aa": "AA",
                "sender": "发送者",
                "recipient": "接收者",
            }.get(record.role, record.role)
            status_text = "可信" if record.status == "trusted" else "已撤销"
            self.trust_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    role_text,
                    record.label or "（未命名）",
                    record.key_id,
                    status_text,
                    record.added_at,
                ),
            )
        self._update_control_states()

    def _on_trust_select(self, _event: object = None) -> None:
        self._update_control_states()

    def _import_trusted_key(self, role: str) -> None:
        if role not in {"aa", "sender", "recipient"}:
            return
        role_text = {
            "aa": "AA 公开参数验签公钥",
            "sender": "发送者签名公钥",
            "recipient": "接收者签收公钥",
        }[role]
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title=f"选择{role_text} PEM 文件",
            filetypes=[("RSA 公钥 PEM", "*.pem"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        key_path = Path(chosen)
        try:
            key_id, _pem = read_public_key_file(key_path)
        except AppError as exc:
            messagebox.showerror("公钥文件无效", str(exc), parent=self.top)
            return
        if not messagebox.askyesno(
            "确认信任公钥",
            f"将登记以下公钥为{role_text}。\n\n"
            f"公钥指纹：\n{key_id}\n\n"
            "请先通过独立可信渠道核对上述指纹；不要仅凭密文包、回执或邮件中的"
            "自述信息决定信任。\n\n确认导入并信任？",
            parent=self.top,
        ):
            return
        label = {
            "aa": "AA 验签公钥：",
            "sender": "发送者：",
            "recipient": "接收者：",
        }[role] + key_path.stem

        def task(_progress: ProgressCallback):
            return self.service.import_trusted_public_key(
                key_path,
                role=role,
                label=label,
            )

        def done(record) -> None:
            self._refresh_trust_view()
            if role == "aa":
                self._refresh_system_state_sync(show_errors=True)
            self.status_var.set(
                f"已登记{role_text}：{record.key_id[:16]}…"
            )
            messagebox.showinfo(
                "可信公钥已登记",
                f"{role_text}已登记为可信。\n\n"
                f"标签：{record.label}\n"
                f"公钥指纹：{record.key_id}",
                parent=self.top,
            )

        self._run_operation(f"正在登记{role_text}…", task, done)

    def _revoke_selected_trust(self) -> None:
        selection = self.trust_tree.selection()
        if not selection:
            messagebox.showinfo(
                "尚未选择记录",
                "请先在可信公钥列表中选择要撤销信任的记录。",
                parent=self.top,
            )
            return
        record = self._trust_records_by_iid.get(selection[0])
        if record is None:
            return
        role_text = {
            "aa": "AA 验签公钥",
            "sender": "发送者公钥",
            "recipient": "接收者签收公钥",
        }.get(record.role, "签名公钥")
        if not messagebox.askyesno(
            "确认撤销信任",
            f"撤销后，该{role_text}将不再用于后续"
            + ("公开参数" if record.role == "aa" else "v2 密文包或签收回执")
            + "验证。\n\n"
            f"公钥指纹：{record.key_id}\n\n是否继续？",
            parent=self.top,
        ):
            return
        key_id = record.key_id
        role = record.role

        def task(_progress: ProgressCallback):
            self.service.revoke_trusted_public_key(key_id, role=role)

        def done(_result) -> None:
            self._refresh_trust_view()
            if role == "aa":
                self._refresh_system_state_sync(show_errors=True)
            self.status_var.set(f"已撤销信任：{key_id[:16]}…")
            messagebox.showinfo(
                "信任已撤销",
                f"已撤销该{role_text}的本地信任。",
                parent=self.top,
            )

        self._run_operation(f"正在撤销{role_text}信任…", task, done)

    def _refresh_history_view(self) -> None:
        try:
            records = self.service.list_distribution_history()
        except AppError as exc:
            records = ()
            self.history_status_var.set(f"读取分发历史失败：{exc}")
        else:
            self.history_status_var.set(
                f"共 {len(records)} 条记录；仅保留包 ID、方向、状态与登记引用。"
            )
        self.history_tree.delete(*self.history_tree.get_children())
        direction_labels = {"send": "发件", "receive": "收件"}
        state_labels = {
            "published": "已发布",
            "decrypted": "已解密",
            "registered": "已登记",
            "failed": "失败",
        }
        for record in records:
            self.history_tree.insert(
                "",
                "end",
                values=(
                    record.occurred_at,
                    direction_labels.get(record.direction, record.direction),
                    record.package_id,
                    state_labels.get(record.state, record.state),
                    (
                        str(record.registration_id)
                        if record.registration_id is not None
                        else "—"
                    ),
                ),
            )
        try:
            receipt_records = self.service.list_receipts()
        except AppError as exc:
            receipt_records = ()
            self.receipt_status_var.set(f"读取签收回执失败：{exc}")
        else:
            self.receipt_status_var.set(
                f"本机已导入 {len(receipt_records)} 份已验证签收回执；"
                "签收只表示接收者已生成回执，不代表已阅读或可信时间戳。"
            )
        self.receipt_tree.delete(*self.receipt_tree.get_children())
        for record in receipt_records:
            self.receipt_tree.insert(
                "",
                "end",
                values=(
                    record.receipt_id,
                    record.package_id,
                    record.recipient_key_id,
                    record.declared_at,
                    record.imported_at,
                ),
            )

    def _import_receipt(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="导入接收者数字签收回执",
            filetypes=[
                ("数字签收回执", "*.cfvreceipt"),
                ("所有文件", "*.*"),
            ],
        )
        if not chosen:
            return
        receipt_path = Path(chosen)

        def task(_progress: ProgressCallback):
            return self.service.import_receipt(receipt_path)

        def done(result) -> None:
            self._refresh_history_view()
            self._warn_audit(result)
            if result.duplicate:
                self.status_var.set("该签收回执此前已经导入。")
                messagebox.showinfo(
                    "签收回执已导入",
                    "该回执此前已导入并验证，本次没有重复写入记录。\n\n"
                    f"回执编号：{result.receipt.receipt_id}",
                    parent=self.top,
                )
                return
            self.status_var.set(
                f"签收回执验证并导入成功：{result.receipt.receipt_id[:16]}…"
            )
            metadata_text = (
                "已与本机发件记录交叉核对文件摘要和发送者公钥指纹。"
                if result.package_metadata_checked
                else "该包的本机发件记录缺少 0.4.0 摘要/发送者元数据，"
                "本次仅验证回执签名与接收者信任，未完成文件摘要交叉核对。"
            )
            messagebox.showinfo(
                "签收回执已验证并导入",
                "接收者签收回执已通过验证并写入本地签收状态。\n\n"
                f"回执编号：{result.receipt.receipt_id}\n"
                f"密文包 ID：{result.receipt.package_id}\n"
                f"发送者公钥指纹：{result.receipt.sender_key_id}\n"
                f"接收者签收公钥指纹：{result.receipt.recipient_key_id}\n"
                f"声明签收时间：{result.receipt.declared_at}\n\n"
                f"{metadata_text}\n\n"
                "签收仅表示接收者已生成该回执，不代表已阅读，也不是可信时间戳。",
                parent=self.top,
            )

        self._run_operation("正在验证并导入签收回执…", task, done)

    def _export_aa_public_key(self) -> None:
        if not self._system_exists:
            messagebox.showinfo(
                "没有属性权威系统",
                "只有属性权威数据目录可以导出 AA 验签公钥。",
                parent=self.top,
            )
            return
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="导出 AA 验签公钥",
            initialfile="aa-signing.pub.pem",
            defaultextension=".pem",
            filetypes=[("RSA 公钥 PEM", "*.pem"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        overwrite = target.exists()
        if overwrite and not messagebox.askyesno(
            "确认覆盖导出文件",
            "目标文件已存在。是否替换该导出文件？",
            parent=self.top,
        ):
            return

        def task(_progress: ProgressCallback):
            return self.authority.export_aa_signing_public_key(
                target, overwrite=overwrite
            )

        def done(path) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set(f"AA 验签公钥已导出：{path}")
            messagebox.showinfo(
                "导出完成",
                "AA 验签公钥已导出，请通过独立可信渠道交给发送者，"
                "并在导入时核对公钥指纹。",
                parent=self.top,
            )

        self._run_operation("正在导出 AA 验签公钥…", task, done)

    def _export_signed_public_parameters(self) -> None:
        if not self._system_exists:
            messagebox.showinfo(
                "没有属性权威系统",
                "只有属性权威数据目录可以签发已签名公开参数清单。",
                parent=self.top,
            )
            return
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="导出已签名公开参数",
            initialfile="public-parameters.json",
            defaultextension=".json",
            filetypes=[("AA 签名公开参数清单", "*.json"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        overwrite = target.exists()
        if overwrite and not messagebox.askyesno(
            "确认覆盖导出文件",
            "目标文件已存在。是否替换该导出文件？",
            parent=self.top,
        ):
            return

        def task(_progress: ProgressCallback):
            return self.authority.export_signed_public_parameters(
                target, overwrite=overwrite
            )

        def done(result) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set(f"已签名公开参数已导出：{result.manifest_path}")
            self._warn_audit(result)
            messagebox.showinfo(
                "导出完成",
                "AA 已签名公开参数清单已导出。\n\n"
                f"清单：{result.manifest_path}\n"
                f"AA 签名者指纹：{result.signer_key_id}\n"
                f"系统 ID：{result.system_id}\n\n"
                "请另行使用“导出本机 AA 验签公钥”并独立交付 AA 公钥；"
                "发送者必须先导入并核对 AA 公钥，再导入此清单。",
                parent=self.top,
            )

        self._run_operation("正在签名并导出公开参数…", task, done)

    def _import_signed_public_parameters(self) -> None:
        if self._system_exists:
            messagebox.showinfo(
                "已有属性权威系统",
                "当前数据目录已有 ABE 属性权威系统，不能降级为仅公开参数模式。",
                parent=self.top,
            )
            return
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择 AA 签名的公开参数清单（public-parameters.json）",
            filetypes=[("AA 签名公开参数清单", "*.json"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        manifest_path = Path(chosen)
        overwrite = (
            self.authority.public_parameter_files_present()
            or self.paths.abe_msk_path.exists()
        )
        if overwrite and not messagebox.askyesno(
            "确认替换公开参数",
            "当前数据目录已有公开参数或主私钥占位。导入将显式替换为已签名"
            "公开参数清单，旧版未认证标记不会继续沿用。\n\n是否继续？",
            parent=self.top,
        ):
            return

        def task(_progress: ProgressCallback):
            return self.authority.import_signed_public_parameters(
                manifest_path,
                overwrite=overwrite,
            )

        def done(context) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self._refresh_trust_view()
            self.status_var.set("AA 签名公开参数导入完成。")
            messagebox.showinfo(
                "导入完成",
                "AA 签名清单验证通过，已导入为发送者公开参数。\n\n"
                f"参数指纹：{context.params_id}\n"
                f"属性字典版本：{context.schema.version}\n"
                f"AA 签名者指纹：{context.signer_key_id}\n"
                f"系统 ID：{context.system_id}",
                parent=self.top,
            )
            self._warn_audit(context)

        self._run_operation("正在验证并导入 AA 签名公开参数…", task, done)

    # ------------------------------------------------------- 设置与维护

    def _import_public_parameters(self) -> None:
        if self._system_exists:
            messagebox.showinfo(
                "已有属性权威系统",
                "当前数据目录已有 ABE 属性权威系统，无需导入公开参数。",
                parent=self.top,
            )
            return
        pk_path = filedialog.askopenfilename(
            parent=self.top,
            title="选择 AA 导出的公钥文件（pk.json）",
            filetypes=[("ABE 公钥 JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not pk_path:
            return
        schema_path = filedialog.askopenfilename(
            parent=self.top,
            title="选择 AA 导出的属性字典文件（schema.json）",
            filetypes=[("ABE 属性字典 JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not schema_path:
            return
        overwrite = self.authority.public_parameter_files_present()
        if overwrite and not messagebox.askyesno(
            "确认替换公开参数",
            "当前数据目录已有公开参数、属性字典或已签名清单。旧版导入会替换"
            "这些文件并移除已签名清单标记，但不会生成或删除主私钥。\n\n"
            "旧版 pk.json/schema.json 不提供 AA 来源认证。是否继续？",
            parent=self.top,
        ):
            return

        def task(_progress: ProgressCallback):
            return self.authority.import_public_parameters(
                pk_path,
                schema_path,
                overwrite=overwrite,
            )

        def done(result) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set("ABE 公开参数导入完成。")
            messagebox.showinfo(
                "导入完成（旧版未认证）",
                "已导入旧版未签名 ABE 公开参数，当前为发送者模式，"
                "没有 AA 签名清单可用于认证参数来源。\n\n"
                f"参数指纹：{result.params_id}\n"
                f"属性字典版本：{result.schema.version}\n"
                "本数据目录不包含主私钥，不能签发接收者密钥。",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在导入 ABE 公开参数…", task, done)

    def _export_public_key(self) -> None:
        if self._public_context is None:
            messagebox.showinfo("系统未就绪", "请先初始化 ABE 系统。", parent=self.top)
            return
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="导出 ABE 公钥",
            initialfile="pk.json",
            defaultextension=".json",
            filetypes=[("ABE 公钥 JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists():
            messagebox.showwarning(
                "文件已存在",
                "为避免覆盖，请选择新的公钥文件路径。",
                parent=self.top,
            )
            return

        def task(_progress: ProgressCallback):
            return self.authority.export_public_key(target)

        def done(result) -> None:
            self.status_var.set("公钥导出完成。")
            messagebox.showinfo(
                "公钥已导出",
                f"公钥文件：{result}",
                parent=self.top,
            )

        self._run_operation("正在导出公钥…", task, done)

    def _export_schema(self) -> None:
        if self._public_context is None:
            messagebox.showinfo("系统未就绪", "请先初始化 ABE 系统。", parent=self.top)
            return
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="导出属性字典",
            initialfile="schema.json",
            defaultextension=".json",
            filetypes=[("ABE 属性字典 JSON", "*.json"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists():
            messagebox.showwarning(
                "文件已存在",
                "为避免覆盖，请选择新的属性字典文件路径。",
                parent=self.top,
            )
            return

        def task(_progress: ProgressCallback):
            return self.authority.export_schema(target)

        def done(result) -> None:
            self.status_var.set("属性字典导出完成。")
            messagebox.showinfo(
                "属性字典已导出",
                f"属性字典文件：{result}",
                parent=self.top,
            )

        self._run_operation("正在导出属性字典…", task, done)

    def _backup_abe(self) -> None:
        if not self._system_exists or self._public_context is None:
            messagebox.showinfo(
                "没有属性权威系统",
                "只有属性权威数据目录可以备份 ABE 系统。",
                parent=self.top,
            )
            return
        chosen = filedialog.askdirectory(
            parent=self.top,
            title="选择空文件夹保存 ABE 备份",
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists() and any(target.iterdir()):
            messagebox.showwarning(
                "备份目录非空",
                "请选择一个空文件夹保存 ABE 备份。",
                parent=self.top,
            )
            return

        def task(_progress: ProgressCallback):
            return self.authority.backup_to(target)

        def done(result) -> None:
            self.status_var.set("ABE 数据备份完成。")
            messagebox.showinfo(
                "备份完成",
                f"备份目录：{result.backup_dir}\n"
                "请妥善保存备份中的 msk.enc、pk.json 和接收者密钥文件。",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在备份 ABE 数据…", task, done)

    def _restore_abe(self) -> None:
        if self._system_exists or self._public_context is not None:
            messagebox.showinfo(
                "不能恢复",
                "恢复只适用于尚未初始化且没有公开参数的数据目录。",
                parent=self.top,
            )
            return
        chosen = filedialog.askdirectory(
            parent=self.top,
            title="选择 ABE 备份目录",
        )
        if not chosen:
            return
        admin_password = self.admin_password_var.get() or None
        if admin_password:
            password_note = (
                "当前“属性权威”页已填写管理员口令，恢复时会额外解锁并校验备份 msk。"
            )
        else:
            password_note = (
                "当前未填写管理员口令，恢复只做结构、公钥、字典和指纹检查，"
                "不会校验 msk 口令。"
            )
        if not messagebox.askyesno(
            "确认恢复",
            "恢复只会替换当前尚未初始化的 ABE 数据。\n\n"
            f"{password_note}\n\n是否继续？",
            parent=self.top,
        ):
            return
        backup_dir = Path(chosen)

        def task(_progress: ProgressCallback):
            return self.authority.restore_from(
                backup_dir,
                admin_password=admin_password,
            )

        def done(result) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set("ABE 备份恢复完成。")
            msk_note = (
                "管理员口令验证：通过，主私钥参数指纹一致。"
                if result.msk_verified
                else "管理员口令验证：未执行（仅完成结构与指纹检查）。"
            )
            messagebox.showinfo(
                "恢复完成",
                "ABE 备份已恢复。\n\n"
                f"参数指纹：{result.context.params_id}\n"
                f"属性字典版本：{result.context.schema.version}\n"
                f"{msk_note}",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在恢复 ABE 备份…", task, done)

    def _show_audit(self) -> None:
        try:
            events = self.store.list_audit_events(limit=500)
        except AppError as exc:
            messagebox.showerror("读取审计失败", str(exc), parent=self.top)
            return
        dialog = tk.Toplevel(self.top)
        dialog.title("ABE 本地审计记录（只读）")
        dialog.configure(bg=theme.BG)
        dialog.transient(self.top)
        theme.size_window(dialog, (860, 520), (620, 380), parent=self.top)
        ttk.Label(
            dialog,
            text="本地审计记录（只读）。仅包含事件、结果类别和包 ID，不含文件内容、属性值、密钥或口令。",
            style="DialogMeta.TLabel",
            wraplength=800,
            justify="left",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        frame = ttk.Frame(dialog, padding=(14, 0, 14, 12))
        frame.grid(row=1, column=0, sticky="nsew")
        dialog.grid_rowconfigure(1, weight=1)
        dialog.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        columns = ("time", "event", "package", "result", "error")
        tree = ttk.Treeview(frame, columns=columns, show="headings")
        headings = {
            "time": "时间",
            "event": "事件",
            "package": "包标识",
            "result": "结果类别",
            "error": "错误类别",
        }
        widths = {"time": 150, "event": 120, "package": 260, "result": 110, "error": 130}
        for column in columns:
            tree.heading(column, text=headings[column])
            tree.column(column, width=widths[column], anchor="w", stretch=column == "package")
        for event in events:
            tree.insert(
                "",
                "end",
                values=(
                    event.occurred_at,
                    event.event_type,
                    event.package_id or "—",
                    event.result_category,
                    event.error_category or "—",
                ),
            )
        tree.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scrollbar.set)

    # --------------------------------------------------------------- 关闭

    def _on_close(self) -> None:
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "请等待当前操作完成后再关闭 ABE 窗口。",
                parent=self.top,
            )
            return
        # 关闭前清空口令和已解锁密钥，避免对象继续被引用时残留明文。
        self._recipient_key = None
        self.admin_password_var.set("")
        self.export_password_var.set("")
        self.recipient_key_password_var.set("")
        self._recipient_key_file_path = None
        self._release_temporary_source()
        self.top.destroy()
