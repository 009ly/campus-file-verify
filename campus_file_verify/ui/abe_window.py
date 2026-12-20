"""ABE 安全分发窗口：属性权威、加密发布、领取解密、设置与帮助。"""

from __future__ import annotations

import queue as queue_module
import threading
import traceback
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from ..abe import hybrid, keyfiles
from ..abe.authority import AbePublicContext
from ..abe.schema import AttributeSchema, SenderCondition
from ..errors import AppError
from . import theme

ProgressCallback = Callable[[str, int, int], None]
TaskCallback = Callable[[ProgressCallback], Any]

_UNRESTRICTED_BASE = "不限"
_NO_VALUE_BASE = "（不提供）"


def _center(window: tk.Toplevel, parent: tk.Misc, width: int, height: int) -> None:
    parent.update_idletasks()
    window.update_idletasks()
    x = parent.winfo_rootx() + max(0, (parent.winfo_width() - width) // 2)
    y = parent.winfo_rooty() + max(0, (parent.winfo_height() - height) // 3)
    window.geometry(f"{width}x{height}+{x}+{y}")


class AbeWindow:
    """独立 ABE 窗口。所有耗时操作在工作线程运行，Tk 控件只在主线程更新。"""

    def __init__(self, parent: tk.Misc, abe_app: Any) -> None:
        self.parent = parent
        self.app = abe_app
        self.paths = abe_app.paths
        self.store = abe_app.store
        self.authority = abe_app.authority
        self.service = abe_app.service

        self.top = tk.Toplevel(parent)
        self.top.title("ABE 安全分发")
        self.top.configure(bg=theme.BG)
        self.top.transient(parent)
        _center(self.top, parent, 1280, 900)
        self.top.minsize(960, 680)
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
        self._all_buttons: list[ttk.Button] = []
        self._progress_queue: queue_module.Queue | None = None
        self._operation_on_success: Callable[[Any], None] | None = None

        self._create_variables()
        self._build_ui()
        self._collect_buttons()
        self._load_distribution_path()
        self._refresh_system_state_sync(show_errors=False)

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
        self.sender_preview_var = tk.StringVar(
            value="将公开的受限属性名称：（无）"
        )
        self.distribution_var = tk.StringVar()

        self.recipient_key_file_var = tk.StringVar()
        self.recipient_key_password_var = tk.StringVar()
        self.recipient_key_info_var = tk.StringVar(value="尚未导入接收者密钥。")
        self.package_status_var = tk.StringVar(value="尚未刷新公开列表。")

        self.settings_params_var = tk.StringVar(value="—")
        self.settings_schema_var = tk.StringVar(value="—")
        self.settings_abe_dir_var = tk.StringVar(value=str(self.paths.abe_data_dir))
        self.settings_keys_dir_var = tk.StringVar(value=str(self.paths.abe_keys_dir))

        self.status_var = tk.StringVar(value="就绪")

    # --------------------------------------------------------------- 布局

    def _make_scroll_tab(self, title: str) -> ttk.Frame:
        """创建一个带纵向滚动条的页签内容区，返回内部内容 frame。"""
        page = ttk.Frame(self.notebook)
        page.grid_rowconfigure(0, weight=1)
        page.grid_columnconfigure(0, weight=1)
        canvas = tk.Canvas(
            page,
            bg=theme.BG,
            highlightthickness=0,
            borderwidth=0,
        )
        scrollbar = ttk.Scrollbar(page, orient="vertical", command=canvas.yview)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        canvas.configure(yscrollcommand=scrollbar.set)
        content = ttk.Frame(canvas, padding=(14, 12))
        window_id = canvas.create_window((0, 0), window=content, anchor="nw")

        def update_scrollregion(_event: object = None) -> None:
            canvas.configure(scrollregion=canvas.bbox("all"))

        def match_width(event: object) -> None:
            canvas.itemconfigure(window_id, width=getattr(event, "width", 0))

        content.bind("<Configure>", update_scrollregion)
        canvas.bind("<Configure>", match_width)
        self.notebook.add(page, text=title)
        return content

    def _build_ui(self) -> None:
        self.top.grid_rowconfigure(0, weight=1)
        self.top.grid_columnconfigure(0, weight=1)

        self.notebook = ttk.Notebook(self.top)
        self.notebook.grid(row=0, column=0, sticky="nsew", padx=14, pady=(14, 6))

        self._build_authority_tab()
        self._build_sender_tab()
        self._build_recipient_tab()
        self._build_settings_tab()

        status_frame = ttk.Frame(self.top, padding=(14, 2, 14, 10))
        status_frame.grid(row=1, column=0, sticky="ew")
        status_frame.grid_columnconfigure(0, weight=1)
        ttk.Label(
            status_frame,
            textvariable=self.status_var,
            style="StatusBar.TLabel",
        ).grid(row=0, column=0, sticky="w")
        self.progress_bar = ttk.Progressbar(
            status_frame,
            mode="determinate",
            maximum=1,
            length=220,
        )
        self.progress_bar.grid(row=0, column=1, sticky="e", padx=(10, 0))

    # ----------------------------------------------------------- 属性权威

    def _build_authority_tab(self) -> None:
        tab = self._make_scroll_tab("属性权威")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        status_card = ttk.LabelFrame(tab, text=" 系统状态与初始化 ", padding=(12, 10))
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

        issue_card = ttk.LabelFrame(tab, text=" 接收者签发 ", padding=(12, 10))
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

        issued_card = ttk.LabelFrame(tab, text=" 已签发密钥（仅元数据） ", padding=(10, 8))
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
        tab.grid_columnconfigure(0, weight=1)
        self.sender_tab = tab

        ttk.Label(
            tab,
            textvariable=self.sender_context_var,
            style="DialogMeta.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        file_card = ttk.LabelFrame(tab, text=" 选择文件 ", padding=(12, 10))
        file_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        file_card.grid_columnconfigure(0, weight=1)
        self.sender_file_entry = ttk.Entry(
            file_card, textvariable=self.sender_file_var, state="readonly"
        )
        self.sender_file_entry.grid(row=0, column=0, sticky="ew")
        self.choose_sender_file_button = ttk.Button(
            file_card,
            text="选择文件…",
            command=self._choose_sender_file,
        )
        self.choose_sender_file_button.grid(row=0, column=1, padx=(8, 0))

        condition_card = ttk.LabelFrame(tab, text=" 发送条件 ", padding=(12, 10))
        condition_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        condition_card.grid_columnconfigure(0, weight=1)
        ttk.Label(
            condition_card,
            text="每个属性维度选择一个具体值或“不限”；未限制的维度不出现在公开属性名称中。",
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=0, column=0, sticky="w")
        self.sender_conditions_frame = ttk.Frame(condition_card, style="Card.TFrame")
        self.sender_conditions_frame.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        self.sender_conditions_frame.grid_columnconfigure(1, weight=1)
        ttk.Label(
            condition_card,
            textvariable=self.sender_preview_var,
            style="Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=2, column=0, sticky="w", pady=(8, 0))

        distribution_card = ttk.LabelFrame(tab, text=" 分发目录 ", padding=(12, 10))
        distribution_card.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        distribution_card.grid_columnconfigure(0, weight=1)
        ttk.Entry(
            distribution_card,
            textvariable=self.distribution_var,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew")
        self.sender_choose_dist_button = ttk.Button(
            distribution_card,
            text="选择目录…",
            command=self._choose_distribution_dir,
        )
        self.sender_choose_dist_button.grid(row=0, column=1, padx=(8, 0))

        action_row = ttk.Frame(tab)
        action_row.grid(row=4, column=0, sticky="ew")
        action_row.grid_columnconfigure(1, weight=1)
        self.sender_publish_button = ttk.Button(
            action_row,
            text="加密发布",
            style="Primary.TButton",
            command=self._publish,
        )
        self.sender_publish_button.grid(row=0, column=0, sticky="w")
        ttk.Label(
            action_row,
            text="加密在本机完成；原文件不会被修改或复制到分发目录。",
            style="Muted.TLabel",
        ).grid(row=0, column=1, sticky="w", padx=(10, 0))

    # ----------------------------------------------------------- 领取解密

    def _build_recipient_tab(self) -> None:
        tab = self._make_scroll_tab("领取解密")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        key_card = ttk.LabelFrame(tab, text=" 接收者密钥 ", padding=(12, 10))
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

        distribution_card = ttk.LabelFrame(tab, text=" 分发目录 ", padding=(12, 10))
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

        package_card = ttk.LabelFrame(tab, text=" 公开列表 ", padding=(12, 8))
        package_card.grid(row=2, column=0, sticky="nsew", pady=(0, 10))
        package_card.grid_rowconfigure(1, weight=1)
        package_card.grid_columnconfigure(0, weight=1)
        top_row = ttk.Frame(package_card, style="Card.TFrame")
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)
        ttk.Label(
            top_row,
            textvariable=self.package_status_var,
            style="Muted.Card.TLabel",
        ).grid(row=0, column=0, sticky="w")
        self.recipient_import_package_button = ttk.Button(
            top_row,
            text="导入密文包…",
            command=self._import_packages,
        )
        self.recipient_import_package_button.grid(row=0, column=1, sticky="e", padx=(8, 0))
        self.recipient_export_package_button = ttk.Button(
            top_row,
            text="导出所选…",
            command=self._export_selected_package,
        )
        self.recipient_export_package_button.grid(
            row=0, column=2, sticky="e", padx=(8, 0)
        )
        self.recipient_refresh_button = ttk.Button(
            top_row,
            text="刷新公开列表",
            command=self._refresh_packages,
        )
        self.recipient_refresh_button.grid(row=0, column=3, sticky="e", padx=(8, 0))
        tree_frame = ttk.Frame(package_card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        package_columns = ("package_id", "file_name", "required_names")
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
            "required_names": "受限属性名称",
        }
        package_widths = {"package_id": 520, "file_name": 180, "required_names": 360}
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

    # --------------------------------------------------------- 设置与帮助

    def _build_settings_tab(self) -> None:
        tab = self._make_scroll_tab("设置/帮助")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        distribution_card = ttk.LabelFrame(tab, text=" 共享分发目录 ", padding=(12, 10))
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

        info_card = ttk.LabelFrame(tab, text=" ABE 数据与公开参数 ", padding=(12, 10))
        info_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        info_card.grid_columnconfigure(1, weight=1)
        info_rows = (
            ("系统参数指纹：", self.settings_params_var),
            ("属性字典版本：", self.settings_schema_var),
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
        public_actions.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.import_public_button = ttk.Button(
            public_actions,
            text="导入公开参数…",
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
        admin_actions.grid(row=5, column=0, columnspan=2, sticky="w", pady=(8, 0))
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
            text="发送者模式无需 msk：导入 AA 导出的 pk.json 与 schema.json 后即可在“加密发布”页使用。",
            style="Muted.Card.TLabel",
            wraplength=900,
            justify="left",
        ).grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))

        help_card = ttk.LabelFrame(tab, text=" 已知限制与安全提醒 ", padding=(12, 10))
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
            "1. 首版发送条件为“每个属性维度选择具体值或不限”的合取条件，"
            "不支持同维度多值 OR、任意 AND/OR 布尔策略和否定条件。\n"
            "2. 不提供动态撤销和发送者认证；旧接收者密钥在重签发后仍然有效。"
            "属性权威（AA）受信任，能够签发任意接收者密钥。\n"
            "3. 公开信息仅为文件显示名、受限属性名称和必要协议字段；"
            "属性值、文件内容、密钥等不公开。受限属性名称会暴露受限维度。\n"
            "4. msk、接收者密钥和口令不得放入分发目录；请将 ABE 数据目录"
            "和备份保存在受操作系统权限保护的位置。\n"
            "5. ABE 提供 IND-CPA 和密文匿名性，文件完整性由 AES-GCM 保护；"
            "不宣称发送者认证、CCA 安全或全策略隐藏。\n"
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
            self.system_state_var.set("仅公开参数（发送者模式）")
        else:
            self.system_state_var.set("未初始化")
        if self._public_context is not None:
            context = self._public_context
            self.system_params_var.set(context.params_id)
            self.system_schema_var.set(str(context.schema.version))
            if self._system_exists:
                self.sender_context_var.set(
                    f"ABE 系统可用：参数指纹 {context.params_id[:16]}…，"
                    f"属性字典版本 {context.schema.version}"
                )
            else:
                self.sender_context_var.set(
                    f"公开参数可用（发送者模式）：参数指纹 {context.params_id[:16]}…，"
                    f"属性字典版本 {context.schema.version}"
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

    def _choose_sender_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择需要发布的文件",
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            return
        self._sender_file_path = Path(chosen)
        self.sender_file_var.set(chosen)
        self.status_var.set("已选择待发布文件。")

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
        if bool(getattr(result, "audit_saved", True)):
            return
        messagebox.showwarning(
            "审计记录未保存",
            getattr(result, "audit_error", "") or "本次操作已完成，但本地审计记录未保存。",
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

        def task(progress: ProgressCallback):
            return self.service.publish(
                file_path,
                condition,
                distribution_dir=distribution,
                confirm_all_unrestricted=confirm_all,
                progress=progress,
            )

        def done(result) -> None:
            public_names = (
                "、".join(result.required_attribute_names)
                if result.required_attribute_names
                else "（无）"
            )
            self.status_var.set(f"密文包发布完成：{result.package_id}")
            messagebox.showinfo(
                "发布成功",
                "密文包已发布。\n\n"
                f"包 ID：{result.package_id}\n"
                f"公开文件名：{result.file_name}\n"
                f"公开受限属性：{public_names}\n"
                f"包文件：{result.package_path}",
                parent=self.top,
            )
            self._warn_audit(result)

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
            self.package_tree.insert(
                "",
                "end",
                iid=iid,
                values=(package.package_id, package.file_name, names),
            )
        if result.packages:
            self.package_status_var.set(
                f"已发现 {len(result.packages)} 个有效密文包。"
            )
        else:
            self.package_status_var.set("暂无有效密文包。")
        if result.skipped_count:
            self.package_status_var.set(
                self.package_status_var.get()
                + f" 已跳过 {result.skipped_count} 个无法识别的文件。"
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
            self.status_var.set(f"密文包已导出：{result}")
            messagebox.showinfo(
                "导出完成",
                f"密文包已导出：{result}",
                parent=self.top,
            )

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
        recipient_key = self._recipient_key
        package_path = package.path

        def task(progress: ProgressCallback):
            return self.service.decrypt(
                package_path,
                recipient_key,
                output_path,
                progress=progress,
            )

        def done(result) -> None:
            self.status_var.set(f"解密完成：{result.output_path}")
            messagebox.showinfo(
                "解密完成",
                "文件解密并保存成功。\n\n"
                f"保存位置：{result.output_path}\n"
                f"已验证原文件名：{result.file_name}\n"
                f"原文件大小：{result.original_size} 字节",
                parent=self.top,
            )
            self._warn_audit(result)

        self._run_operation("正在解密领取文件…", task, done)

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
        overwrite = (
            self.paths.abe_pk_path.exists() or self.paths.abe_schema_path.exists()
        )
        if overwrite and not messagebox.askyesno(
            "确认替换公开参数",
            "当前数据目录已有公开参数或属性字典。导入将替换这些文件，"
            "但不会生成或删除主私钥。\n\n是否继续？",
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
                "导入完成",
                "已导入 ABE 公开参数，当前为发送者模式。\n\n"
                f"参数指纹：{result.params_id}\n"
                f"属性字典版本：{result.schema.version}\n"
                "本数据目录不包含主私钥，不能签发接收者密钥。",
                parent=self.top,
            )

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
        if not messagebox.askyesno(
            "确认恢复",
            "恢复只会替换当前尚未初始化的 ABE 数据。\n\n是否继续？",
            parent=self.top,
        ):
            return
        backup_dir = Path(chosen)

        def task(_progress: ProgressCallback):
            return self.authority.restore_from(backup_dir)

        def done(result) -> None:
            self._refresh_system_state_sync(show_errors=True)
            self.status_var.set("ABE 备份恢复完成。")
            messagebox.showinfo(
                "恢复完成",
                "ABE 备份已恢复。\n\n"
                f"参数指纹：{result.context.params_id}\n"
                f"属性字典版本：{result.context.schema.version}",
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
        _center(dialog, self.top, 860, 520)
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
        self.top.destroy()
