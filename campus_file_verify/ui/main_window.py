"""Tkinter 主窗口。"""

from __future__ import annotations

import queue as queue_module
import threading
import traceback
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, ttk
from typing import Any, Callable

from .. import APP_NAME
from ..bootstrap import Application, build_application
from ..config import AppPaths
from ..errors import AppError
from ..keys import SigningKeyState
from ..models import Registration, VerificationOutcome
from ..verification_credentials import CREDENTIAL_EXTENSION
from . import theme
from .shell import AppShell, ScrollableContent, adaptive_pair
from .dialogs import HistoryDialog, RegistrationDetailDialog

FILE_PLACEHOLDER = ""


class MainWindow:
    """首版主界面，覆盖 SRS 的 FR-01 至 FR-07。"""

    def __init__(self, root: tk.Tk, application: Application) -> None:
        self.root = root
        self.app = application
        self.family = theme.setup_styles(root)
        self._pending_path: Path | None = None
        self._registrations: dict[str, Registration] = {}
        self._abe_window = None
        self._workbench_window = None
        self.gutter = theme.dp(root, 16)
        self._busy = False
        self._progress_queue: queue_module.Queue | None = None
        self._operation_on_success: Callable[[Any], None] | None = None
        self._operation_on_error: Callable[[Exception], None] | None = None

        self.path_var = tk.StringVar(value=FILE_PLACEHOLDER)
        self.count_var = tk.StringVar(value="0 条登记")
        self.selection_var = tk.StringVar(value="未选择登记记录")
        self.content_var = tk.StringVar(value="尚未核对")
        self.signature_var = tk.StringVar(value="尚未核对")
        self.message_var = tk.StringVar(value="选择登记记录后，点击“核对文件”。")
        self.meta_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="")

        root.title(APP_NAME)
        theme.size_window(root, (1280, 760), (620, 500))
        root.configure(bg=theme.BG)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.grid_rowconfigure(0, weight=1)
        root.grid_columnconfigure(0, weight=1)

        self._build_ui()
        self._load_registrations()
        self._update_key_text()
        self._update_status("就绪")

    # ------------------------------------------------------------- 界面构建

    def _build_ui(self) -> None:
        self.search_var = tk.StringVar(master=self.root)
        self.shell = AppShell(self.root, "文件管理 / 登记与核对", search_var=self.search_var)
        self.shell.add_item("verify", "登记与核对", "file", self._focus_records)
        self.workbench_button = self.shell.add_item(
            "workbench", "文件工作台", "folder", self._open_workbench)
        self.shell.add_divider()
        self.abe_button = self.shell.add_item(
            "abe", "ABE 安全分发", "lock", self._open_abe)
        self.shell.set_active("verify")
        self.scroll = ScrollableContent(self.shell.content)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        body = self.scroll.body
        body.grid_columnconfigure(0, weight=1)
        heading = ttk.Frame(body)
        heading.grid(row=0, column=0, sticky="ew", pady=(0, theme.dp(self.root, 24)))
        heading.grid_columnconfigure(0, weight=1)
        ttk.Label(heading, text="登记与核对", style="PageTitle.TLabel").grid(
            row=0, column=0, sticky="w")
        self.key_label = ttk.Label(heading, style="Muted.TLabel", width=1)
        self.key_label.grid(row=1, column=0, sticky="ew", pady=(theme.dp(self.root, 6), 0))
        self.key_label.bind("<Configure>", lambda e: self.key_label.configure(wraplength=max(1,e.width)))
        actions = ttk.Frame(heading)
        actions.grid(row=2, column=0, sticky="w", pady=(theme.dp(self.root, 12), 0))
        self.verify_credential_button = ttk.Button(
            actions, text="验证凭证…", command=self._verify_offline_credential)
        self.export_public_key_button = ttk.Button(
            actions, text="导出签名公钥…", command=self._export_signing_public_key)
        self.verify_credential_button.pack(side="left", padx=(0, theme.dp(self.root, 8)))
        self.export_public_key_button.pack(side="left")

        self._build_registration_area(body)
        self._build_content_area(body)
        self._build_status_bar()
        self.search_var.trace_add("write", self._search_changed)

    def _focus_records(self) -> None:
        self.scroll.canvas.yview_moveto(0)
        self.tree.focus_set()

    def _search_changed(self, *_args) -> None:
        self._display_registrations()

    def _build_registration_area(self, body: ttk.Frame) -> None:
        card = ttk.Frame(body, style="Panel.TFrame", padding=theme.dp(self.root, 24))
        card.grid(row=1, column=0, sticky="ew", pady=(0, theme.dp(self.root, 16)))
        card.grid_columnconfigure(1, weight=1)

        ttk.Label(card, text="登记定稿", style="Section.Card.TLabel").grid(
            row=0, column=0, columnspan=4, sticky="w", pady=(0, 8)
        )
        ttk.Label(card, text="文件路径", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 12)
        )
        self.path_entry = ttk.Entry(card, textvariable=self.path_var, state="readonly", width=1)
        self.path_entry.grid(row=1, column=1, sticky="ew")
        self.select_button = ttk.Button(card, text="选择文件…", command=self._choose_file)
        self.select_button.grid(row=1, column=2, padx=(10, 8), sticky="ew")
        self.register_button = ttk.Button(
            card, text="登记并签名", style="Primary.TButton",
            command=self._register_selected_file, state="disabled",
        )
        self.register_button.grid(row=1, column=3, sticky="ew")

    def _build_content_area(self, body: ttk.Frame) -> None:
        content = ttk.Frame(body)
        content.grid(row=2, column=0, sticky="nsew")
        content.grid_rowconfigure(0, weight=1)
        content.grid_columnconfigure(0, weight=3)
        content.grid_columnconfigure(1, weight=2)

        self._build_list_card(content)
        self._build_verification_card(content)
        adaptive_pair(content, self.list_card, self.verification_card, threshold=880, weights=(3, 2))

    def _build_list_card(self, parent: ttk.Frame) -> None:
        card = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.root, 24))
        self.list_card = card
        card.grid(row=0, column=0, sticky="nsew", padx=(0, self.gutter))
        card.grid_rowconfigure(1, weight=1)
        card.grid_columnconfigure(0, weight=1)

        heading = ttk.Frame(card, style="Card.TFrame")
        heading.grid(row=0, column=0, sticky="ew", pady=(0, 9))
        ttk.Label(heading, text="登记记录", style="Section.Card.TLabel").pack(side="left")
        ttk.Label(heading, textvariable=self.count_var, style="Muted.Card.TLabel").pack(side="right")

        tree_frame = ttk.Frame(card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            tree_frame,
            columns=("id", "name", "path", "registered_at"),
            displaycolumns=("name", "registered_at", "id", "path"),
            show="headings",
            selectmode="browse",
            height=8,
        )
        table_font = tkfont.Font(root=self.root, font=(self.family, 10))
        for column, title, sample, stretch in (
            ("name", "文件名", "实验报告定稿文件名.txt", True),
            ("registered_at", "登记时间", "2026-12-22 09:30:00", False),
            ("id", "编号", "000000", False),
            ("path", "完整路径", "文件所在目录与名称", True),
        ):
            self.tree.heading(column, text=title, anchor="w")
            self.tree.column(
                column, width=table_font.measure(sample) + 16,
                minwidth=table_font.measure(title) + 16, anchor="w", stretch=stretch,
            )
        self.tree.tag_configure("stripe", background=theme.STRIPE)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vscroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        hscroll.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        self.empty_state = ttk.Frame(tree_frame, style="Card.TFrame")
        self.empty_title = ttk.Label(self.empty_state, text="还没有登记记录", style="Section.Card.TLabel")
        self.empty_title.pack(pady=(0, 5))
        self.empty_hint = ttk.Label(self.empty_state, text="从上方选择一份定稿，登记后即可核对。", style="Muted.Card.TLabel")
        self.empty_hint.pack()

    def _build_verification_card(self, parent: ttk.Frame) -> None:
        card = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.root, 24))
        self.verification_card = card
        card.grid(row=0, column=1, sticky="new")
        card.grid_columnconfigure(0, weight=1)

        heading = ttk.Frame(card, style="Card.TFrame")
        heading.grid(row=0, column=0, sticky="ew")
        ttk.Label(heading, text="文件核对", style="Section.Card.TLabel").pack(side="left")
        self.verify_button = ttk.Button(
            heading, text="核对文件", style="Primary.TButton", command=self._verify_selected_file,
        )
        self.verify_button.pack(side="right")

        self.selection_label = ttk.Label(
            card, textvariable=self.selection_var, style="Muted.Card.TLabel", width=1,
        )
        self.selection_label.grid(row=1, column=0, sticky="ew", pady=(7, 10))

        results = ttk.Frame(card, style="Card.TFrame")
        results.grid(row=2, column=0, sticky="ew")
        results.grid_columnconfigure((0, 1), weight=1, uniform="result")
        self.content_tile = self._make_result_tile(results, "内容校验", self.content_var)
        self.content_tile["frame"].grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.signature_tile = self._make_result_tile(results, "数字签名验证", self.signature_var)
        self.signature_tile["frame"].grid(row=0, column=1, sticky="nsew", padx=(4, 0))

        self.message_label = tk.Label(
            card, textvariable=self.message_var, bg=theme.CARD, fg=theme.INK,
            font=(self.family, 10), justify="left", anchor="nw", wraplength=290,
            padx=0, pady=0,
        )
        self.message_label.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        card.bind(
            "<Configure>",
            lambda event: self.message_label.configure(wraplength=max(1, event.width - theme.dp(self.root, 48))),
        )
        ttk.Label(card, textvariable=self.meta_var, style="Muted.Card.TLabel", width=1).grid(
            row=4, column=0, sticky="ew", pady=(4, 0)
        )

        ttk.Separator(card).grid(row=5, column=0, sticky="ew", pady=(10, 10))
        actions = ttk.Frame(card, style="Card.TFrame")
        actions.grid(row=6, column=0, sticky="ew")
        actions.grid_columnconfigure((0, 1), weight=1, uniform="action")
        self.history_button = ttk.Button(actions, text="查看历史", command=self._open_history)
        self.detail_button = ttk.Button(actions, text="登记详情", command=self._open_details)
        self.send_button = ttk.Button(
            actions, text="安全发送…", command=self._verify_and_send_selected,
        )
        self.generate_credential_button = ttk.Button(
            actions, text="生成验证凭证…", command=self._generate_verification_credential,
        )
        self.history_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self.detail_button.grid(row=0, column=1, sticky="ew", padx=(4, 0))
        self.send_button.grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=(7, 0))
        self.generate_credential_button.grid(
            row=1, column=1, sticky="ew", padx=(4, 0), pady=(7, 0)
        )

    def _make_result_tile(
        self, parent: tk.Misc, title: str, value_var: tk.StringVar
    ) -> dict[str, Any]:
        frame = tk.Frame(parent, bg=theme.NEUTRAL_BG)
        frame.grid_columnconfigure(1, weight=1)
        stripe = tk.Frame(frame, bg=theme.BORDER, width=3)
        stripe.grid(row=0, column=0, rowspan=2, sticky="ns")
        title_label = tk.Label(
            frame, text=title, bg=theme.NEUTRAL_BG, fg=theme.MUTED,
            font=(self.family, 9), anchor="w", padx=0, pady=0,
        )
        title_label.grid(row=0, column=1, sticky="ew", padx=10, pady=(9, 4))
        value_label = tk.Label(
            frame, textvariable=value_var, bg=theme.NEUTRAL_BG, fg=theme.MUTED,
            font=(self.family, 15, "bold"), anchor="w", padx=0, pady=0,
        )
        value_label.grid(row=1, column=1, sticky="ew", padx=10, pady=(0, 10))
        return {
            "frame": frame,
            "stripe": stripe,
            "title": title_label,
            "value": value_label,
            "value_var": value_var,
        }

    def _build_status_bar(self) -> None:
        footer = self.shell.footer
        footer.grid_columnconfigure(0, weight=1)
        status = ttk.Label(
            footer, textvariable=self.status_var, style="StatusBar.TLabel", width=1,
        )
        status.grid(row=0, column=0, sticky="ew")
        status.bind(
            "<Configure>", lambda event: status.configure(wraplength=max(1, event.width))
        )
        ttk.Label(footer, text="数据目录", style="StatusBar.TLabel").grid(
            row=0, column=1, padx=(12, 6)
        )
        data_path = ttk.Entry(footer, width=16, style="Status.TEntry")
        data_path.insert(0, str(self.app.paths.data_dir))
        data_path.state(["readonly"])
        data_path.grid(row=0, column=2)

    # --------------------------------------------------------------- 列表操作

    def _load_registrations(self, select_id: int | None = None) -> None:
        try:
            records = self.app.database.list_registrations()
        except Exception as exc:
            self._show_unexpected("读取登记列表", exc)
            records = []

        self._registrations = {str(record.id): record for record in records}
        if select_id is not None and self.search_var.get():
            self.search_var.set("")
        self._display_registrations(select_id)

    def _display_registrations(self, select_id: int | None = None) -> None:
        prior = self.tree.selection()
        query = self.search_var.get().strip().casefold()
        visible = [(iid, record) for iid, record in self._registrations.items()
                   if not query or query in " ".join(map(str, (record.id, record.file_name,
                                                               record.file_path, record.registered_at))).casefold()]
        self.tree.delete(*self.tree.get_children())
        for index, (iid, record) in enumerate(visible):
            self.tree.insert("", "end", iid=iid,
                values=(record.id, record.file_name, record.file_path, record.registered_at),
                tags=("stripe",) if index % 2 else ())
        self.count_var.set(f"{len(visible)} / {len(self._registrations)} 条登记" if query
                           else f"{len(visible)} 条登记")
        if visible:
            self.empty_state.place_forget()
        else:
            self.empty_title.configure(text="没有匹配记录" if query else "还没有登记记录")
            self.empty_hint.configure(text="尝试更换搜索词。" if query else "从上方选择一份定稿，登记后即可核对。")
            self.empty_state.place(relx=0.5, rely=0.45, anchor="center")
        iid = str(select_id) if select_id is not None else (prior[0] if prior else "")
        if iid and self.tree.exists(iid):
            self.tree.selection_set(iid)
            self.tree.focus(iid)
            self.tree.see(iid)
        self._on_tree_select()

    def _update_selection_actions(self) -> None:
        unavailable = self._busy or self._selected_registration() is None
        state = "disabled" if unavailable else "!disabled"
        for button in (
            self.verify_button,
            self.history_button,
            self.detail_button,
            self.send_button,
            self.generate_credential_button,
        ):
            button.state([state])

    def _selected_registration(self) -> Registration | None:
        selection = self.tree.selection()
        if not selection:
            return None
        return self._registrations.get(selection[0])

    def _on_tree_select(self, _event: object | None = None) -> None:
        record = self._selected_registration()
        if record is None:
            self.selection_var.set("未选择登记记录")
        else:
            self.selection_var.set(f"已选择登记编号 {record.id} · {record.file_name}")
        self._reset_results()
        self._update_selection_actions()

    # --------------------------------------------------------------- 登记流程

    def _choose_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择需要登记的定稿文件",
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            # SRS：取消选择时返回主界面，不改变已有状态。
            return
        self._pending_path = Path(chosen)
        self.path_var.set(chosen)
        self.register_button.state(["!disabled"])
        self._update_status("已选择文件，点击“登记并签名”后生效。")

    def _register_selected_file(self) -> None:
        if self._pending_path is None:
            messagebox.showinfo(
                "尚未选择文件",
                "请先点击“选择文件…”选择需要登记的定稿文件。",
                parent=self.root,
            )
            return

        pending = self._pending_path

        def task() -> Registration:
            return self.app.registration_service.register_file(pending)

        def on_error(exc: Exception) -> None:
            self._update_status("登记失败，文件未被修改。")
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("登记失败", str(exc), parent=self.root)
            else:
                self._show_unexpected("登记", exc)

        def on_success(record: Registration) -> None:
            self._pending_path = None
            self.path_var.set(FILE_PLACEHOLDER)
            self.register_button.state(["disabled"])
            self._load_registrations(select_id=record.id)
            version = self.app.database.get_version_by_registration(record.id)
            version_text = (
                f"版本 v{version.version_number}"
                if version is not None
                else "新版本"
            )
            self._update_status(
                f"登记成功：登记编号 {record.id}，文件“{record.file_name}”，{version_text}。"
            )
            messagebox.showinfo(
                "登记成功",
                "文件已登记并生成数字签名与加密历史快照。\n\n"
                f"登记编号：{record.id}\n"
                f"文件：{record.file_name}\n"
                f"版本：{version_text}\n"
                f"SHA-256：{record.digest}",
                parent=self.root,
            )

        self._run_background(
            "正在计算摘要并登记签名，请稍候…",
            task,
            on_success=on_success,
            on_error=on_error,
        )

    # --------------------------------------------------------------- 核对流程

    def _verify_selected_file(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return

        record_id = record.id

        def task() -> VerificationOutcome:
            return self.app.verification_service.verify(record_id)

        def on_error(exc: Exception) -> None:
            self._update_status("核对失败，未生成核对结果。")
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("核对失败", str(exc), parent=self.root)
            else:
                self._show_unexpected("核对", exc)

        def on_success(outcome: VerificationOutcome) -> None:
            self._display_outcome(outcome)
            status = (
                f"核对完成：登记编号 {record_id}，内容校验为“{outcome.content_result}”，"
                f"签名验证为“{outcome.signature_result}”。"
            )
            if not outcome.log_saved:
                status += " 本次记录未保存。"
            self._update_status(status)

            if not outcome.log_saved:
                messagebox.showwarning(
                    "核对记录未保存",
                    outcome.log_error or "本次记录未保存。",
                    parent=self.root,
                )

        self._run_background(
            "正在读取文件并核对内容与签名，请稍候…",
            task,
            on_success=on_success,
            on_error=on_error,
        )

    def _display_outcome(self, outcome: VerificationOutcome) -> None:
        self._style_result_tile(self.content_tile, outcome.content_result)
        self._style_result_tile(self.signature_tile, outcome.signature_result)

        message = outcome.message
        if not outcome.log_saved:
            message += f"\n{outcome.log_error or '本次记录未保存。'}"
        self.message_var.set(message)

        if not outcome.log_saved:
            color = theme.BAD_FG
        elif outcome.content_result == "未执行":
            color = theme.WARN_FG
        elif outcome.content_result == "已变化" or outcome.signature_result == "失败":
            color = theme.BAD_FG
        else:
            color = theme.INK
        self.message_label.configure(fg=color)

        self.meta_var.set(
            f"核对时间：{outcome.verified_at}    耗时：{outcome.duration_ms} 毫秒"
        )

    def _style_result_tile(
        self,
        tile: dict[str, Any],
        result: str,
    ) -> None:
        if result in ("一致", "通过"):
            background, foreground = theme.OK_BG, theme.OK_FG
        elif result in ("已变化", "失败"):
            background, foreground = theme.BAD_BG, theme.BAD_FG
        elif result == "未执行":
            background, foreground = theme.WARN_BG, theme.WARN_FG
        else:
            background, foreground = theme.NEUTRAL_BG, theme.MUTED

        tile["value_var"].set(result)
        tile["frame"].configure(bg=background)
        tile["stripe"].configure(bg=theme.BORDER if result == "尚未核对" else foreground)
        tile["title"].configure(bg=background)
        tile["value"].configure(bg=background, fg=foreground)

    def _reset_results(self) -> None:
        self._style_result_tile(self.content_tile, "尚未核对")
        self._style_result_tile(self.signature_tile, "尚未核对")
        if self._selected_registration() is None:
            self.message_var.set("从左侧选择一条登记记录。")
        else:
            self.message_var.set("核对时将重新读取登记路径下的文件。")
        self.message_label.configure(fg=theme.INK)
        self.meta_var.set("")

    def _verify_and_send_selected(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return
        record_id = record.id
        source_path = Path(record.file_path)

        def task() -> VerificationOutcome:
            return self.app.verification_service.verify(record_id)

        def on_error(exc: Exception) -> None:
            self._update_status("安全发送前核对失败，未打开 ABE 发布。")
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("安全发送核对失败", str(exc), parent=self.root)
            else:
                self._show_unexpected("安全发送前核对", exc)

        def on_success(outcome: VerificationOutcome) -> None:
            if (
                outcome.content_result != "一致"
                or outcome.signature_result != "通过"
            ):
                self._display_outcome(outcome)
                self._update_status(
                    "安全发送已阻止：当前文件与登记摘要不一致或签名验证未通过。"
                )
                messagebox.showwarning(
                    "不能安全发送",
                    "当前文件未通过内容校验或数字签名验证，已阻止进入 ABE "
                    "加密发布流程。请先确认文件仍是登记定稿。",
                    parent=self.root,
                )
                return
            self._display_outcome(outcome)
            self._update_status(
                f"登记编号 {record_id} 当前摘要与签名校验通过，正在打开 ABE 安全发送。"
            )
            self._open_abe(
                prefill_source=source_path,
                source_registration_id=record_id,
            )

        self._run_background(
            "正在核对当前文件摘要与签名，准备安全发送…",
            task,
            on_success=on_success,
            on_error=on_error,
        )

    # --------------------------------------------------------------- 详情与历史

    def _open_history(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return
        try:
            HistoryDialog(self.root, self.app.database, record)
        except Exception as exc:
            self._show_unexpected("打开核对历史", exc)

    def _open_details(self) -> None:
        record = self._selected_registration()
        if record is None:
            messagebox.showinfo(
                "尚未选择登记记录",
                "请先在上方登记列表中选择一条登记记录。",
                parent=self.root,
            )
            return
        try:
            RegistrationDetailDialog(self.root, self.app.database, record)
        except Exception as exc:
            self._show_unexpected("打开登记详情", exc)

    def _export_signing_public_key(self) -> None:
        key_id = self.app.active_key.key_id
        chosen = filedialog.asksaveasfilename(
            parent=self.root,
            title="导出本机发送者、登记签名公钥",
            initialfile=f"signing-{key_id}.pub.pem",
            defaultextension=".pem",
            filetypes=[("RSA 公钥 PEM", "*.pem"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        overwrite = target.exists()
        if overwrite and not messagebox.askyesno(
            "确认替换导出文件",
            "目标文件已存在。是否替换该导出文件？",
            parent=self.root,
        ):
            return
        try:
            self.app.key_manager.export_active_public_key(
                target,
                overwrite=overwrite,
            )
        except FileExistsError:
            messagebox.showwarning(
                "文件已存在",
                "为避免覆盖，请选择新的导出路径。",
                parent=self.root,
            )
            return
        except (AppError, OSError) as exc:
            messagebox.showerror("导出签名公钥失败", str(exc), parent=self.root)
            return
        self._update_status("本机签名公钥已导出，请通过独立可信渠道交付并核对指纹。")
        messagebox.showinfo(
            "导出完成",
            "本机签名公钥已导出。\n\n"
            f"公钥指纹：{key_id}\n"
            f"输出文件：{target}\n\n"
            "该公钥用于其他数据目录登记为“可信发送者公钥”；"
            "导入前请通过独立可信渠道核对上述指纹。请勿导出私钥或口令。",
            parent=self.root,
        )

    def _generate_verification_credential(self) -> None:
        record = self._selected_registration()
        open_options: dict[str, Any] = {
            "parent": self.root,
            "title": "选择需要签发验证凭证的文件",
            "filetypes": [("所有文件", "*.*")],
        }
        if record is not None and Path(record.file_path).is_file():
            open_options["initialdir"] = str(Path(record.file_path).parent)
            open_options["initialfile"] = Path(record.file_path).name
        chosen = filedialog.askopenfilename(**open_options)
        if not chosen:
            return
        source = Path(chosen)
        target_chosen = filedialog.asksaveasfilename(
            parent=self.root,
            title="保存文件验证凭证",
            initialdir=str(source.parent),
            initialfile=f"{source.stem}{CREDENTIAL_EXTENSION}",
            defaultextension=CREDENTIAL_EXTENSION,
            filetypes=[("文件验证凭证", "*.cfvverify"), ("所有文件", "*.*")],
        )
        if not target_chosen:
            return
        target = Path(target_chosen)
        overwrite = target.exists()
        if overwrite and not messagebox.askyesno(
            "确认替换验证凭证",
            "目标文件已存在。是否替换该验证凭证文件？",
            parent=self.root,
        ):
            return

        def task():
            return self.app.credential_service.issue_file(
                source,
                target,
                overwrite=overwrite,
            )

        def on_success(result) -> None:
            self._update_status(
                f"验证凭证已生成：{result.credential.credential_id[:16]}…"
            )
            messagebox.showinfo(
                "验证凭证已生成",
                "文件验证凭证已签发。\n\n"
                f"凭证编号：{result.credential.credential_id}\n"
                f"文件：{result.credential.file_name}\n"
                f"文件大小：{result.credential.file_size} 字节\n"
                f"文件 SHA-256：{result.credential.file_sha256}\n"
                f"签名者公钥指纹：{result.credential.signer_key_id}\n"
                f"保存位置：{result.path}\n\n"
                "凭证不包含签名公钥；请将你的签名公钥通过独立可信渠道交给"
                "验证者并核对指纹。凭证中的创建时间不是可信时间戳。",
                parent=self.root,
            )

        def on_error(exc: Exception) -> None:
            self._update_status("生成验证凭证失败。")
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("生成验证凭证失败", str(exc), parent=self.root)
            else:
                self._show_unexpected("生成验证凭证", exc)

        self._run_background(
            "正在计算文件摘要并生成验证凭证…",
            task,
            on_success=on_success,
            on_error=on_error,
        )

    def _verify_offline_credential(self) -> None:
        credential_chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择文件验证凭证",
            filetypes=[("文件验证凭证", "*.cfvverify"), ("所有文件", "*.*")],
        )
        if not credential_chosen:
            return
        credential_path = Path(credential_chosen)
        file_chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择待验证的文件",
            initialdir=str(credential_path.parent),
            filetypes=[("所有文件", "*.*")],
        )
        if not file_chosen:
            return
        target_path = Path(file_chosen)
        key_chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择独立可信的签名公钥 PEM",
            filetypes=[("RSA 公钥 PEM", "*.pem"), ("所有文件", "*.*")],
        )
        if not key_chosen:
            return
        trusted_key_path = Path(key_chosen)

        def task():
            return self.app.credential_service.verify_file(
                credential_path,
                target_path,
                trusted_key_path,
            )

        def on_success(result) -> None:
            if result.ok:
                self._update_status("验证凭证校验通过：签名和文件摘要均一致。")
                messagebox.showinfo(
                    "验证凭证通过",
                    "文件验证凭证与目标文件校验通过。\n\n"
                    f"凭证编号：{result.credential.credential_id}\n"
                    f"声明文件名：{result.credential.file_name}\n"
                    f"可信公钥指纹：{result.trusted_public_key_id}\n"
                    f"文件大小：{result.actual_size} 字节\n"
                    f"文件 SHA-256：{result.actual_sha256}\n\n"
                    "可信公钥指纹与凭证签名者一致，凭证签名验证通过，"
                    "目标文件大小和摘要一致。凭证声明时间不是可信时间戳。",
                    parent=self.root,
                )
            else:
                self._update_status("验证凭证未通过：文件与凭证声明不一致。")
                if not result.file_exists:
                    detail = "目标文件不存在或不是普通文件。"
                else:
                    detail = (
                        f"目标文件大小一致：{'是' if result.size_matches else '否'}\n"
                        f"目标文件摘要一致：{'是' if result.sha256_matches else '否'}\n"
                        f"凭证声明 SHA-256：{result.credential.file_sha256}\n"
                        f"实际文件 SHA-256：{result.actual_sha256}"
                    )
                messagebox.showwarning(
                    "验证凭证未通过",
                    "可信公钥指纹与凭证签名者一致，凭证签名验证通过；"
                    "但目标文件无法与凭证声明匹配。\n\n"
                    + detail
                    + "\n\n请确认选择了正确的文件和凭证。",
                    parent=self.root,
                )

        def on_error(exc: Exception) -> None:
            self._update_status("验证凭证失败。")
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("验证凭证失败", str(exc), parent=self.root)
            else:
                self._show_unexpected("验证凭证", exc)

        self._run_background(
            "正在离线验证凭证签名与文件摘要…",
            task,
            on_success=on_success,
            on_error=on_error,
        )

    def _open_abe(
        self,
        *,
        prefill_source: Path | None = None,
        source_registration_id: int | None = None,
        source_verify_path: Callable[[int, Path], Any] | None = None,
        source_is_temporary: bool = False,
    ) -> None:
        from .abe_window import AbeWindow

        if self._abe_window is not None:
            try:
                if self._abe_window.top.winfo_exists():
                    if prefill_source is not None:
                        self._abe_window._set_sender_prefill(
                            prefill_source,
                            source_registration_id,
                            source_verify_path=source_verify_path,
                            temporary=source_is_temporary,
                        )
                        self._abe_window.notebook.select(1)
                    self._abe_window.top.deiconify()
                    self._abe_window.top.lift()
                    self._abe_window.top.focus_force()
                    return
            except tk.TclError:
                pass
        self._abe_window = AbeWindow(
            self.root,
            self.app.abe,
            register_receipt=self.app.registration_service.register_file,
            verify_registration=self.app.verification_service.verify,
            on_registration_created=self._on_abe_registration_created,
            prefill_source=prefill_source,
            source_registration_id=source_registration_id,
            source_verify_path=source_verify_path,
            source_is_temporary=source_is_temporary,
        )
        self._abe_window.top.bind("<Destroy>", self._on_abe_destroyed, add="+")

    def _on_abe_registration_created(self, record: Registration) -> None:
        self._load_registrations(select_id=record.id)
        self._update_status(
            f"ABE 收件文件已登记：登记编号 {record.id}，文件“{record.file_name}”。"
        )

    def _open_workbench(self) -> None:
        from .workbench_window import WorkbenchWindow

        if self._workbench_window is not None:
            try:
                if self._workbench_window.top.winfo_exists():
                    self._workbench_window.top.deiconify()
                    self._workbench_window.top.lift()
                    self._workbench_window.top.focus_force()
                    return
            except tk.TclError:
                pass
        self._workbench_window = WorkbenchWindow(self.root, self)
        self._workbench_window.top.bind(
            "<Destroy>",
            self._on_workbench_destroyed,
            add="+",
        )

    def _on_workbench_destroyed(self, event: tk.Event) -> None:
        window = self._workbench_window
        if window is not None and event.widget is window.top:
            self._workbench_window = None

    def _on_abe_destroyed(self, event: tk.Event) -> None:
        window = self._abe_window
        if window is not None and event.widget is window.top:
            try:
                window._release_temporary_source()
            except Exception:
                pass
            self._abe_window = None

    def _on_close(self) -> None:
        """后台任务未结束时拒绝关闭，避免退出后继续写入或更新已销毁控件。"""
        if self._abe_window is not None:
            try:
                if self._abe_window._busy:
                    messagebox.showinfo(
                        "操作进行中",
                        "ABE 窗口仍有后台操作（加密、解密、备份或校验）正在执行。"
                        "请等待完成后关闭窗口。",
                        parent=self.root,
                    )
                    return
            except tk.TclError:
                pass
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "主窗口仍有登记或核对操作正在执行。请等待完成后关闭窗口，"
                "避免留下未完成的本地记录。",
                parent=self.root,
            )
            return
        self.root.destroy()

    # --------------------------------------------------------------- 辅助方法

    def _update_key_text(self) -> None:
        key_id = self.app.active_key.key_id
        state = self.app.key_manager.signing_key_state()
        if state == SigningKeyState.READY:
            text = f"当前签名公钥：{key_id[:16]}…"
        elif state == SigningKeyState.LEGACY_UNENCRYPTED:
            text = "签名私钥：旧版未加密，需显式迁移后签名"
        elif state == SigningKeyState.MISSING:
            text = "签名私钥缺失（核对仍可用），请恢复备份或显式轮换"
        elif state == SigningKeyState.LOCKED:
            text = "签名私钥已锁定"
        elif state == SigningKeyState.VAULT_UNAVAILABLE:
            text = "OS 密钥保管库不可用（核对仍可用）"
        elif state == SigningKeyState.CORRUPT:
            text = "签名私钥状态异常（核对仍可用）"
        else:
            text = "签名密钥尚未初始化"
        color = theme.MUTED if state == SigningKeyState.READY else theme.WARN_FG
        self.key_label.configure(text=text, foreground=color)

    def _update_status(self, message: str) -> None:
        self.status_var.set(message)

    def _run_background(
        self,
        label: str,
        task: Callable[[], Any],
        *,
        on_success: Callable[[Any], None],
        on_error: Callable[[Exception], None],
    ) -> bool:
        """在后台线程执行耗时操作，结果只通过主线程的 after 队列回调。

        返回是否成功开始后台任务；窗口/工作台可据此维护自己的 busy 状态。
        """
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "请等待当前操作完成后再进行下一步操作。",
                parent=self.root,
            )
            return False
        self._busy = True
        self._set_busy(True)
        self._update_status(label)
        queue: queue_module.Queue = queue_module.Queue()

        def runner() -> None:
            try:
                result = task()
            except Exception as exc:  # noqa: BLE001 - 异常完整交回主线程
                queue.put(("error", exc))
            else:
                queue.put(("success", result))

        self._progress_queue = queue
        self._operation_on_success = on_success
        self._operation_on_error = on_error
        threading.Thread(
            target=runner,
            name="cfv-main-worker",
            daemon=True,
        ).start()
        self.root.after(50, self._poll_background)
        return True

    def _poll_background(self) -> None:
        if not self._busy or self._progress_queue is None:
            return
        queue = self._progress_queue
        try:
            kind, payload = queue.get_nowait()
        except queue_module.Empty:
            try:
                if self.root.winfo_exists():
                    self.root.after(50, self._poll_background)
            except tk.TclError:
                pass
            return
        on_success = self._operation_on_success
        on_error = self._operation_on_error
        self._finish_background()
        if kind == "success" and on_success is not None:
            try:
                on_success(payload)
            except Exception as exc:  # noqa: BLE001
                self._show_unexpected("更新界面", exc)
        elif kind == "error" and on_error is not None:
            try:
                on_error(payload)
            except Exception as exc:  # noqa: BLE001
                self._show_unexpected("显示错误", exc)

    def _finish_background(self) -> None:
        self._busy = False
        self._progress_queue = None
        self._operation_on_success = None
        self._operation_on_error = None
        try:
            self._set_busy(False)
        except tk.TclError:
            pass

    def _set_busy(self, busy: bool) -> None:
        self.root.configure(cursor="watch" if busy else "")
        self.shell.search_entry.state(["disabled" if busy else "!disabled"])
        if busy:
            for button in (
                self.select_button,
                self.register_button,
                self.verify_button,
                self.history_button,
                self.detail_button,
                self.send_button,
                self.generate_credential_button,
                self.verify_credential_button,
            ):
                button.state(["disabled"])
            self.abe_button.configure(state="disabled")
            self.workbench_button.configure(state="disabled")
            self.export_public_key_button.configure(state="disabled")
        else:
            self.select_button.state(["!disabled"])
            if self._pending_path is None:
                self.register_button.state(["disabled"])
            else:
                self.register_button.state(["!disabled"])
            self.verify_credential_button.state(["!disabled"])
            self.abe_button.configure(state="normal")
            self.workbench_button.configure(state="normal")
            self.export_public_key_button.configure(state="normal")
            self._update_selection_actions()
        try:
            self.root.update_idletasks()
        except tk.TclError:
            pass

    def _show_unexpected(self, action: str, exc: Exception) -> None:
        traceback.print_exc()
        messagebox.showerror(
            f"{action}失败",
            f"{action}未完成：发生意外错误。\n\n{type(exc).__name__}: {exc}",
            parent=self.root,
        )


def run(paths: AppPaths | None = None) -> int:
    """启动桌面程序；启动或初始化失败时给出可读提示。"""
    root = tk.Tk()
    root.withdraw()
    try:
        application = build_application(paths)
    except Exception as exc:
        traceback.print_exc()
        messagebox.showerror(
            "启动失败",
            f"无法初始化本地数据或签名密钥：\n{exc}",
            parent=root,
        )
        root.destroy()
        return 1

    root.deiconify()
    try:
        MainWindow(root, application)
    except Exception as exc:
        traceback.print_exc()
        messagebox.showerror(
            "启动失败",
            f"界面初始化失败：\n{exc}",
            parent=root,
        )
        root.destroy()
        return 1

    root.mainloop()
    return 0
