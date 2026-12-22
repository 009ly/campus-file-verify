"""统一文件工作台：逻辑文件、版本历史、快照验证、恢复和指定版本发送。"""

from __future__ import annotations

import tkinter as tk
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from ..errors import AppError
from . import theme
from .shell import AppShell, ScrollableContent, adaptive_pair


class WorkbenchWindow:
    """文件生命周期工作台。长操作复用主窗口的后台队列，Tk 仅在主线程更新。"""

    def __init__(self, parent: tk.Misc, main_window: Any) -> None:
        self.parent = parent
        self.main_window = main_window
        self.app = main_window.app
        self._busy = False
        self._documents_by_iid: dict[str, Any] = {}
        self._versions_by_iid: dict[str, Any] = {}
        self._loaded_document_id: int | None = None
        self._action_buttons: list[ttk.Button] = []

        self.top = tk.Toplevel(parent)
        self.top.title("文件工作台")
        self.top.configure(bg=theme.BG)
        self.top.transient(parent)
        theme.size_window(self.top, (1280, 760), (620, 500), parent=parent)
        self.top.protocol("WM_DELETE_WINDOW", self._on_close)
        self.family = theme.setup_styles(self.top)

        self.status_var = tk.StringVar(value="就绪。")
        self.verification_var = tk.StringVar(value="")
        self.version_note_var = tk.StringVar(value="")

        self._build_ui()
        self._refresh_documents()

    # ------------------------------------------------------------- 界面

    def _build_ui(self) -> None:
        self.shell = AppShell(self.top, "文件管理 / 文件工作台")
        self.shell.add_item("verify", "登记与核对", "file", self._on_close)
        self.shell.add_item("workbench", "文件工作台", "folder", lambda: self.scroll.canvas.yview_moveto(0))
        self.shell.set_active("workbench")
        self.scroll = ScrollableContent(self.shell.content)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        body = self.scroll.body
        body.grid_columnconfigure(0, weight=1)
        ttk.Label(body, text="文件工作台", style="PageTitle.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, theme.dp(self.top, 24)))
        columns = ttk.Frame(body)
        columns.grid(row=1, column=0, sticky="nsew")
        left = ttk.Frame(columns)
        right = ttk.Frame(columns)
        self._build_left(left)
        self._build_right(right)
        adaptive_pair(columns, left, right, threshold=880, weights=(2, 3))
        status = ttk.Label(self.shell.footer, textvariable=self.status_var,
                           style="StatusBar.TLabel", width=1)
        status.grid(row=0, column=0, sticky="ew")
        status.bind("<Configure>", lambda event: status.configure(wraplength=max(1, event.width)))

    def _build_left(self, parent: ttk.Frame) -> None:
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)
        card = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        card.grid(row=0, column=0, sticky="nsew")
        card.grid_rowconfigure(1, weight=1)
        card.grid_columnconfigure(0, weight=1)

        heading = ttk.Frame(card, style="Card.TFrame")
        heading.grid(row=0, column=0, sticky="ew", pady=(0, 9))
        ttk.Label(heading, text="逻辑文件", style="Section.Card.TLabel").pack(side="left")
        self.register_file_button = ttk.Button(
            heading, text="登记文件…", command=self._register_new_file, style="Primary.TButton",
        )
        self.register_file_button.pack(side="right")
        self._action_buttons.append(self.register_file_button)

        tree_frame = ttk.Frame(card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        columns = ("title", "versions", "latest", "time")
        self.document_tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            height=8,
            selectmode="browse",
        )
        headings = {
            "title": "文件",
            "versions": "版本数",
            "latest": "最新版本",
            "time": "登记时间",
        }
        scale = self.top.winfo_fpixels("1i") / 96
        widths = {"title": 145, "versions": 60, "latest": 74, "time": 148}
        for column in columns:
            self.document_tree.heading(column, text=headings[column], anchor="w")
            self.document_tree.column(
                column,
                width=round(widths[column] * scale),
                minwidth=round(55 * scale),
                anchor="w",
                stretch=column == "title",
            )
        self.document_tree.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.document_tree.yview
        )
        scrollbar.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(
            tree_frame, orient="horizontal", command=self.document_tree.xview
        )
        horizontal.grid(row=1, column=0, sticky="ew")
        self.document_tree.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal.set)
        self.document_tree.tag_configure("stripe", background=theme.STRIPE)
        self.document_tree.bind("<<TreeviewSelect>>", self._on_document_select)
        self.empty_documents = ttk.Label(
            tree_frame, text="还没有登记文件", style="Muted.Card.TLabel",
        )

    def _build_right(self, parent: ttk.Frame) -> None:
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        version_card = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        version_card.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        version_card.grid_rowconfigure(1, weight=1)
        version_card.grid_columnconfigure(0, weight=1)
        top_row = ttk.Frame(version_card, style="Card.TFrame")
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)
        ttk.Label(
            top_row,
            text="版本历史",
            style="Section.Card.TLabel",
        ).grid(row=0, column=0, sticky="w")
        self.refresh_button = ttk.Button(
            top_row,
            text="刷新",
            command=self._refresh_from_button,
        )
        self.refresh_button.grid(row=0, column=1, padx=(8, 0))

        tree_frame = ttk.Frame(version_card, style="Card.TFrame")
        tree_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        columns = (
            "version",
            "created_at",
            "sha256",
            "note",
            "registration",
            "origin",
            "snapshot",
        )
        self.version_tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            displaycolumns=("version", "snapshot", "created_at", "note", "sha256", "registration", "origin"),
            show="headings",
            height=9,
            selectmode="browse",
        )
        headings = {
            "version": "版本",
            "created_at": "创建时间",
            "sha256": "SHA-256 摘要",
            "note": "修改说明",
            "registration": "登记编号",
            "origin": "来源",
            "snapshot": "快照",
        }
        widths = {
            "version": 55,
            "created_at": 145,
            "sha256": 138,
            "note": 145,
            "registration": 75,
            "origin": 55,
            "snapshot": 55,
        }
        scale = self.top.winfo_fpixels("1i") / 96
        for column in columns:
            self.version_tree.heading(column, text=headings[column], anchor="w")
            self.version_tree.column(
                column,
                width=round(widths[column] * scale),
                minwidth=round(48 * scale),
                anchor="w",
                stretch=column in {"sha256", "note"},
            )
        self.version_tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.version_tree.yview
        )
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(
            tree_frame, orient="horizontal", command=self.version_tree.xview
        )
        horizontal.grid(row=1, column=0, sticky="ew")
        self.version_tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )
        self.version_tree.tag_configure("stripe", background=theme.STRIPE)
        self.version_tree.bind("<<TreeviewSelect>>", self._on_version_select)

        details_card = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        details_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        details_card.grid_columnconfigure(0, weight=1)
        ttk.Label(details_card, text="所选版本", style="Section.Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, 7)
        )
        self.details_text = tk.Text(
            details_card, height=6, width=1, wrap="char", bg=theme.NEUTRAL_BG,
            fg=theme.INK, font=(self.family, 9), borderwidth=0, highlightthickness=0,
            padx=8, pady=5, state="disabled",
        )
        self.details_text.grid(row=1, column=0, sticky="ew")
        details_scroll = ttk.Scrollbar(
            details_card, orient="vertical", command=self.details_text.yview
        )
        details_scroll.grid(row=1, column=1, sticky="ns")
        self.details_text.configure(yscrollcommand=details_scroll.set)
        verification_label = ttk.Label(
            details_card,
            textvariable=self.verification_var,
            style="Muted.Card.TLabel",
            justify="left",
            width=1,
        )
        verification_label.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        verification_label.bind(
            "<Configure>",
            lambda event: verification_label.configure(wraplength=max(1, event.width)),
        )

        actions = ttk.Frame(parent, style="Panel.TFrame", padding=theme.dp(self.top, 24))
        actions.grid(row=2, column=0, sticky="ew")
        actions.grid_columnconfigure(1, weight=1)
        ttk.Label(actions, text="版本说明（可选）：", style="Card.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        self.version_note_entry = ttk.Entry(
            actions, textvariable=self.version_note_var
        )
        self.version_note_entry.grid(row=0, column=1, sticky="ew", padx=(6, 0))

        buttons = ttk.Frame(actions, style="Card.TFrame")
        buttons.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        buttons.grid_columnconfigure((0, 1, 2), weight=1, uniform="version-action")
        self.register_version_button = self._action_button(
            buttons,
            "登记新版本…",
            self._register_new_version,
        )
        self.verify_version_button = self._action_button(
            buttons,
            "验证版本",
            self._verify_selected_version,
        )
        self.restore_version_button = self._action_button(
            buttons,
            "恢复为新版本…",
            self._restore_selected_version,
        )
        self.send_version_button = self._action_button(
            buttons,
            "安全发送…",
            self._send_selected_version,
        )
        self.adopt_snapshot_button = self._action_button(
            buttons,
            "补存快照",
            self._adopt_legacy_snapshot,
        )

        for index, button in enumerate((
            self.register_version_button, self.verify_version_button, self.restore_version_button,
            self.send_version_button, self.adopt_snapshot_button,
        )):
            row, column = divmod(index, 3)
            button.grid(row=row, column=column, sticky="ew", padx=(0, 6), pady=(0, 6))

    def _action_button(
        self,
        parent: ttk.Frame,
        text: str,
        command,
    ) -> ttk.Button:
        button = ttk.Button(parent, text=text, command=command)
        self._action_buttons.append(button)
        return button

    def _show_version_details(self, text: str) -> None:
        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("1.0", text)
        self.details_text.configure(state="disabled")
        self.details_text.yview_moveto(0)

    # ------------------------------------------------------------- 数据加载

    def _refresh_from_button(self) -> None:
        document = self._selected_document()
        version = self._selected_version()
        self._refresh_documents(
            select_document_id=document.id if document else None,
            select_version_id=version.id if version else None,
        )

    def _refresh_documents(
        self,
        *,
        select_document_id: int | None = None,
        select_version_id: int | None = None,
    ) -> None:
        try:
            documents = self.app.document_service.list_documents()
        except Exception as exc:  # noqa: BLE001
            self._show_unexpected("读取逻辑文件", exc)
            documents = []
        self.document_tree.delete(*self.document_tree.get_children())
        self._documents_by_iid = {}
        for index, document in enumerate(documents):
            try:
                versions = self.app.database.list_document_versions(document.id)
            except Exception:
                versions = []
            latest = versions[0] if versions else None
            iid = str(document.id)
            self._documents_by_iid[iid] = document
            self.document_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    document.title,
                    len(versions),
                    f"v{latest.version_number}" if latest else "—",
                    latest.created_at if latest else "—",
                ),
                tags=("stripe",) if index % 2 else (),
            )
        if documents:
            self.empty_documents.place_forget()
        else:
            self.empty_documents.place(relx=0.5, rely=0.45, anchor="center")
        target = None
        if select_document_id is not None and str(select_document_id) in self._documents_by_iid:
            target = str(select_document_id)
        elif self.document_tree.get_children():
            target = self.document_tree.get_children()[0]
        if target is None:
            self._loaded_document_id = None
            self._versions_by_iid = {}
            self.version_tree.delete(*self.version_tree.get_children())
            self._show_version_details("在左侧登记文件后，可在此查看对应版本。")
            self.verification_var.set("")
            self.status_var.set("尚无逻辑文件。")
            self._refresh_button_states()
            return
        self.document_tree.selection_set(target)
        self.document_tree.focus(target)
        self.document_tree.see(target)
        self._load_versions(
            int(target),
            select_version_id=select_version_id,
        )

    def _on_document_select(self, _event: object | None = None) -> None:
        document = self._selected_document()
        if document is None:
            return
        if self._loaded_document_id == document.id:
            return
        self._load_versions(document.id)

    def _load_versions(
        self,
        document_id: int,
        *,
        select_version_id: int | None = None,
    ) -> None:
        self._loaded_document_id = document_id
        try:
            versions = self.app.database.list_document_versions(document_id)
        except Exception as exc:  # noqa: BLE001
            self._show_unexpected("读取文件版本", exc)
            versions = []
        self.version_tree.delete(*self.version_tree.get_children())
        self._versions_by_iid = {}
        for index, version in enumerate(versions):
            try:
                registration = self.app.database.get_registration(version.registration_id)
            except Exception:
                registration = None
            snapshot_available = bool(
                registration
                and self.app.snapshot_store.has_snapshot(registration.digest)
            )
            iid = str(version.id)
            self._versions_by_iid[iid] = version
            self.version_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    f"v{version.version_number}",
                    version.created_at,
                    registration.digest if registration else "—",
                    version.note or "—",
                    version.registration_id,
                    "恢复" if version.origin == "restored" else "登记",
                    "有" if snapshot_available else "无",
                ),
                tags=("stripe",) if index % 2 else (),
            )
        target = None
        if select_version_id is not None and str(select_version_id) in self._versions_by_iid:
            target = str(select_version_id)
        elif self.version_tree.get_children():
            target = self.version_tree.get_children()[0]
        if target is not None:
            self.version_tree.selection_set(target)
            self.version_tree.focus(target)
            self.version_tree.see(target)
        self._on_version_select()

    def _selected_document(self):
        selection = self.document_tree.selection()
        if not selection:
            return None
        return self._documents_by_iid.get(selection[0])

    def _selected_version(self):
        selection = self.version_tree.selection()
        if not selection:
            return None
        return self._versions_by_iid.get(selection[0])

    def _on_version_select(self, _event: object | None = None) -> None:
        version = self._selected_version()
        if version is None:
            self._show_version_details("尚未选择版本。")
            self.verification_var.set("")
            self._refresh_button_states()
            return
        try:
            registration = self.app.database.get_registration(version.registration_id)
        except Exception as exc:  # noqa: BLE001
            self._show_unexpected("读取版本详情", exc)
            registration = None
        if registration is None:
            self._show_version_details("版本关联的登记记录无法读取。")
            self.verification_var.set("")
            self._refresh_button_states()
            return
        snapshot_available = self.app.snapshot_store.has_snapshot(registration.digest)
        restored = (
            f"；恢复自版本 {version.restored_from_version_id}"
            if version.restored_from_version_id is not None
            else ""
        )
        self._show_version_details(
            f"版本：v{version.version_number}    登记编号：{version.registration_id}"
            f"    来源：{'恢复' if version.origin == 'restored' else '登记'}{restored}\n"
            f"SHA-256：{registration.digest}\n"
            f"原登记路径：{registration.file_path}\n"
            f"签名者公钥：{registration.key_id}\n"
            f"修改说明：{version.note or '（无）'}\n"
            f"历史快照：{'已保存（加密）' if snapshot_available else '未保存'}"
        )
        self.verification_var.set("")
        self._refresh_button_states()

    # ------------------------------------------------------------- 后台任务

    def _refresh_button_states(self) -> None:
        for button in self._action_buttons:
            button.state(["!disabled"])
        self.refresh_button.state(["!disabled"])
        if self._busy:
            for button in self._action_buttons:
                button.state(["disabled"])
            self.refresh_button.state(["disabled"])
            return
        document = self._selected_document()
        version = self._selected_version()
        if document is None:
            self.register_version_button.state(["disabled"])
        if version is None:
            for button in (
                self.verify_version_button,
                self.restore_version_button,
                self.send_version_button,
                self.adopt_snapshot_button,
            ):
                button.state(["disabled"])
            return
        try:
            registration = self.app.database.get_registration(version.registration_id)
        except Exception:
            registration = None
        available = bool(
            registration
            and self.app.snapshot_store.has_snapshot(registration.digest)
        )
        if not available:
            self.restore_version_button.state(["disabled"])
            self.send_version_button.state(["disabled"])
        else:
            self.adopt_snapshot_button.state(["disabled"])

    def _run_operation(
        self,
        label: str,
        task,
        on_success,
        *,
        on_error=None,
    ) -> None:
        if self._busy:
            return
        if self.main_window._busy:
            messagebox.showinfo(
                "操作进行中",
                "主窗口有其他后台操作正在执行，请完成后再试。",
                parent=self.top,
            )
            return
        self._busy = True
        self.version_note_entry.state(["disabled"])
        self.status_var.set(label)
        self._refresh_button_states()

        def success(result) -> None:
            self._busy = False
            self.version_note_entry.state(["!disabled"])
            self._refresh_button_states()
            on_success(result)

        def error(exc: Exception) -> None:
            self._busy = False
            self.version_note_entry.state(["!disabled"])
            self._refresh_button_states()
            self.status_var.set("操作失败。")
            if on_error is not None:
                on_error(exc)
                return
            if isinstance(exc, (AppError, OSError)):
                messagebox.showerror("操作失败", str(exc), parent=self.top)
            else:
                traceback.print_exc()
                messagebox.showerror(
                    "操作失败",
                    f"发生意外错误（{type(exc).__name__}），本次操作未完成。",
                    parent=self.top,
                )

        started = self.main_window._run_background(
            label,
            task,
            on_success=success,
            on_error=error,
        )
        if not started:
            self._busy = False
            self.version_note_entry.state(["!disabled"])
            self._refresh_button_states()

    def _show_unexpected(self, action: str, exc: Exception) -> None:
        traceback.print_exc()
        messagebox.showerror(
            f"{action}失败",
            f"{action}时发生意外错误（{type(exc).__name__}）。",
            parent=self.top,
        )

    # ------------------------------------------------------------- 操作

    def _register_new_file(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.top,
            title="选择需要登记的文件",
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            return
        source = Path(chosen)
        note = self.version_note_var.get().strip()

        def task():
            return self.app.registration_service.register_file(
                source,
                note=note,
            )

        def done(record) -> None:
            version = self.app.database.get_version_by_registration(record.id)
            document_id = version.document_id if version else None
            version_id = version.id if version else None
            self.version_note_var.set("")
            self._refresh_documents(
                select_document_id=document_id,
                select_version_id=version_id,
            )
            self.main_window._load_registrations(select_id=record.id)
            label = f"版本 v{version.version_number}" if version else "新版本"
            self.status_var.set(f"登记完成：登记编号 {record.id}（{label}）。")
            messagebox.showinfo(
                "登记完成",
                "文件已登记并保存加密历史快照。\n\n"
                f"登记编号：{record.id}\n"
                f"逻辑文件：{label}\n"
                f"SHA-256：{record.digest}",
                parent=self.top,
            )

        self._run_operation("正在登记文件并保存加密快照…", task, done)

    def _register_new_version(self) -> None:
        document = self._selected_document()
        if document is None:
            messagebox.showinfo(
                "尚未选择逻辑文件",
                "请先在左侧选择一个逻辑文件，再登记新版本。",
                parent=self.top,
            )
            return
        open_options: dict[str, Any] = {
            "parent": self.top,
            "title": "选择该逻辑文件的新版本文件",
            "filetypes": [("所有文件", "*.*")],
        }
        versions = self.app.database.list_document_versions(document.id)
        if versions:
            latest_registration = self.app.database.get_registration(
                versions[0].registration_id
            )
            if latest_registration and Path(latest_registration.file_path).is_file():
                open_options["initialdir"] = str(
                    Path(latest_registration.file_path).parent
                )
                open_options["initialfile"] = Path(
                    latest_registration.file_path
                ).name
        chosen = filedialog.askopenfilename(**open_options)
        if not chosen:
            return
        source = Path(chosen)
        note = self.version_note_var.get().strip()

        def task():
            return self.app.document_service.register_new_version(
                document.id,
                source,
                note=note,
            )

        def done(record) -> None:
            version = self.app.database.get_version_by_registration(record.id)
            version_id = version.id if version else None
            self.version_note_var.set("")
            self._refresh_documents(
                select_document_id=document.id,
                select_version_id=version_id,
            )
            self.main_window._load_registrations(select_id=record.id)
            label = f"版本 v{version.version_number}" if version else "新版本"
            self.status_var.set(f"登记完成：登记编号 {record.id}（{label}）。")
            messagebox.showinfo(
                "新版本已登记",
                "文件已作为同一逻辑文件的新版本登记，并保存加密快照。\n\n"
                f"逻辑文件：{document.title}\n"
                f"新版本：{label}\n"
                f"登记编号：{record.id}\n"
                f"SHA-256：{record.digest}",
                parent=self.top,
            )

        self._run_operation("正在登记新版本并保存加密快照…", task, done)

    def _verify_selected_version(self) -> None:
        version = self._selected_version()
        if version is None:
            return

        def task():
            return self.app.document_service.verify_version(version.id)

        def done(result) -> None:
            self.verification_var.set(result.message)
            self.status_var.set(result.message)
            lines = (
                f"版本：v{result.version.version_number}\n"
                f"历史快照可用：{'是' if result.snapshot_available else '否'}\n"
                f"快照解密/摘要验证：{'通过' if result.snapshot_verified else '未通过/未执行'}\n"
                f"登记签名验证：{'通过' if result.signature_verified else '未通过'}"
            )
            if result.ok:
                messagebox.showinfo(
                    "版本验证通过",
                    result.message + "\n\n" + lines,
                    parent=self.top,
                )
            else:
                messagebox.showwarning(
                    "版本验证未完全通过",
                    result.message + "\n\n" + lines,
                    parent=self.top,
                )

        self._run_operation("正在验证历史版本快照与登记签名…", task, done)

    def _restore_selected_version(self) -> None:
        version = self._selected_version()
        if version is None:
            return
        registration = self.app.database.get_registration(version.registration_id)
        if registration is None:
            return
        if not self.app.snapshot_store.has_snapshot(registration.digest):
            messagebox.showinfo(
                "没有历史快照",
                "该版本没有保存加密历史快照。请先使用“补存当前文件快照”，"
                "且只有原路径当前内容仍与历史摘要一致时才能补存。",
                parent=self.top,
            )
            return
        original = Path(registration.file_name)
        suggested = f"{original.stem}-v{version.version_number}{original.suffix}"
        chosen = filedialog.asksaveasfilename(
            parent=self.top,
            title="恢复历史版本为新文件",
            initialfile=suggested,
            defaultextension=original.suffix,
            filetypes=[("所有文件", "*.*")],
        )
        if not chosen:
            return
        target = Path(chosen)
        if target.exists():
            messagebox.showerror(
                "恢复目标已存在",
                "恢复历史版本不会覆盖已有文件，请选择不存在的目标路径。",
                parent=self.top,
            )
            return
        note = self.version_note_var.get().strip() or None

        def task():
            return self.app.document_service.restore_version(
                version.id,
                target,
                note=note,
            )

        def done(record) -> None:
            new_version = self.app.database.get_version_by_registration(record.id)
            version_id = new_version.id if new_version else None
            self.version_note_var.set("")
            self._refresh_documents(
                select_document_id=version.document_id,
                select_version_id=version_id,
            )
            self.main_window._load_registrations(select_id=record.id)
            label = f"版本 v{new_version.version_number}" if new_version else "新版本"
            self.status_var.set(f"历史版本恢复完成并形成{label}（登记编号 {record.id}）。")
            messagebox.showinfo(
                "历史版本恢复完成",
                "历史快照已恢复到目标文件，并作为同一逻辑文件的新版本登记。\n\n"
                f"恢复出的新版本：{label}\n"
                f"新登记编号：{record.id}\n"
                f"目标文件：{target}\n"
                f"版本说明：{new_version.note if new_version else ''}",
                parent=self.top,
            )

        self._run_operation("正在恢复历史版本并登记为新版本…", task, done)

    def _send_selected_version(self) -> None:
        version = self._selected_version()
        if version is None:
            return
        registration = self.app.database.get_registration(version.registration_id)
        if registration is None:
            return
        if not self.app.snapshot_store.has_snapshot(registration.digest):
            messagebox.showinfo(
                "没有历史快照",
                "该版本没有可用的加密历史快照，无法安全发送。",
                parent=self.top,
            )
            return

        def task():
            return self.app.document_service.materialize_version(version.id)

        def done(materialized: Path) -> None:
            try:
                self.main_window._open_abe(
                    prefill_source=materialized,
                    source_registration_id=version.registration_id,
                    source_verify_path=self.app.verification_service.verify_path,
                    source_is_temporary=True,
                )
            except Exception:
                self.app.document_service.cleanup_materialized(materialized)
                raise
            self.status_var.set(
                "已在 ABE 安全发送页预填该历史版本（临时副本会在 ABE 窗口关闭"
                "或切换来源文件时清理）。"
            )

        self._run_operation("正在解密历史快照并准备安全发送…", task, done)

    def _adopt_legacy_snapshot(self) -> None:
        version = self._selected_version()
        if version is None:
            return

        def task():
            return self.app.document_service.adopt_legacy_snapshot(version.id)

        def done(result) -> None:
            self._refresh_documents(
                select_document_id=version.document_id,
                select_version_id=version.id,
            )
            if result.created:
                message = "已将原路径当前文件补存为该历史版本的加密快照。"
            else:
                message = "该版本已有加密快照，并已验证通过；未创建新快照。"
            self.status_var.set(message)
            messagebox.showinfo("快照检查完成", message, parent=self.top)

        self._run_operation("正在检查并补存历史版本快照…", task, done)

    # ------------------------------------------------------------- 关闭

    def _on_close(self) -> None:
        if self._busy:
            messagebox.showinfo(
                "操作进行中",
                "请等待当前文件工作台操作完成后再关闭窗口。",
                parent=self.top,
            )
            return
        self.top.destroy()


__all__ = ["WorkbenchWindow"]
