#!/usr/bin/env python3
"""生成 docs/ABE_安全分发_演示.pptx（需 python-pptx）。

推荐用带 python-pptx 的解释器运行，例如：
    <bundled python> scripts/build_abe_presentation.py
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
OUTPUT = ROOT / "docs" / "ABE_安全分发_演示.pptx"

# ---- 视觉常量 -------------------------------------------------------------
NAVY = RGBColor(0x10, 0x2A, 0x43)
NAVY_2 = RGBColor(0x1A, 0x3A, 0x58)
BLUE = RGBColor(0x1E, 0x5F, 0xA8)
ACCENT = RGBColor(0x2F, 0x80, 0xED)
LIGHT = RGBColor(0xF2, 0xF6, 0xFB)
MID = RGBColor(0xE6, 0xEF, 0xF8)
BORDER = RGBColor(0xCF, 0xDB, 0xE8)
TEXT = RGBColor(0x25, 0x30, 0x3D)
MUTED = RGBColor(0x5D, 0x6B, 0x7A)
GREEN = RGBColor(0x18, 0x76, 0x49)
GREEN_BG = RGBColor(0xE9, 0xF5, 0xEF)
RED = RGBColor(0xB4, 0x2D, 0x2D)
RED_BG = RGBColor(0xFB, 0xEC, 0xEC)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GOLD = RGBColor(0xF2, 0xC4, 0x62)

BODY_FONT = "Microsoft YaHei"
MONO_FONT = "Consolas"

SLIDE_W = 13.333
SLIDE_H = 7.5
TOTAL_SLIDES = 14


def _set_font(run, size: float, *, bold: bool = False, color: RGBColor = TEXT,
              font: str = BODY_FONT, italic: bool = False) -> None:
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.name = font
    run.font.color.rgb = color
    rpr = run._r.get_or_add_rPr()
    latin = rpr.find(qn("a:latin"))
    for tag in ("a:ea", "a:cs"):
        element = rpr.find(qn(tag))
        if element is None:
            element = rpr.makeelement(qn(tag), {})
            if tag == "a:ea" and latin is not None:
                latin.addnext(element)
            elif tag == "a:cs":
                ea = rpr.find(qn("a:ea"))
                if ea is not None:
                    ea.addnext(element)
                else:
                    rpr.append(element)
            else:
                rpr.append(element)
        element.set("typeface", font)


def add_para(text_frame, text: str, *, size: float = 16, bold: bool = False,
             color: RGBColor = TEXT, font: str = BODY_FONT,
             align=PP_ALIGN.LEFT, space_before: float = 0,
             space_after: float = 4, line_spacing: float = 1.05):
    paragraph = text_frame.add_paragraph()
    paragraph.alignment = align
    paragraph.space_before = Pt(space_before)
    paragraph.space_after = Pt(space_after)
    paragraph.line_spacing = line_spacing
    run = paragraph.add_run()
    run.text = text
    _set_font(run, size, bold=bold, color=color, font=font)
    return paragraph


def add_textbox(slide, x: float, y: float, w: float, h: float,
                paragraphs: list[dict], *, margin: float = 0.02,
                anchor=MSO_ANCHOR.TOP):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = Inches(margin)
    tf.margin_right = Inches(margin)
    tf.margin_top = Inches(margin)
    tf.margin_bottom = Inches(margin)
    for index, spec in enumerate(paragraphs):
        text = spec.pop("text")
        if index == 0:
            paragraph = tf.paragraphs[0]
            paragraph.alignment = spec.get("align", PP_ALIGN.LEFT)
            paragraph.space_before = Pt(spec.get("space_before", 0))
            paragraph.space_after = Pt(spec.get("space_after", 4))
            paragraph.line_spacing = spec.get("line_spacing", 1.05)
            run = paragraph.add_run()
            run.text = text
            _set_font(run, spec.get("size", 16), bold=spec.get("bold", False),
                      color=spec.get("color", TEXT),
                      font=spec.get("font", BODY_FONT))
        else:
            paragraph = add_para(tf, text, **spec)
    return box


def add_header(slide, kicker: str, title: str) -> None:
    add_textbox(
        slide, 0.55, 0.24, 12.23, 0.28,
        [{"text": kicker, "size": 11, "bold": True, "color": ACCENT,
          "space_after": 0}],
    )
    add_textbox(
        slide, 0.55, 0.48, 12.23, 0.68,
        [{"text": title, "size": 27, "bold": True, "color": NAVY,
          "space_after": 0}],
    )
    # 标题下方的小强调线
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.55), Inches(1.16),
        Inches(0.92), Pt(2.4),
    )
    line.fill.solid()
    line.fill.fore_color.rgb = ACCENT
    line.line.fill.background()
    line.shadow.inherit = False


def add_footer(slide, index: int) -> None:
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.55), Inches(7.07),
        Inches(12.23), Pt(0.8),
    )
    line.fill.solid()
    line.fill.fore_color.rgb = BORDER
    line.line.fill.background()
    line.shadow.inherit = False
    add_textbox(
        slide, 0.55, 7.11, 10.9, 0.25,
        [{"text": "面向文件安全的管理与验证系统 · FABESA 图 4 KP-ABE 安全分发扩展",
          "size": 8.5, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_textbox(
        slide, 11.8, 7.11, 0.98, 0.25,
        [{"text": f"{index} / {TOTAL_SLIDES}", "size": 8.5, "color": MUTED,
          "align": PP_ALIGN.RIGHT, "space_after": 0}],
        margin=0,
    )


def add_card(slide, x: float, y: float, w: float, h: float, title: str,
             lines: list[str], *, title_size: float = 15.5,
             body_size: float = 12.5, fill: RGBColor = LIGHT,
             title_color: RGBColor = BLUE, border: RGBColor = BORDER,
             body_color: RGBColor = TEXT, bullet: bool = True,
             line_spacing: float = 1.04):
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = border
    shape.line.width = Pt(0.8)
    shape.shadow.inherit = False
    try:
        shape.adjustments[0] = 0.06
    except (IndexError, ValueError):
        pass
    tf = shape.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = Inches(0.18)
    tf.margin_right = Inches(0.18)
    tf.margin_top = Inches(0.14)
    tf.margin_bottom = Inches(0.10)
    add_para(tf, title, size=title_size, bold=True, color=title_color,
             space_after=5)
    for line in lines:
        prefix = "• " if bullet else ""
        add_para(tf, prefix + line, size=body_size, color=body_color,
                 space_after=2, line_spacing=line_spacing)
    return shape


def add_bullets_box(slide, x: float, y: float, w: float, h: float,
                    lines: list[str], *, size: float = 14,
                    color: RGBColor = TEXT, bullet: str = "• ",
                    space_after: float = 5):
    paragraphs = []
    for line in lines:
        paragraphs.append({"text": bullet + line, "size": size, "color": color,
                           "space_after": space_after})
    return add_textbox(slide, x, y, w, h, paragraphs)


def add_table(slide, x: float, y: float, w: float, h: float,
              rows: list[list[str]], *, col_widths: list[float],
              row_heights: list[float] | None = None,
              header: bool = True, font_size: float = 12,
              header_fill: RGBColor = NAVY,
              header_color: RGBColor = WHITE,
              cell_fills: dict[tuple[int, int], RGBColor] | None = None,
              cell_colors: dict[tuple[int, int], RGBColor] | None = None,
              bold_cells: set[tuple[int, int]] | None = None):
    shape = slide.shapes.add_table(
        len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w), Inches(h)
    )
    table = shape.table
    for col_index, width in enumerate(col_widths):
        table.columns[col_index].width = Inches(width)
    if row_heights:
        for row_index, height in enumerate(row_heights):
            table.rows[row_index].height = Inches(height)
    cell_fills = cell_fills or {}
    cell_colors = cell_colors or {}
    bold_cells = bold_cells or set()
    for row_index, row in enumerate(rows):
        for col_index, value in enumerate(row):
            cell = table.cell(row_index, col_index)
            cell.margin_left = Inches(0.07)
            cell.margin_right = Inches(0.07)
            cell.margin_top = Inches(0.04)
            cell.margin_bottom = Inches(0.04)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            if (row_index, col_index) in cell_fills:
                cell.fill.fore_color.rgb = cell_fills[(row_index, col_index)]
            elif header and row_index == 0:
                cell.fill.fore_color.rgb = header_fill
            else:
                cell.fill.fore_color.rgb = WHITE if row_index % 2 else LIGHT
            tf = cell.text_frame
            tf.clear()
            tf.word_wrap = True
            paragraph = tf.paragraphs[0]
            paragraph.alignment = PP_ALIGN.CENTER
            paragraph.space_after = Pt(0)
            lines = value.split("\n")
            for line_index, line in enumerate(lines):
                if line_index:
                    paragraph = add_para(tf, line, size=font_size,
                                         color=cell_colors.get(
                                             (row_index, col_index),
                                             header_color if header and row_index == 0 else TEXT,
                                         ),
                                         align=PP_ALIGN.CENTER, space_after=0,
                                         line_spacing=1.0)
                    for run in paragraph.runs:
                        _set_font(
                            run, font_size,
                            bold=(header and row_index == 0) or (row_index, col_index) in bold_cells,
                            color=cell_colors.get(
                                (row_index, col_index),
                                header_color if header and row_index == 0 else TEXT,
                            ),
                        )
                else:
                    run = paragraph.add_run()
                    run.text = line
                    _set_font(
                        run, font_size,
                        bold=(header and row_index == 0) or (row_index, col_index) in bold_cells,
                        color=cell_colors.get(
                            (row_index, col_index),
                            header_color if header and row_index == 0 else TEXT,
                        ),
                    )
    return table


def add_picture_fit_height(slide, path: Path, x: float, y: float,
                           height: float, *, crop_top: float = 0,
                           crop_bottom: float = 0, crop_left: float = 0,
                           crop_right: float = 0,
                           border: bool = True) -> float:
    picture = slide.shapes.add_picture(str(path), Inches(0), Inches(0))
    px_w, px_h = picture.image.size
    visible_w = px_w * (1 - crop_left - crop_right)
    visible_h = px_h * (1 - crop_top - crop_bottom)
    picture.crop_left = crop_left
    picture.crop_right = crop_right
    picture.crop_top = crop_top
    picture.crop_bottom = crop_bottom
    picture.height = Inches(height)
    picture.width = Inches(height * visible_w / visible_h)
    picture.left = Inches(x)
    picture.top = Inches(y)
    if border:
        picture.line.color.rgb = BORDER
        picture.line.width = Pt(0.75)
    return picture.width / 914400


def add_arrow(slide, x: float, y: float, w: float, h: float,
              color: RGBColor = ACCENT) -> None:
    arrow = slide.shapes.add_shape(
        MSO_SHAPE.RIGHT_ARROW, Inches(x), Inches(y), Inches(w), Inches(h)
    )
    arrow.fill.solid()
    arrow.fill.fore_color.rgb = color
    arrow.line.fill.background()
    arrow.shadow.inherit = False


def add_footer_all(prs) -> None:
    for index, slide in enumerate(prs.slides, start=1):
        if index in (1, TOTAL_SLIDES):
            continue
        add_footer(slide, index)


def add_notes(slide, text: str) -> None:
    slide.notes_slide.notes_text_frame.text = text


def build() -> None:
    prs = Presentation()
    prs.slide_width = Inches(SLIDE_W)
    prs.slide_height = Inches(SLIDE_H)
    blank = prs.slide_layouts[6]

    # ===================== 1. 封面 =====================
    slide = prs.slides.add_slide(blank)
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = NAVY
    # 右上角装饰
    deco = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(10.6), Inches(-0.3),
        Inches(3.2), Inches(2.1),
    )
    deco.fill.solid()
    deco.fill.fore_color.rgb = NAVY_2
    deco.line.fill.background()
    deco.rotation = -18
    deco.shadow.inherit = False

    bar = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.82), Inches(1.28),
        Inches(0.12), Inches(2.0),
    )
    bar.fill.solid()
    bar.fill.fore_color.rgb = GOLD
    bar.line.fill.background()
    bar.shadow.inherit = False
    add_textbox(
        slide, 0.82, 0.74, 8.5, 0.35,
        [{"text": "FABESA · FIG. 4 KP-ABE · 阶段 0–8", "size": 13,
          "bold": True, "color": GOLD, "space_after": 0}],
        margin=0,
    )
    add_textbox(
        slide, 1.12, 1.25, 10.9, 2.2,
        [
            {"text": "面向文件安全的管理与验证系统", "size": 38, "bold": True,
             "color": WHITE, "space_after": 10},
            {"text": "基于 FABESA 图 4 KP-ABE 的安全分发扩展", "size": 23,
             "color": RGBColor(0xD7, 0xE6, 0xF7), "space_after": 6},
        ],
        margin=0,
    )
    add_textbox(
        slide, 1.12, 4.25, 10.0, 1.1,
        [
            {"text": "一方加密发布 · 多人按属性条件解密领取", "size": 19,
             "color": WHITE, "space_after": 4},
            {"text": "公开文件显示名与受限属性名称；属性值、正文等保密",
             "size": 14, "color": RGBColor(0xBF, 0xD3, 0xE8), "space_after": 0},
        ],
        margin=0,
    )
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.82), Inches(5.75), Inches(11.65), Pt(1),
    )
    line.fill.solid()
    line.fill.fore_color.rgb = RGBColor(0x4C, 0x6B, 0x88)
    line.line.fill.background()
    line.shadow.inherit = False
    add_textbox(
        slide, 0.82, 5.98, 11.5, 0.65,
        [
            {"text": "课程项目汇报 · 2026 年 12 月", "size": 15,
             "color": RGBColor(0xCB, 0xDB, 0xEC), "space_after": 4},
            {"text": "汇报人：________　组员：________　学号：________　指导教师：________",
             "size": 12, "color": RGBColor(0x9F, 0xB8, 0xD0), "space_after": 0},
        ],
        margin=0,
    )
    add_notes(slide, "开题前定位：这是原有本地文件登记/核对工具的第二类扩展功能。"
                     "用 FABESA 图 4 KP-ABE 与 AES-GCM 混合加密实现一对多安全分发。"
                     "演示数据全部为课程演示数据，不包含真实机密。")

    # ===================== 2. 问题与目标 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "背景 / 问题", "从“核对文件”到“按属性安全分发”")
    add_card(
        slide, 0.55, 1.38, 5.8, 2.18, "原有系统：登记与事后核对",
        [
            "本地登记：路径、SHA-256、RSA-PSS 签名",
            "再次核对：内容是否一致、签名是否通过",
            "目标：确认“文件是否被改动、是否由本机签发”",
        ],
        body_size=13,
    )
    right = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.55), Inches(1.38),
        Inches(6.23), Inches(2.18),
    )
    right.fill.solid()
    right.fill.fore_color.rgb = NAVY
    right.line.fill.background()
    right.shadow.inherit = False
    tf = right.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.22)
    tf.margin_right = Inches(0.22)
    tf.margin_top = Inches(0.16)
    tf.margin_bottom = Inches(0.1)
    add_para(tf, "新增需求（FR-08～FR-19）", size=15.5, bold=True, color=GOLD,
             space_after=7)
    add_para(tf, "一方发送、一方（多人）接收；发送者加密，接收者只有满足属性条件才能解密。",
             size=14.5, color=WHITE, space_after=6)
    add_para(tf, "公开文件显示名与所需属性名称，其余尽量保密。",
             size=14.5, bold=True, color=RGBColor(0xCF, 0xE7, 0xFF),
             space_after=0)

    add_textbox(
        slide, 0.55, 3.78, 12.23, 0.35,
        [{"text": "新增的四条工程约束", "size": 13, "bold": True,
          "color": BLUE, "space_after": 0}],
        margin=0,
    )
    goals = [
        ("访问控制", "按属性签发密钥\n不符合条件不能解密"),
        ("机密性", "文件正文与密钥\n不暴露在公开目录"),
        ("公开面", "只公开文件名和\n受限属性名称"),
        ("可验证交付", "离线运行、可审计\n可备份、可复现测试"),
    ]
    x_positions = [0.55, 3.68, 6.81, 9.94]
    for (title, body), x in zip(goals, x_positions):
        card = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(4.2),
            Inches(2.88), Inches(1.55),
        )
        card.fill.solid()
        card.fill.fore_color.rgb = LIGHT
        card.line.color.rgb = BORDER
        card.line.width = Pt(0.8)
        card.shadow.inherit = False
        tf = card.text_frame
        tf.clear()
        tf.word_wrap = True
        tf.margin_left = Inches(0.16)
        tf.margin_right = Inches(0.16)
        tf.margin_top = Inches(0.13)
        add_para(tf, title, size=14.5, bold=True, color=BLUE, space_after=3)
        add_para(tf, body, size=11.5, color=TEXT, space_after=0,
                 line_spacing=1.05)

    add_textbox(
        slide, 0.55, 6.15, 12.23, 0.55,
        [{"text": "难点：属性授权逻辑（不是简单公钥）、大文件流式加密、公开元数据最小化、离线密钥/备份管理。",
          "size": 12, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "先说明原系统解决什么问题：登记与核对防篡改。"
                     "新需求不是替代，而是新增‘谁能看’：属性条件决定访问。"
                     "强调保密面：公开文件名和属性名，属性值和内容保密。")

    # ===================== 3. 方案选择 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "设计选择", "方案：图 4 KP-ABE + A2BE 适配，把“条件”变成属性集合")
    add_card(
        slide, 0.55, 1.38, 5.92, 2.28, "发送者：每个维度“具体值 / 不限”",
        [
            "构造密文属性集合 S：每维一个 Attribute(d, value) 或 (d, __ANY__)",
            "公开受限属性名称；属性值不进入公开头",
            "发送条件语义固定为各维度合取",
        ],
        body_size=12.5,
    )
    add_card(
        slide, 6.71, 1.38, 6.07, 2.28, "接收者：AND_d (d = own_d OR d = ANY)",
        [
            "A2BE 身份策略：每个维度保留自己的值分支或内部通配分支",
            "4 维 → 最多 8 行 MSP；接收者按公开维度选择 own/ANY",
            "自己值或 ANY；缺失维度只保留 ANY 分支",
        ],
        body_size=12.5,
    )
    add_card(
        slide, 0.55, 3.92, 12.23, 1.1, "A2BE 的实际含义",
        [
            "接收者不知道受限维度的具体值；解密时选 own 或 ANY 行，值不匹配/密文损坏由混合层统一拒绝，不把“缺少哪个值”作为公共提示。",
        ],
        body_size=12.5, title_size=14.5,
    )
    callout = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(5.26),
        Inches(12.23), Inches(1.32),
    )
    callout.fill.solid()
    callout.fill.fore_color.rgb = RGBColor(0xFB, 0xF3, 0xDE)
    callout.line.color.rgb = RGBColor(0xE8, 0xC9, 0x7A)
    callout.line.width = Pt(0.8)
    callout.shadow.inherit = False
    tf = callout.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.2)
    tf.margin_right = Inches(0.2)
    tf.margin_top = Inches(0.12)
    add_para(tf, "为什么不直接做“任意 AND/OR 条件”？", size=14, bold=True,
             color=RGBColor(0x8A, 0x5A, 0x0A), space_after=4)
    add_para(tf, "图 4 是 KP-ABE：发送者只能把属性集合写入密文；任意发送策略需要图 5 的 CP-ABE，属于另一套设计与验收。本版明确不宣称支持任意访问树。",
             size=12.5, color=TEXT, space_after=0)
    add_notes(slide, "把 A2BE 讲清楚：发送者写属性集合 S，接收者密钥策略是 own 或 ANY 的 AND。"
                     "属性名称公开、属性值隐藏；AN D 与合取语义来自图 4 KP-ABE 的能力边界。"
                     "强调不做任意布尔条件，避免“安全分发=CP-ABE”的误解。")

    # ===================== 4. 架构 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "架构", "四类角色、三种本地数据目录、一个共享目录")
    roles = [
        ("AA 属性权威", "受信任\nmsk / pk / schema\nabe.sqlite / 备份"),
        ("发送者", "仅公开参数\npk / schema\n无 msk，可加密"),
        ("共享分发目录", "不可信存储\n只放 .cfvabe\n可导入/导出包"),
        ("接收者", "自己的 .cfvakey\n独立数据目录\n可列表/解密"),
    ]
    x_positions = [0.55, 3.75, 6.95, 10.15]
    for (title, body), x in zip(roles, x_positions):
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(1.42),
            Inches(2.55), Inches(1.48),
        )
        box.fill.solid()
        box.fill.fore_color.rgb = LIGHT if title not in ("共享分发目录",) else MID
        box.line.color.rgb = BORDER
        box.line.width = Pt(0.8)
        box.shadow.inherit = False
        tf = box.text_frame
        tf.clear()
        tf.word_wrap = True
        tf.margin_left = Inches(0.13)
        tf.margin_right = Inches(0.13)
        tf.margin_top = Inches(0.11)
        add_para(tf, title, size=13.5, bold=True, color=BLUE, space_after=3)
        add_para(tf, body, size=11, color=TEXT, space_after=0,
                 line_spacing=1.0)
    for x in (3.22, 6.42, 9.62):
        add_arrow(slide, x, 1.98, 0.34, 0.32)
    for x, label, width in (
        (2.98, "pk/schema", 0.86),
        (6.32, ".cfvabe", 0.62),
        (9.52, "列表/解密", 0.62),
    ):
        add_textbox(slide, x, 2.38, width, 0.22,
                    [{"text": label, "size": 8.5, "color": MUTED,
                      "align": PP_ALIGN.CENTER, "space_after": 0}], margin=0)

    add_card(
        slide, 0.55, 3.35, 5.95, 2.4, "数据与信任边界",
        [
            "AA 数据目录：msk.enc、pk/schema、abe.sqlite、keys/",
            "发送者模式：只有 pk/schema；仍可发布，不能签发",
            "接收者：自包含密钥即可；不需要 AA 状态库",
            "分发目录：只放密文包；写入权限是来源控制手段",
        ],
        body_size=12.2,
    )
    add_card(
        slide, 6.7, 3.35, 6.08, 2.4, "运行与原系统集成",
        [
            "原 app.db、RSA 签名、核对与历史流程不变",
            "ABE 状态独立为 abe.sqlite；启动装配 AbeApplication",
            "主窗口“ABE 安全分发”按钮 + 独立四页签窗口",
            "CLI：init / issue / export-public / import-public / publish / list / decrypt",
        ],
        body_size=12.0,
    )
    band = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(6.02),
        Inches(12.23), Inches(0.58),
    )
    band.fill.solid()
    band.fill.fore_color.rgb = MID
    band.line.fill.background()
    band.shadow.inherit = False
    tf = band.text_frame
    tf.clear()
    tf.margin_left = Inches(0.15)
    tf.margin_top = Inches(0.08)
    add_para(tf, "本地离线 · 无在线账号/服务端 · 共享目录只存密文包 · AA 是受信任角色",
             size=12.5, bold=True, color=NAVY, space_after=0)
    add_notes(slide, "角色分工：AA 受信任；发送者只需要公开参数；接收者自带密钥；分发目录不可信、只存密文。"
                     "本地数据目录分开是为了课堂演示；真实隔离要依靠 Windows 账户/设备。")

    # ===================== 5. 密码学流程 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "FABESA 图 4 → 代码", "四个算法：Setup / KeyGen / Enc / Dec")
    cards = [
        (0.55, 1.36, "Setup(1^λ)",
         ["α, b1, b2 ← random nonzero",
          "pk = (g2^b1, g2^b2, e(g1,g2)^α)",
          "msk = (α, b1, b2)"]),
        (6.83, 1.36, "KeyGen(pk, msk, policy A)",
         ["r ← random; share_i = M_i · (α, v)^T",
          "sk1 = g2^r",
          "sk2,i = g1^share_i · H(π(i))^(−r)",
          "sk3,i = H(0‖π(i))^(r/b1); sk4,i = H(1‖π(i))^(r/b2)"]),
        (0.55, 3.6, "Enc(pk, S, M)",
         ["ct1,i = H(u_i)^s · H(0‖u_i)^s1 · H(1‖u_i)^s2",
          "ct2 = g2^s; ct3 = (g2^b1)^s1; ct4 = (g2^b2)^s2",
          "ct5 = e(g1,g2)^(αs) · M"]),
        (6.83, 3.6, "Dec(ct, sk)",
         ["选满足策略的行子集，求重建系数 γ_i",
          "D1=e(Σγ_i ct1,i, sk1); D2=e(Σγ_i sk2,i, ct2)",
          "D3=e(Σγ_i sk3,i, ct3); D4=e(Σγ_i sk4,i, ct4)",
          "M = ct5 · D3 · D4 / (D1 · D2)"]),
    ]
    for x, y, title, lines in cards:
        card = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y),
            Inches(5.95), Inches(2.0),
        )
        card.fill.solid()
        card.fill.fore_color.rgb = LIGHT
        card.line.color.rgb = BORDER
        card.line.width = Pt(0.8)
        card.shadow.inherit = False
        tf = card.text_frame
        tf.clear()
        tf.word_wrap = True
        tf.margin_left = Inches(0.17)
        tf.margin_right = Inches(0.15)
        tf.margin_top = Inches(0.11)
        add_para(tf, title, size=13.5, bold=True, color=BLUE, space_after=3)
        for line in lines:
            add_para(tf, line, size=11.5, color=TEXT, font=MONO_FONT,
                     space_after=2, line_spacing=1.0)
    add_textbox(
        slide, 0.55, 5.82, 12.23, 0.78,
        [{"text": "实现：pairing.py · schema.py · msp.py · kpabe.py · adaptation.py　|　"
                  "测试：tests/abe/test_pairing.py、test_msp.py、test_kpabe.py",
          "size": 11.5, "color": TEXT, "space_after": 2},
         {"text": "群运算/配对由 mclbn256 1.3.5 提供；H 为带域分离的 HashToG1；IND-CPA/匿名性证明来自 FABESA 论文。",
          "size": 11, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "说明公式不是另起炉灶：Setup/KeyGen/Enc/Dec 与论文图 4 对应，代码中是配对运算与群元素。"
                     "MSP 将接收者策略（AND of OR）展开成矩阵；Dec 用重建系数合并。"
                     "H 的三个域分离用于 A2BE 隐藏属性值。")

    # ===================== 6. 混合加密与公开面 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "混合加密 / .cfvabe", "ABE 封装一个随机 GT 消息，AES-GCM 保护文件")
    flow = [
        ("① ABE KEM", "随机 M ∈ GT\nEnc(pk, S, M)"),
        ("② HKDF-SHA256", "M + package_id\n派生 file/manifest key"),
        ("③ AES-256-GCM", "清单 + 4 MiB 分块\nAAD 绑定公开头"),
        ("④ 原子发布", "临时文件 + replace\n失败清理临时文件"),
    ]
    x_positions = [0.55, 3.72, 6.89, 10.06]
    for (title, body), x in zip(flow, x_positions):
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(1.38),
            Inches(2.75), Inches(1.25),
        )
        box.fill.solid()
        box.fill.fore_color.rgb = LIGHT
        box.line.color.rgb = BORDER
        box.line.width = Pt(0.8)
        box.shadow.inherit = False
        tf = box.text_frame
        tf.clear()
        tf.word_wrap = True
        tf.margin_left = Inches(0.14)
        tf.margin_right = Inches(0.12)
        tf.margin_top = Inches(0.12)
        add_para(tf, title, size=12.5, bold=True, color=BLUE, space_after=3)
        add_para(tf, body, size=11.2, color=TEXT, space_after=0,
                 line_spacing=1.0)
    for x in (3.35, 6.52, 9.69):
        add_arrow(slide, x, 1.86, 0.32, 0.28)

    strip = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(2.95),
        Inches(12.23), Inches(0.68),
    )
    strip.fill.solid()
    strip.fill.fore_color.rgb = NAVY
    strip.line.fill.background()
    strip.shadow.inherit = False
    tf = strip.text_frame
    tf.clear()
    tf.margin_left = Inches(0.15)
    tf.margin_top = Inches(0.08)
    add_para(tf, "CFVABE  |  canonical JSON header  |  ABE ciphertext  |  encrypted manifest  |  file chunks",
             size=11.5, bold=True, color=RGBColor(0xD6, 0xE7, 0xFA),
             font=MONO_FONT, space_after=0, align=PP_ALIGN.CENTER)
    add_card(
        slide, 0.55, 3.88, 5.95, 2.15, "公开（白名单）",
        [
            "文件显示名；受限属性名称",
            "随机包 ID；协议/套件版本；参数指纹；字典版本",
            "必要分节长度；填充后的近似大小（桶）",
        ],
        body_size=12.2, title_color=GREEN, fill=GREEN_BG,
        border=RGBColor(0xB8, 0xDB, 0xC8),
    )
    add_card(
        slide, 6.7, 3.88, 6.08, 2.15, "保密（进入密文/加密清单）",
        [
            "发送条件的具体属性值与属性值集合",
            "文件内容、文件密钥、HKDF 派生密钥",
            "原文件精确大小/类型/摘要、发送者、时间、备注",
            "msk、接收者密钥、口令",
        ],
        body_size=12.2, title_color=RED, fill=RED_BG,
        border=RGBColor(0xE7, 0xBF, 0xBF),
    )
    add_textbox(
        slide, 0.55, 6.2, 12.23, 0.36,
        [{"text": "解密先验证清单、全部分块与原文件 SHA-256，再写输出；失败不生成部分文件。",
          "size": 11.5, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "混合加密的核心：ABE 不直接加密文件，而是包一个随机 GT 消息 M；HKDF 从 M 派生对称密钥。"
                     "公开头用规范 JSON 白名单，清单/分块 AAD 绑定公开头、块索引和总数，防替换/乱序/截断。"
                     "公开面只包含用户同意的文件名/属性名；属性值和正文不进公开头。")

    # ===================== 7. 实现范围 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "阶段 0–8", "实现：密码核心、服务、界面都能独立验证")
    chips = [
        ("pairing", 0.55, 1.35), ("schema", 2.15, 1.35),
        ("msp / kpabe", 3.75, 1.5), ("adaptation", 5.55, 1.5),
        ("hybrid / envelope", 7.35, 1.7),
        ("keyfiles / authority / store", 9.35, 3.2),
    ]
    for label, x, chip_width in chips:
        chip = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(1.38),
            Inches(chip_width), Inches(0.55),
        )
        chip.fill.solid()
        chip.fill.fore_color.rgb = MID
        chip.line.color.rgb = BORDER
        chip.line.width = Pt(0.7)
        chip.shadow.inherit = False
        tf = chip.text_frame
        tf.clear()
        tf.margin_left = Inches(0.06)
        tf.margin_right = Inches(0.06)
        tf.margin_top = Inches(0.02)
        add_para(tf, label, size=10.5, bold=True, color=BLUE,
                 align=PP_ALIGN.CENTER, space_after=0)
    # 用小连接符表达链式关系
    for x in (1.90, 3.50, 5.30, 7.10, 9.10):
        add_textbox(slide, x, 1.49, 0.2, 0.25,
                    [{"text": "›", "size": 18, "bold": True, "color": ACCENT,
                      "align": PP_ALIGN.CENTER, "space_after": 0}], margin=0)

    add_card(
        slide, 0.55, 2.55, 3.9, 2.75, "AA / 密钥与审计",
        [
            "初始化参数；pk/schema 导出/导入",
            "签发/重签发接收者密钥；元数据登记",
            "scrypt+AES-GCM 保护 msk/密钥文件",
            "备份/恢复；只读审计；msk 丢失后果",
        ],
        body_size=11.8,
    )
    add_card(
        slide, 4.62, 2.55, 3.9, 2.75, "发送者 / 接收者",
        [
            "独立发送者：只有公开参数也能发布",
            "独立接收者：自己的密钥即可领取",
            "密文包导入/导出；不覆盖；原子复制",
            "后台线程、进度、失败统一提示",
        ],
        body_size=11.8,
    )
    add_card(
        slide, 8.69, 2.55, 4.09, 2.75, "界面与质量",
        [
            "主窗口入口 + 独立四页签窗口",
            "页签滚动、高 DPI、口令隐藏输入",
            "CLI 可无 Tk 运行；测试随机源仅注入",
            "MCL 1.3.5 版本检查；requirements 编码回归",
        ],
        body_size=11.8,
    )
    add_textbox(
        slide, 0.55, 5.55, 12.23, 0.62,
        [{"text": "来源：FABESA (CCS 2024 / ePrint 2024/986) 图 4；网络/账号/服务端不在首版范围。",
          "size": 11, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "实现按‘密码核心—服务—界面’分层，密码核心不依赖 Tk/数据库，可单独测试。"
                     "阶段 7 补上了 FR-16 的帮助文件导入导出、MCL 版本检查、安全/性能测试；"
                     "阶段 8 形成文档、演示数据、验收材料。")

    # ===================== 8. 界面演示 1 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "界面演示 1/2", "AA 签发记录与发送条件")
    left_x = 0.55
    right_x = 6.83
    img_h = 4.62
    # 白色衬底，减少窗口背景干扰
    for x in (left_x, right_x):
        back = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x - 0.05), Inches(1.34),
            Inches(5.95), Inches(4.83),
        )
        back.fill.solid()
        back.fill.fore_color.rgb = LIGHT
        back.line.fill.background()
        back.shadow.inherit = False
    left_w = add_picture_fit_height(
        slide, SHOTS / "01b-authority-issued.png", left_x + (5.85 - 5.7) / 2,
        1.4, img_h, crop_top=0.12, crop_bottom=0.04,
    )
    add_picture_fit_height(
        slide, SHOTS / "02-sender.png", right_x + (5.85 - 5.7) / 2, 1.4, img_h,
    )
    add_textbox(
        slide, left_x, 6.25, 5.85, 0.6,
        [{"text": "AA：签发入口 + 已签发密钥（仅 ID/接收者/字典版本/时间/状态）",
          "size": 10.5, "color": TEXT, "space_after": 0}],
        margin=0,
    )
    add_textbox(
        slide, right_x, 6.25, 5.85, 0.6,
        [{"text": "发送者：每维具体值/不限；公开预览只显示受限属性名称",
          "size": 10.5, "color": TEXT, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "截图来自 demo-data，仅供课堂演示。左图强调签发记录只存元数据，不显示属性值/密钥分量；"
                     "右图强调发送条件与公开预览：专业选了“不限”，只公开三个受限属性名称。")

    # ===================== 9. 界面演示 2 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "界面演示 2/2", "接收者领取与设置/维护")
    for x in (left_x, right_x):
        back = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x - 0.05), Inches(1.34),
            Inches(5.95), Inches(4.83),
        )
        back.fill.solid()
        back.fill.fore_color.rgb = LIGHT
        back.line.fill.background()
        back.shadow.inherit = False
    add_picture_fit_height(
        slide, SHOTS / "03-recipient-list.png",
        left_x + (5.85 - 5.7) / 2, 1.4, img_h,
    )
    add_picture_fit_height(
        slide, SHOTS / "04-settings.png",
        right_x + (5.85 - 5.7) / 2, 1.4, img_h,
    )
    add_textbox(
        slide, left_x, 6.25, 5.85, 0.6,
        [{"text": "接收者：解锁自己的密钥；列表只显示包 ID / 文件名 / 受限属性名称",
          "size": 10.5, "color": TEXT, "space_after": 0}],
        margin=0,
    )
    add_textbox(
        slide, right_x, 6.25, 5.85, 0.6,
        [{"text": "设置：公开参数导入导出、备份/恢复、只读审计与限制说明",
          "size": 10.5, "color": TEXT, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "左侧是接收者页：已解锁 A，列表显示 3 个包；右侧是设置页：公开参数、备份、审计和限制说明。"
                     "界面采用后台线程，列表/解密不会冻结窗口；失败时统一提示。")

    # ===================== 10. A/B/C 矩阵 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "验收场景", "同一份文件的三个条件：A/B/C 结果与预期一致")
    rows = [
        ["发送条件（每维：具体值或不限）", "A\nJNU · 计算机学院\n研究生 · 密码学",
         "B\nJNU · 计算机学院\n研究生 · 软件工程",
         "C\nJNU · 计算机学院\n本科 · 密码学"],
        ["条件 1\nJNU ∧ 计算机学院 ∧ 研究生 ∧ 不限", "✓", "✓", "✗"],
        ["条件 2\nJNU ∧ 计算机学院 ∧ 研究生 ∧ 密码学", "✓", "✗", "✗"],
        ["条件 3\nJNU ∧ 网络空间安全学院 ∧ 不限 ∧ 不限", "✗", "✗", "✗"],
    ]
    success_cells = {
        (1, 1): GREEN_BG, (1, 2): GREEN_BG, (2, 1): GREEN_BG,
        (1, 3): RED_BG, (2, 2): RED_BG, (2, 3): RED_BG,
        (3, 1): RED_BG, (3, 2): RED_BG, (3, 3): RED_BG,
    }
    colors = {
        (1, 1): GREEN, (1, 2): GREEN, (2, 1): GREEN,
        (1, 3): RED, (2, 2): RED, (2, 3): RED,
        (3, 1): RED, (3, 2): RED, (3, 3): RED,
    }
    add_table(
        slide, 0.55, 1.36, 12.23, 3.9, rows,
        col_widths=[5.3, 2.31, 2.31, 2.31],
        row_heights=[1.1, 0.86, 0.86, 0.86],
        font_size=11.5, cell_fills=success_cells,
        cell_colors=colors, bold_cells={(1, 1), (1, 2), (2, 1),
                                        (1, 3), (2, 2), (2, 3),
                                        (3, 1), (3, 2), (3, 3)},
    )
    # 说明：上面的 add_table 已写入内容，下面用文本再次强调结论
    add_textbox(
        slide, 0.55, 5.58, 12.23, 0.55,
        [{"text": "✓ 可解密　　✗ 失败且不生成文件　　（同文件三次发布 → 三个随机包 ID）",
          "size": 11.5, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    band = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(6.12),
        Inches(12.23), Inches(0.58),
    )
    band.fill.solid()
    band.fill.fore_color.rgb = MID
    band.line.fill.background()
    band.shadow.inherit = False
    tf = band.text_frame
    tf.clear()
    tf.margin_left = Inches(0.18)
    tf.margin_top = Inches(0.08)
    add_para(tf, "A 可解条件 1/2；B 只解条件 1；C 和条件 3 全部失败；条件 1 有两个合格接收者。",
             size=11.5, bold=True, color=NAVY, space_after=0)
    add_notes(slide, "这是最重要的验收结果：条件矩阵完全符合预期。"
                     "条件 1 的专业不限，A/B 都能成功；条件 2 要求密码学，B 失败；条件 3 学院不符，所有人失败。"
                     "同一份文件发布三次，包 ID/密文不同。")

    # ===================== 11. 安全验证 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "安全验证", "安全来自边界与验证，而不是宣称")
    sec_cards = [
        ("篡改检测", [
            "公开头、ABE 密文、清单、任一分块被改动都会失败",
            "AES-GCM 标签 + 头部摘要 AAD；失败不生成部分输出",
        ]),
        ("判定统一", [
            "属性不满足 vs 密文损坏：同一业务失败提示",
            "不返回“缺少哪个属性值”；审计只存类别",
        ]),
        ("公开面扫描", [
            "公开头、完整包、审计库、密钥文件、UI 列表",
            "不出现属性值、正文、口令、msk 或密钥分量",
        ]),
        ("代码走查", [
            "生产随机源用 secrets；无 eval/exec/pickle 等",
            "无硬编码密钥；MCL 版本 guard；依赖锁定 + 干净 venv",
        ]),
    ]
    for index, (title, lines) in enumerate(sec_cards):
        row, col = divmod(index, 2)
        add_card(
            slide, 0.55 + col * 6.2, 1.36 + row * 2.02, 5.98, 1.78,
            title, lines, body_size=11.7, title_size=14.5,
        )
    band = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(5.55),
        Inches(12.23), Inches(1.0),
    )
    band.fill.solid()
    band.fill.fore_color.rgb = MID
    band.line.fill.background()
    band.shadow.inherit = False
    tf = band.text_frame
    tf.clear()
    tf.margin_left = Inches(0.2)
    tf.margin_top = Inches(0.12)
    add_para(tf, "ST-ABE-01..10：矩阵、篡改、公开面、密钥保护、解析边界、代码与依赖检查；朴素跨密钥行拼接测试失败。",
             size=12.2, bold=True, color=NAVY, space_after=3)
    add_para(tf, "安全证明边界：IND-CPA / 密文匿名性来自 FABESA 论文；本项目做实现正确性与业务安全性质验证，不等于形式化证明。",
             size=10.8, color=TEXT, space_after=0)
    add_notes(slide, "这里不要泛泛说‘安全’。说明具体验证：篡改被拒、错误统一、公开面扫描、代码走查。"
                     "特别强调形式化证明来自论文，项目测试不替代证明；这体现安全声明边界。")

    # ===================== 12. 测试与性能 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "自动化 / 性能", "221 项通过，干净环境可复现，性能全部达标")
    kpis = [
        ("221", "自动化测试通过"),
        ("0", "失败 · 0 跳过"),
        ("221", "干净 venv 通过"),
        ("5", "已关闭缺陷"),
    ]
    for index, (number, label) in enumerate(kpis):
        x = 0.55 + index * 3.12
        card = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(1.33),
            Inches(2.88), Inches(1.0),
        )
        card.fill.solid()
        card.fill.fore_color.rgb = LIGHT
        card.line.color.rgb = BORDER
        card.line.width = Pt(0.8)
        card.shadow.inherit = False
        tf = card.text_frame
        tf.clear()
        tf.margin_left = Inches(0.15)
        tf.margin_top = Inches(0.08)
        add_para(tf, number, size=24, bold=True, color=BLUE, space_after=0)
        add_para(tf, label, size=10.5, color=MUTED, space_after=0)
    add_textbox(
        slide, 0.55, 2.48, 12.23, 0.32,
        [{"text": "测试构成：原有功能 38 项 + ABE 专项 181 项 + 交付/复现回归 2 项 = 221 项。",
          "size": 11.2, "color": TEXT, "space_after": 0}],
        margin=0,
    )
    perf_rows = [
        ["指标（5 次中位数）", "实测", "目标"],
        ["ABE Setup", "0.481 ms", "≤ 500 ms"],
        ["ABE KeyGen", "4.593 ms", "≤ 200 ms"],
        ["ABE Encrypt", "2.111 ms", "≤ 200 ms"],
        ["ABE Decrypt（图 4 / A2BE）", "0.901 / 0.776 ms", "≤ 200 ms"],
        ["10 MiB 服务层发布 / 解密", "87.043 / 70.898 ms", "≤ 1500 ms"],
        ["100 MiB Python 堆峰值（发布 / 解密）", "20.046 / 12.096 MiB", "≤ 64 MiB"],
    ]
    add_table(
        slide, 0.55, 2.93, 12.23, 3.35, perf_rows,
        col_widths=[5.3, 3.73, 3.2],
        row_heights=[0.48, 0.4, 0.4, 0.4, 0.4, 0.4, 0.4],
        font_size=11.3,
    )
    add_textbox(
        slide, 0.55, 6.42, 12.23, 0.33,
        [{"text": "环境：Windows 11 10.0.26200 / Python 3.12.3 / Intel64 Family 6；每项 5 次；原始样本见 docs/abe-performance-results.json。",
          "size": 9.8, "color": MUTED, "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "221 项测试来自项目 venv 和干净 venv；0 失败/0 跳过。"
                     "性能表展示原语、服务层 10 MiB 发布/解密和 100 MiB 流式文件 Python 堆峰值，全部低于计划目标。"
                     "其中 100 MiB 文件内容不是一次性载入 Python 堆。")

    # ===================== 13. 交付与边界 =====================
    slide = prs.slides.add_slide(blank)
    add_header(slide, "阶段 7–8", "交付与边界：可验证、可复现，也有明确不做什么")
    add_card(
        slide, 0.55, 1.38, 5.95, 4.18, "已完成交付",
        [
            "需求增补（FR-08～FR-19 / NFR-04～NFR-08）+ 追踪矩阵 + 验收表",
            "密码设计、系统设计、格式说明、威胁模型",
            "测试计划 / 测试报告 / 缺陷清单 / 性能 JSON",
            "用户手册、演示脚本、demo-data、6 张截图、PPT",
            "ADR、README、依赖锁定、第三方许可说明",
        ],
        body_size=12.2,
    )
    add_card(
        slide, 6.7, 1.38, 6.08, 4.18, "边界与不宣称",
        [
            "图 4 条件 = 每维具体值/不限的合取；任意布尔条件需图 5 CP-ABE",
            "无动态撤销、无发送者认证、无完整策略隐藏、无在线服务",
            "公开：文件名 / 受限名称 / 包 ID / 近似大小；属性值隐藏",
            "AA 受信任；BN254 ≈100-bit；不宣称 CCA/终端安全",
            "IND-CPA/匿名性证明来自 FABESA 论文，不是本项目证明",
        ],
        body_size=12.2, title_color=RED, fill=RGBColor(0xFB, 0xF2, 0xF2),
        border=RGBColor(0xE7, 0xBF, 0xBF),
    )
    band = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(5.83),
        Inches(12.23), Inches(0.72),
    )
    band.fill.solid()
    band.fill.fore_color.rgb = LIGHT
    band.line.color.rgb = BORDER
    band.line.width = Pt(0.8)
    band.shadow.inherit = False
    tf = band.text_frame
    tf.clear()
    tf.margin_left = Inches(0.18)
    tf.margin_top = Inches(0.09)
    add_para(tf, "交付前由项目负责人完成：独立用户手册实测、真实 Windows ACL/共享权限检查、Git 提交/标签、SRS DOCX 合并决定、课堂演示/录屏。",
             size=11.4, color=TEXT, space_after=0)
    add_notes(slide, "阶段 7–8 交付物覆盖需求、设计、测试、手册、演示和验收。"
                     "边界要主动说：图 4 不是 CP-ABE，无撤销/发送者认证；公开元数据有残余泄漏；AA 是信任根；BN254 约 100-bit。"
                     "这些进入威胁模型和验收表，避免过度声明。")

    # ===================== 14. 总结 =====================
    slide = prs.slides.add_slide(blank)
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = NAVY
    add_textbox(
        slide, 0.82, 0.62, 11.8, 0.5,
        [{"text": "阶段 0–8 · 总结", "size": 13, "bold": True, "color": GOLD,
          "space_after": 0}],
        margin=0,
    )
    add_textbox(
        slide, 0.82, 1.15, 11.8, 0.9,
        [{"text": "三句话带走", "size": 34, "bold": True, "color": WHITE,
          "space_after": 0}],
        margin=0,
    )
    takeaways = [
        ("01", "把“条件”变成属性集合", "图 4 KP-ABE + A2BE：发送者每维选值/不限；接收者 own OR ANY 策略。"),
        ("02", "把“文件”变成可验证密文包", "ABE + HKDF + AES-256-GCM；公开文件名与受限属性名称，隐藏值/正文/密钥。"),
        ("03", "把“安全”变成证据", "221 项测试、干净环境可复现、性能达标；边界写进威胁模型与验收表。"),
    ]
    for index, (number, title, body) in enumerate(takeaways):
        y = 2.35 + index * 1.25
        add_textbox(
            slide, 0.82, y, 0.8, 0.55,
            [{"text": number, "size": 26, "bold": True, "color": GOLD,
              "space_after": 0}],
            margin=0,
        )
        add_textbox(
            slide, 1.75, y - 0.05, 10.5, 0.48,
            [{"text": title, "size": 20, "bold": True, "color": WHITE,
              "space_after": 0}],
            margin=0,
        )
        add_textbox(
            slide, 1.75, y + 0.42, 10.5, 0.5,
            [{"text": body, "size": 13, "color": RGBColor(0xC7, 0xD9, 0xEC),
              "space_after": 0}],
            margin=0,
        )
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.82), Inches(6.15), Inches(11.65), Pt(1),
    )
    line.fill.solid()
    line.fill.fore_color.rgb = RGBColor(0x4C, 0x6B, 0x88)
    line.line.fill.background()
    line.shadow.inherit = False
    add_textbox(
        slide, 0.82, 6.35, 11.5, 0.6,
        [{"text": "谢谢！欢迎提问", "size": 24, "bold": True, "color": WHITE,
          "space_after": 0}],
        margin=0,
    )
    add_notes(slide, "收尾用三句话总结贡献：属性条件、混合加密与公开面、可重复验证。"
                     "提醒观众问题可从‘为什么不用 CP-ABE’‘如何撤销’‘安全等级’展开。")

    add_footer_all(prs)
    prs.core_properties.title = "面向文件安全的管理与验证系统：基于 FABESA 图 4 KP-ABE 的安全分发扩展"
    prs.core_properties.subject = "ABE 阶段 0–8 课程项目汇报"
    prs.core_properties.author = "campus-file-verify 项目组"
    prs.core_properties.comments = "由 scripts/build_abe_presentation.py 生成；组员/日期等信息需按课程模板填写。"

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUTPUT))
    print(f"写入：{OUTPUT}")


if __name__ == "__main__":
    build()
