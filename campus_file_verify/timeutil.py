"""时间处理工具。"""

from __future__ import annotations

from datetime import datetime

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def format_timestamp(moment: datetime | None = None) -> str:
    """把时间格式化为 SRS 要求的秒级本地时间字符串。"""
    if moment is None:
        moment = datetime.now()
    elif moment.tzinfo is not None:
        moment = moment.astimezone()
    return moment.strftime(TIMESTAMP_FORMAT)


def format_iso8601(moment: datetime | None = None) -> str:
    """把时间格式化为带本地时区偏移的 ISO 8601 字符串。

    用于支持性凭证中的“声明时间”。该时间由本机产生，不代表可信时间戳。
    """
    if moment is None:
        moment = datetime.now().astimezone()
    elif moment.tzinfo is None:
        moment = moment.astimezone()
    else:
        moment = moment.astimezone()
    return moment.isoformat(timespec="seconds")
