#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""520ApkHook 3.x —— 内部包（CLI 入口仍是仓库根的 main.py）。

模块划分：
    apkhook.texts     常量文案（LOGO / 模式表 / 模式说明书）
    apkhook.pipeline  构建主流程（原 Hooker）
    apkhook.cli       命令行解析与入口
    apkhook.features  3.x 能力（stealth / sigscan / splits / keystore / doctor）（stealth / sigscan / splits / keystore / doctor）
"""
import sys

if sys.version_info < (3, 8):
    sys.stderr.write('需要 Python 3.8+\n')
    raise SystemExit(1)

# Windows 控制台默认 GBK，会把中文日志写成 GBK 字节，脚本/CI 按 UTF-8 读就成乱码。
# 这里统一把两个标准流切到 UTF-8（失败就保持原样，不影响功能）。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding='utf-8', errors='replace')
    except (AttributeError, ValueError):
        pass

from utils import config
from utils.CustomPrint import CustomPrint

VERSION = config.VERSION
CODENAME = config.CODENAME
AUTHOR = config.AUTHOR
MAINTAINER = config.MAINTAINER

Print = CustomPrint()

__all__ = ['VERSION', 'CODENAME', 'AUTHOR', 'MAINTAINER', 'Print']
