#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""520ApkHook 3.0 命令行入口（实现见 apkhook/ 包；纯命令行模式不变）。

    python main.py -n 目标.apk --lhost 1.2.3.4 --lport 4444 -m 6
    python main.py --about / --mode-help / --version
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from apkhook.cli import main  # noqa: E402

if __name__ == '__main__':
    raise SystemExit(main())
