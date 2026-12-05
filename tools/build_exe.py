#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 Nuitka 打单文件可执行程序（可选，CLI 仍是主入口）。

用法：
    python tools/build_exe.py                 # 当前平台，单文件
    python tools/build_exe.py --standalone    # 目录版，启动更快
    python tools/build_exe.py --no-download   # 复用本机已装的 Nuitka

产物：dist/520ApkHook(.exe)。libs/ 会作为数据目录打进去（jar、keystore、
壳 dex、msf stage 都在里面），首次运行时释放到临时目录，由 utils.Tools 解析。
"""

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = '520ApkHook'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Nuitka 打包 520ApkHook')
    parser.add_argument('--standalone', action='store_true',
                        help='目录版（--standalone 而非 --onefile）')
    parser.add_argument('--no-download', action='store_true',
                        help='不让 Nuitka 自动下载依赖（ccache/gcc 等）')
    parser.add_argument('--output-dir', default=os.path.join(ROOT, 'dist'))
    parser.add_argument('--jobs', type=int, default=0)
    args = parser.parse_args(argv)

    try:
        import nuitka  # noqa: F401
    except ImportError:
        print('未安装 Nuitka：python -m pip install nuitka')
        print('（也可用 PyInstaller：pyinstaller --onefile --add-data "libs;libs" main.py）')
        return 1

    cmd = [sys.executable, '-m', 'nuitka', os.path.join(ROOT, 'main.py'),
           '--output-dir=' + args.output_dir,
           '--output-filename=' + NAME,
           '--include-data-dir=' + os.path.join(ROOT, 'libs') + '=libs',
           '--include-data-dir=' + os.path.join(ROOT, 'tools') + '=tools',
           '--include-package=apkhook',
           '--include-package=utils',
           '--nofollow-import-to=PySide6',
           '--remove-output',
           ]
    if not args.no_download:
        cmd.append('--assume-yes-for-downloads')
    if args.standalone:
        cmd.append('--standalone')
    else:
        cmd.append('--onefile')
    if os.name == 'nt':
        cmd.append('--windows-console-mode=force')
    if args.jobs:
        cmd.append(f'--jobs={args.jobs}')

    print('$ ' + ' '.join(cmd))
    code = subprocess.call(cmd, cwd=ROOT)
    if code == 0:
        target = os.path.join(args.output_dir, NAME + ('.exe' if os.name == 'nt' else '.bin'))
        if os.path.isfile(target):
            print(f'产物: {target} ({os.path.getsize(target) / 1048576:.1f} MB)')
        else:
            print(f'完成，去 {args.output_dir} 看看')
        print('提示：单文件版启动时会把 libs/ 释放到临时目录，首次启动慢几秒。')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
